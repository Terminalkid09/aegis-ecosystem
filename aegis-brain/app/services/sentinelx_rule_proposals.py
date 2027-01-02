"""SentinelX custom-rule proposal generator.

SentinelX proposes a custom rule only when the observed behavior is repeated,
broad enough and does not hit benign controls. Every proposal carries the
evidence used to accept or reject the cluster so an analyst can audit the
decision before approving it.

Pipeline:
1. Normalize recent process-centric alerts into event-like facts.
2. Cluster them by ``event_type + process_name + parent_process_name``.
3. Reject single cases, one-host/one-day noise, protected OS processes and
   clusters without enough non-volatile conditions.
4. Generalize command lines and suspicious paths (never exact IPs, hashes,
   domains or usernames).
5. Run positive and negative validation (built-in benign OS baseline plus
   historical false-positive alerts and existing custom rules for dedupe).
6. Store proposals in ``app_settings`` under ``sentinelx.rule_proposals``;
   approval creates a ``CustomRule`` (inactive by default) with an audit row.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.database.models import Alert, AppSetting, CustomRule
from app.services import alert_lifecycle
from app.services.system_processes import (
    basename,
    classify_system_process,
    system_negative_baselines,
)

logger = get_logger(__name__)

PROPOSALS_SETTING_KEY = "sentinelx.rule_proposals"
PROPOSALS_SCHEMA = "sentinelx-rule-proposals-v1"
PROPOSAL_SCHEMA = "sentinelx-rule-proposal-v1"
AUTO_SCAN_INTERVAL_S = 300
MIN_SUPPORT = 3
MIN_DISTINCT_HOSTS = 2
MIN_DISTINCT_DAYS = 2
WINDOW_DAYS = 30
MAX_ALERTS = 1000
MAX_PROPOSALS = 100
MAX_REJECTIONS = 50

_EXCLUDED_EVENT_TYPES = {
    "statistical_anomaly", "kernel_module_change", "network_flow",
    "file_modified", "yara_match", "fim", "sentinelx_ip_verdict",
    "sentinelx_domain_verdict", "ueba", "ueba_anomaly",
}
_IGNORED_EVENT_PREFIXES = ("ueba_", "sentinelx_")
_IGNORED_PROCESS_NAMES = {"", "unknown", "system", "host-wide"}
_SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_GENERIC_COMMAND_TOKENS = {
    "-", "--", "/", "\\", "the", "and", "or", "of", "to", "in", "on", "for",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "sh", "bash", "/bin/sh",
    "/bin/bash", "start", "run", "exec", "true", "false", "1", "0", "2>&1",
}
_VOLATILE_TOKEN_MARKERS = ("<ip>", "<hash>", "<blob>", "<url>", "<domain>", "<num>")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)
_HASH_RE = re.compile(r"\b[a-f0-9]{32,64}\b", re.IGNORECASE)
_LONG_BLOB_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{16,}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b",
    re.IGNORECASE,
)
_NUMBER_RE = re.compile(r"\b\d+\b")
_SUSPICIOUS_PATH_PATTERNS = (
    ("temp", re.compile(r"[\\/]temp[\\/]", re.IGNORECASE)),
    ("tmp", re.compile(r"(?:^|[\s\"'])/tmp/", re.IGNORECASE)),
    ("appdata", re.compile(r"[\\/]appdata[\\/]", re.IGNORECASE)),
    ("downloads", re.compile(r"[\\/]downloads[\\/]", re.IGNORECASE)),
    ("public", re.compile(r"[\\/]public[\\/]", re.IGNORECASE)),
    ("dev_shm", re.compile(r"/dev/shm/", re.IGNORECASE)),  # nosec B108
    ("var_tmp", re.compile(r"/var/tmp/", re.IGNORECASE)),  # nosec B108
)
_SUSPICIOUS_PATH_REGEX = (
    r"(?:[\\/]temp[\\/]|[\\/]appdata[\\/]|[\\/]downloads[\\/]|"
    r"/tmp/|/dev/shm/|/var/tmp/)"
)
_IGNORED_DOMAIN_TLDS = {
    "exe", "dll", "sys", "ps1", "bat", "cmd", "sh", "py", "js", "json",
    "txt", "log", "tmp", "dat", "bin", "com", "net", "org", "local",
}
_BUILTIN_BENIGN_EVENTS = (
    {
        "event_type": "PROCESS_CREATED", "process_name": "powershell.exe",
        "process_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "parent_process_name": "explorer.exe", "user": "jdoe",
        "command_line": "powershell.exe Get-ChildItem -Path C:\\Users\\jdoe\\Documents",
    },
    {
        "event_type": "PROCESS_CREATED", "process_name": "cmd.exe",
        "process_path": r"C:\Windows\System32\cmd.exe",
        "parent_process_name": "explorer.exe", "user": "jdoe",
        "command_line": "cmd.exe /c dir",
    },
    {
        "event_type": "PROCESS_CREATED", "process_name": "schtasks.exe",
        "process_path": r"C:\Windows\System32\schtasks.exe",
        "parent_process_name": "cmd.exe", "user": "jdoe",
        "command_line": "schtasks.exe /query /fo LIST",
    },
)

_last_auto_scan: float = 0.0


def _text(value: Any) -> str:
    return str(value or "").strip()


def _norm(value: Any) -> str:
    return _text(value).lower()


def _evidence(alert_or_event: Any) -> Dict[str, Any]:
    if isinstance(alert_or_event, dict):
        ev = alert_or_event.get("evidence")
        return ev if isinstance(ev, dict) else {}
    ev = getattr(alert_or_event, "evidence", None)
    return ev if isinstance(ev, dict) else {}


def _get(alert_or_event: Any, *keys: str) -> Any:
    if isinstance(alert_or_event, dict):
        for key in keys:
            value = alert_or_event.get(key)
            if value not in (None, ""):
                return value
        return None
    for key in keys:
        value = getattr(alert_or_event, key, None)
        if value not in (None, ""):
            return value
    return None


def _nested(evidence: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = evidence.get(key)
        if value not in (None, ""):
            return value
    for nested_key in ("context", "source", "raw", "process", "flow"):
        nested = evidence.get(nested_key)
        if isinstance(nested, dict):
            for key in keys:
                value = nested.get(key)
                if value not in (None, ""):
                    return value
    return None


def _event_from_alert(alert: Any) -> Dict[str, Any]:
    ev = _evidence(alert)
    command_line = (
        _get(alert, "command_line", "commandLine")
        or _nested(ev, "command_line", "commandLine", "cmdline", "source_command_line")
    )
    parent = (
        _get(alert, "parent_process_name", "parentProcessName")
        or _nested(ev, "parent_process_name", "parentProcessName")
    )
    path = _get(alert, "process_path", "processPath") or _nested(ev, "process_path", "processPath")
    user = _get(alert, "user", "username") or _nested(ev, "user", "username")
    hostname = _get(alert, "hostname") or _nested(ev, "hostname")
    agent_id = _get(alert, "agent_id")
    timestamp = _get(alert, "timestamp")
    return {
        "id": _get(alert, "id"),
        "event_type": _get(alert, "event_type", "eventType"),
        "process_name": _get(alert, "process_name", "processName", "name"),
        "process_path": path,
        "parent_process_name": parent,
        "command_line": command_line,
        "user": user,
        "hostname": hostname,
        "agent_id": str(agent_id) if agent_id is not None else None,
        "severity": (_text(_get(alert, "severity")) or "MEDIUM").upper(),
        "timestamp": timestamp,
        "description": _get(alert, "description"),
        "mitre_tactic_id": _get(alert, "mitre_tactic_id"),
        "mitre_tactic": _get(alert, "mitre_tactic") or _get(alert, "mitre_tactic_name"),
        "mitre_technique_id": _get(alert, "mitre_technique_id"),
        "mitre_technique": _get(alert, "mitre_technique") or _get(alert, "mitre_technique_name"),
    }


def _parse_ts(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        raw = _text(value)
        if not raw:
            return None
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _excluded_event(event_type: str) -> bool:
    et = _norm(event_type)
    return et in _EXCLUDED_EVENT_TYPES or any(et.startswith(p) for p in _IGNORED_EVENT_PREFIXES)


def _normalize_command_token(token: str) -> str:
    raw = token.strip().strip("\"'")
    if not raw:
        return ""
    low = raw.lower()
    if _IPV4_RE.fullmatch(low):
        return "<ip>"
    if _URL_RE.fullmatch(low):
        return "<url>"
    if _HASH_RE.fullmatch(low):
        return "<hash>"
    if _NUMBER_RE.fullmatch(low):
        return "<num>"
    domain_match = _DOMAIN_RE.fullmatch(low)
    if domain_match:
        tld = low.rsplit(".", 1)[-1]
        if tld not in _IGNORED_DOMAIN_TLDS and not low.endswith((".exe", ".dll", ".ps1", ".bat", ".cmd")):
            return "<domain>"
    if _LONG_BLOB_RE.fullmatch(raw) and any(c.isdigit() for c in raw) and any(c.isalpha() for c in raw):
        return "<blob>"
    # Paths and per-host locations are volatile; a bare switch such as /create
    # or -enc stays a stable token.
    is_switch = low.startswith("-") or (low.startswith("/") and low.count("/") == 1 and "\\" not in low)
    if not is_switch and ("\\" in raw or "/" in raw):
        return "<path>"
    if len(low) > 120:
        return "<blob>"
    return low


def _command_tokens(command_line: str) -> List[str]:
    if not command_line:
        return []
    raw_tokens = re.findall(r'"[^"]*"|\'[^\']*\'|\S+', command_line)
    tokens: List[str] = []
    for token in raw_tokens:
        normalized = _normalize_command_token(token)
        if normalized:
            tokens.append(normalized)
    return tokens


def _command_pattern(events: Sequence[Dict[str, Any]]) -> Optional[str]:
    token_lists = [_command_tokens(_text(ev.get("command_line"))) for ev in events]
    if not token_lists or any(not tokens for tokens in token_lists):
        return None
    common = set(token_lists[0])
    for tokens in token_lists[1:]:
        common &= set(tokens)
    process_names = {basename(ev.get("process_name")) for ev in events}
    process_stems = {name.rsplit(".", 1)[0] for name in process_names if name}
    ordered: List[str] = []
    for token in token_lists[0]:
        if token not in common or token in ordered:
            continue
        if token in _GENERIC_COMMAND_TOKENS:
            continue
        if token in process_names or basename(token) in process_names:
            continue
        if token in process_stems or basename(token).rsplit(".", 1)[0] in process_stems:
            continue
        if any(marker in token for marker in _VOLATILE_TOKEN_MARKERS):
            continue
        if len(token) < 3:
            continue
        ordered.append(token)
    if not ordered:
        return None
    # Keep the pattern bounded and anchored to stable tokens in order.
    ordered = ordered[:6]
    pattern = ".*" + ".*".join(re.escape(token) for token in ordered) + ".*"
    if len(pattern) > 190:
        return None
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error:
        return None
    if not all(compiled.search(_text(ev.get("command_line"))) for ev in events):
        return None
    return pattern


def _path_markers(events: Sequence[Dict[str, Any]]) -> List[str]:
    markers: List[str] = []
    for ev in events:
        path = _text(ev.get("process_path"))
        if not path:
            continue
        for name, regex in _SUSPICIOUS_PATH_PATTERNS:
            if regex.search(path) and name not in markers:
                markers.append(name)
    return markers


def _condition(target_field: str, pattern: str, operator: str = "regex") -> Dict[str, str]:
    return {"target_field": target_field, "pattern": pattern, "operator": operator}


def _condition_signature(conditions: Any) -> Tuple[Tuple[str, str, str], ...]:
    items: List[Dict[str, Any]] = []
    if isinstance(conditions, dict) and isinstance(conditions.get("conditions"), list):
        items = [c for c in conditions["conditions"] if isinstance(c, dict)]
    elif isinstance(conditions, list):
        items = [c for c in conditions if isinstance(c, dict)]
    normalized = []
    for item in items:
        normalized.append((
            _norm(item.get("target_field")),
            _norm(item.get("operator") or "regex"),
            _text(item.get("pattern")),
        ))
    return tuple(sorted(normalized))


def _rule_signature(rule: Any) -> Tuple[Tuple[str, str, str], ...]:
    conditions = getattr(rule, "conditions", None)
    if isinstance(conditions, dict) and conditions.get("conditions"):
        return _condition_signature(conditions)
    return _condition_signature([
        _condition(
            _text(getattr(rule, "target_field", "")),
            _text(getattr(rule, "pattern", "")),
            "regex",
        )
    ])


def _eval_condition(event: Dict[str, Any], cond: Dict[str, Any]) -> bool:
    field = _text(cond.get("target_field")).lower()
    pattern = _text(cond.get("pattern"))
    operator = _text(cond.get("operator") or "regex").lower()
    value = event.get(field)
    if value is None:
        # Support common camelCase aliases in event dictionaries.
        aliases = {
            "process_name": ("processName",), "process_path": ("processPath",),
            "parent_process_name": ("parentProcessName",),
            "command_line": ("commandLine", "cmdline"),
            "event_type": ("eventType",),
        }
        for alias in aliases.get(field, ()):
            if event.get(alias) not in (None, ""):
                value = event.get(alias)
                break
    if value is None or not isinstance(value, str):
        return False
    if operator == "equals":
        return value.lower() == pattern.lower()
    if operator == "contains":
        return pattern.lower() in value.lower()
    if operator == "not_equals":
        return value.lower() != pattern.lower()
    try:
        return bool(re.search(pattern, value, re.IGNORECASE))
    except re.error:
        return False


def _conditions_match(conditions: Dict[str, Any], event: Dict[str, Any]) -> bool:
    items = conditions.get("conditions") if isinstance(conditions, dict) else None
    if not isinstance(items, list) or not items:
        return False
    logic = _norm(conditions.get("logic") or "and")
    results = [_eval_condition(event, item) for item in items if isinstance(item, dict)]
    return any(results) if logic == "or" else bool(results) and all(results)


def _contains_volatile_literal(condition: Dict[str, Any]) -> Optional[str]:
    field = _norm(condition.get("target_field"))
    pattern = _text(condition.get("pattern"))
    if field in ("process_name", "parent_process_name", "user", "hostname"):
        return None
    if _URL_RE.search(pattern):
        return "url"
    if _IPV4_RE.search(pattern):
        return "ipv4"
    if _HASH_RE.search(pattern):
        return "hash"
    if "@" in pattern:
        return "email"
    return None


def _negative_controls(
    false_positive_events: Iterable[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    controls: List[Dict[str, Any]] = list(system_negative_baselines())
    controls.extend(_BUILTIN_BENIGN_EVENTS)
    controls.extend(false_positive_events)
    return controls


def _false_positive_event(alert: Any) -> Dict[str, Any]:
    event = _event_from_alert(alert)
    event["event_type"] = event.get("event_type") or "PROCESS_CREATED"
    return event


def _extract_mitre(events: Sequence[Dict[str, Any]]) -> Dict[str, Optional[str]]:
    for key in ("mitre_technique_id", "mitre_technique", "mitre_tactic", "mitre_tactic_id"):
        for event in events:
            value = event.get(key)
            if value:
                return {
                    "mitre_tactic": next((e.get("mitre_tactic") for e in events if e.get("mitre_tactic")), None),
                    "mitre_tactic_id": next((e.get("mitre_tactic_id") for e in events if e.get("mitre_tactic_id")), None),
                    "mitre_technique": next((e.get("mitre_technique") for e in events if e.get("mitre_technique")), None),
                    "mitre_technique_id": next((e.get("mitre_technique_id") for e in events if e.get("mitre_technique_id")), None),
                }
    return {
        "mitre_tactic": None, "mitre_tactic_id": None,
        "mitre_technique": None, "mitre_technique_id": None,
    }


def generate_rule_proposals(
    alerts: Sequence[Any],
    *,
    false_positive_ids: Optional[Iterable[Any]] = None,
    false_positive_events: Optional[Sequence[Dict[str, Any]]] = None,
    existing_rules: Sequence[Any] = (),
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Pure generator: returns proposals, rejections and summary stats."""
    current = now or datetime.now(timezone.utc)
    fp_ids = {str(item) for item in (false_positive_ids or [])}
    events: List[Dict[str, Any]] = []
    fp_events: List[Dict[str, Any]] = list(false_positive_events or [])
    for alert in alerts:
        event = _event_from_alert(alert)
        if event.get("id") is not None and str(event["id"]) in fp_ids:
            fp_events.append(_false_positive_event(alert))
            continue
        events.append(event)

    clusters: Dict[str, List[Dict[str, Any]]] = {}
    for event in events:
        event_type = _norm(event.get("event_type"))
        process_name = basename(event.get("process_name"))
        if not process_name or process_name in _IGNORED_PROCESS_NAMES:
            continue
        if _excluded_event(event_type):
            continue
        if classify_system_process(
            process_name, event.get("process_path"),
            parent_process_name=event.get("parent_process_name"),
            command_line=event.get("command_line"),
            user=event.get("user"),
        ).get("protected"):
            continue
        parent = basename(event.get("parent_process_name"))
        key = f"{event_type}|{process_name}|{parent}"
        clusters.setdefault(key, []).append(event)

    existing_signatures = {_rule_signature(rule): getattr(rule, "id", None) for rule in existing_rules}
    negatives = _negative_controls(fp_events)
    proposals: List[Dict[str, Any]] = []
    rejections: List[Dict[str, Any]] = []
    rejection_counts: Counter = Counter()

    def reject(cluster_key: str, group: List[Dict[str, Any]], reason: str,
               *, support: int, distinct_agents: int, distinct_days: int,
               negative_matches: int = 0, extra: Optional[Dict[str, Any]] = None) -> None:
        rejection_counts[reason] += 1
        if len(rejections) < MAX_REJECTIONS:
            sample = group[0] if group else {}
            rejections.append({
                "cluster_key": cluster_key,
                "process_name": basename(sample.get("process_name")),
                "parent_process_name": basename(sample.get("parent_process_name")),
                "event_type": sample.get("event_type"),
                "support": support,
                "distinct_agents": distinct_agents,
                "distinct_days": distinct_days,
                "negative_matches": negative_matches,
                "reason": reason,
                **(extra or {}),
            })

    for cluster_key, group in sorted(clusters.items(), key=lambda item: (-len(item[1]), item[0])):
        support = len(group)
        agents = sorted({
            str(ev.get("agent_id") or ev.get("hostname") or "unknown")
            for ev in group
        })
        days = sorted({
            (parsed.date().isoformat() if (parsed := _parse_ts(ev.get("timestamp"))) else "unknown")
            for ev in group
        })
        distinct_agents = len([item for item in agents if item != "unknown"]) or len(agents)
        distinct_days = len([item for item in days if item != "unknown"]) or len(days)
        if support < MIN_SUPPORT:
            reject(cluster_key, group, "insufficient_support", support=support,
                   distinct_agents=distinct_agents, distinct_days=distinct_days)
            continue
        if distinct_agents < MIN_DISTINCT_HOSTS and distinct_days < MIN_DISTINCT_DAYS:
            reject(cluster_key, group, "insufficient_breadth_single_host_or_day",
                   support=support, distinct_agents=distinct_agents, distinct_days=distinct_days)
            continue

        process = basename(group[0].get("process_name"))
        parent = basename(group[0].get("parent_process_name"))
        conditions: List[Dict[str, str]] = [
            _condition("process_name", process, "equals"),
        ]
        if parent and all(basename(ev.get("parent_process_name")) == parent for ev in group):
            conditions.append(_condition("parent_process_name", parent, "equals"))
        command_pattern = _command_pattern(group)
        if command_pattern:
            conditions.append(_condition("command_line", command_pattern, "regex"))
        path_markers = _path_markers(group)
        if path_markers and all(_text(ev.get("process_path")) for ev in group):
            conditions.append(_condition("process_path", _SUSPICIOUS_PATH_REGEX, "regex"))
        if len(conditions) < 2:
            reject(cluster_key, group, "too_narrow_process_name_only",
                   support=support, distinct_agents=distinct_agents,
                   distinct_days=distinct_days,
                   extra={"conditions_count": len(conditions)})
            continue

        volatile = [
            volatile_name for cond in conditions
            if (volatile_name := _contains_volatile_literal(cond))
        ]
        if volatile:
            reject(cluster_key, group, f"volatile_literal:{volatile[0]}",
                   support=support, distinct_agents=distinct_agents,
                   distinct_days=distinct_days,
                   extra={"conditions_count": len(conditions)})
            continue

        condition_payload = {"logic": "and", "conditions": conditions}
        signature = _condition_signature(condition_payload)
        duplicate_rule_id = existing_signatures.get(signature)
        if duplicate_rule_id is not None:
            reject(cluster_key, group, "duplicate_existing_rule",
                   support=support, distinct_agents=distinct_agents,
                   distinct_days=distinct_days,
                   extra={"duplicate_of_rule_id": duplicate_rule_id})
            continue
        matched_negative = [
            control for control in negatives if _conditions_match(condition_payload, control)
        ]
        if matched_negative:
            reject(cluster_key, group, "matches_benign_controls",
                   support=support, distinct_agents=distinct_agents,
                   distinct_days=distinct_days,
                   negative_matches=len(matched_negative),
                   extra={"matched_controls": [
                       str(item.get("process_name") or "control")[:64]
                       for item in matched_negative[:5]
                   ]})
            continue
        matched_positive = sum(
            1 for event in group if _conditions_match(condition_payload, event)
        )
        if matched_positive < MIN_SUPPORT or matched_positive != support:
            reject(cluster_key, group, "does_not_cover_cluster",
                   support=support, distinct_agents=distinct_agents,
                   distinct_days=distinct_days,
                   extra={"matched_positive": matched_positive})
            continue

        digest = hashlib.sha1(json.dumps(
            {"conditions": signature}, sort_keys=True, default=str,
        ).encode("utf-8"), usedforsecurity=False).hexdigest()[:12]
        proposal_id = f"sx-rule-{digest}"
        severity = max(
            (str(ev.get("severity") or "MEDIUM").upper() for ev in group),
            key=lambda item: _SEVERITY_ORDER.get(item, 2),
        )
        alert_ids = [ev.get("id") for ev in group if ev.get("id") is not None]
        timestamps = sorted(
            ts for ev in group if (ts := _parse_ts(ev.get("timestamp"))) is not None
        )
        mitre = _extract_mitre(group)
        parent_label = parent or "unknown parent"
        conditions_summary = ", ".join(
            f"{cond['target_field']} {cond['operator']} {cond['pattern']}"
            for cond in conditions
        )
        title = f"Repeated {process} activity from {parent_label}"
        validation = {
            "broad_applicability": True,
            "gate": "pass",
            "positive_events": support,
            "positive_matched": matched_positive,
            "distinct_agents": distinct_agents,
            "distinct_days": distinct_days,
            "agents_sample": agents[:10],
            "days_sample": days[:10],
            "negative_controls": len(negatives),
            "negative_matches": 0,
            "volatile_literals": [],
            "duplicate_of_rule_id": None,
            "conditions_count": len(conditions),
            "explanation": (
                f"Matched {matched_positive}/{support} events across "
                f"{distinct_agents} host(s) and {distinct_days} day(s); "
                f"0/{len(negatives)} benign controls matched; "
                "conditions contain no exact IP, domain, hash or user."
            ),
        }
        proposal = {
            "id": proposal_id,
            "schema": PROPOSAL_SCHEMA,
            "status": "proposed",
            "title": title[:255],
            "description": (
                f"SentinelX observed {support} similar {group[0].get('event_type')} alerts "
                f"for {process} (parent {parent_label}). Proposed rule: {conditions_summary}."
            )[:2000],
            "conditions": condition_payload,
            "target_field": conditions[0]["target_field"],
            "pattern": conditions[0]["pattern"],
            "severity": severity,
            **mitre,
            "support": {
                "events": support,
                "alert_ids": alert_ids[:50],
                "distinct_agents": distinct_agents,
                "distinct_days": distinct_days,
                "first_seen": timestamps[0].isoformat() if timestamps else None,
                "last_seen": timestamps[-1].isoformat() if timestamps else None,
            },
            "validation": validation,
            "evidence": {
                "process_name": process,
                "parent_process_name": parent or None,
                "event_type": group[0].get("event_type"),
                "sample_alert_ids": alert_ids[:10],
                "sample_command_lines": [
                    _text(ev.get("command_line"))[:300] for ev in group[:3]
                    if ev.get("command_line")
                ],
                "path_markers": path_markers,
                "command_generalized": bool(command_pattern),
            },
            "created_at": current.isoformat(),
            "created_by": "sentinelx",
            "review": {
                "required": True,
                "approved_by": None,
                "approved_at": None,
                "rule_id": None,
                "reason": None,
            },
        }
        proposals.append(proposal)

    proposals.sort(key=lambda item: (
        -item["support"]["events"],
        -item["support"]["distinct_agents"],
        item["id"],
    ))
    return {
        "schema": PROPOSALS_SCHEMA,
        "generated_at": current.isoformat(),
        "stats": {
            "alerts_considered": len(events),
            "false_positive_alerts": len(fp_events),
            "clusters": len(clusters),
            "proposals": len(proposals),
            "rejected": sum(rejection_counts.values()),
            "rejection_reasons": dict(rejection_counts),
            "negative_controls": len(negatives),
            "min_support": MIN_SUPPORT,
            "min_distinct_hosts": MIN_DISTINCT_HOSTS,
            "min_distinct_days": MIN_DISTINCT_DAYS,
        },
        "items": proposals,
        "rejections": rejections,
    }


def _stored_payload(raw_value: str) -> Dict[str, Any]:
    if not raw_value:
        return {}
    try:
        parsed = json.loads(raw_value)
    except (TypeError, ValueError):
        logger.warning("Ignoring malformed %s AppSetting value", PROPOSALS_SETTING_KEY)
        return {}
    return parsed if isinstance(parsed, dict) else {}


async def _get_setting(db: AsyncSession) -> Optional[AppSetting]:
    return (
        await db.execute(select(AppSetting).where(AppSetting.key == PROPOSALS_SETTING_KEY))
    ).scalars().first()


async def scan_rule_proposals(
    db: AsyncSession,
    *,
    now: Optional[datetime] = None,
    commit: bool = True,
) -> Dict[str, Any]:
    """Read recent alerts, validate clusters and persist proposals."""
    current = now or datetime.now(timezone.utc)
    cutoff = current - timedelta(days=WINDOW_DAYS)
    alerts = list((await db.execute(
        select(Alert)
        .where(Alert.timestamp >= cutoff)
        .order_by(Alert.timestamp.desc(), Alert.id.desc())
        .limit(MAX_ALERTS)
    )).scalars().all())
    alert_ids = [getattr(alert, "id", None) for alert in alerts if getattr(alert, "id", None) is not None]
    dispositions = await alert_lifecycle.latest_dispositions(db, alert_ids)
    false_positive_ids = {
        str(alert_id) for alert_id, disposition in dispositions.items()
        if _norm((disposition or {}).get("disposition")) == "false_positive"
    }
    existing_rules = list((await db.execute(select(CustomRule))).scalars().all())
    generated = generate_rule_proposals(
        alerts,
        false_positive_ids=false_positive_ids,
        existing_rules=existing_rules,
        now=current,
    )
    row = await _get_setting(db)
    stored = _stored_payload(row.value if row else "")
    previous = {
        str(item.get("id")): item for item in stored.get("items") or []
        if isinstance(item, dict) and item.get("id")
    }
    merged: Dict[str, Dict[str, Any]] = {}
    for proposal in generated["items"]:
        previous_item = previous.get(proposal["id"])
        if previous_item and previous_item.get("status") in ("approved", "rejected"):
            proposal["status"] = previous_item["status"]
            proposal["review"] = previous_item.get("review") or proposal["review"]
        merged[proposal["id"]] = proposal
    # Keep approved proposals even if no longer in the latest window.
    for proposal_id, previous_item in previous.items():
        if previous_item.get("status") == "approved" and proposal_id not in merged:
            merged[proposal_id] = previous_item
    items = sorted(
        merged.values(),
        key=lambda item: str(item.get("created_at") or ""),
        reverse=True,
    )[:MAX_PROPOSALS]
    payload = {
        "schema": PROPOSALS_SCHEMA,
        "generated_at": current.isoformat(),
        "last_scan_at": current.isoformat(),
        "stats": generated["stats"],
        "items": items,
        "rejections": generated["rejections"],
    }
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str)
    if row:
        row.value = encoded
        row.updated_at = current
    else:
        db.add(AppSetting(
            key=PROPOSALS_SETTING_KEY, value=encoded, updated_at=current,
        ))
    await db.flush()
    if commit:
        await db.commit()
    return payload


async def list_rule_proposals(
    db: AsyncSession, *, status: Optional[str] = None,
) -> Dict[str, Any]:
    row = await _get_setting(db)
    payload = _stored_payload(row.value if row else "")
    items = [
        item for item in payload.get("items") or []
        if isinstance(item, dict) and (not status or _norm(item.get("status")) == _norm(status))
    ]
    return {
        "schema": PROPOSALS_SCHEMA,
        "generated_at": payload.get("generated_at"),
        "last_scan_at": payload.get("last_scan_at"),
        "stats": payload.get("stats") or {},
        "items": items,
        "rejections": payload.get("rejections") or [],
        "items_total": len(payload.get("items") or []),
    }


async def approve_rule_proposal(
    db: AsyncSession,
    proposal_id: str,
    *,
    actor_id: Optional[int],
    actor_username: str,
    activate: bool = False,
    reason: Optional[str] = None,
    commit: bool = True,
) -> Tuple[Dict[str, Any], Optional[CustomRule]]:
    """Create a CustomRule from a validated proposal (inactive by default)."""
    row = await _get_setting(db)
    payload = _stored_payload(row.value if row else "")
    items = payload.get("items") if isinstance(payload.get("items"), list) else []
    target = next(
        (item for item in items if isinstance(item, dict) and item.get("id") == proposal_id),
        None,
    )
    if target is None:
        raise KeyError(proposal_id)
    if target.get("status") == "approved" and target.get("review", {}).get("rule_id"):
        return target, None
    validation = target.get("validation") if isinstance(target.get("validation"), dict) else {}
    if not validation.get("broad_applicability") or validation.get("negative_matches"):
        raise ValueError("proposal is not validated for broad applicability")
    conditions = target.get("conditions") if isinstance(target.get("conditions"), dict) else None
    if not conditions or not isinstance(conditions.get("conditions"), list):
        raise ValueError("proposal has no conditions")
    from datetime import datetime as _dt
    now = _dt.now(timezone.utc)
    rule = CustomRule(
        name=f"SentinelX: {target.get('title') or proposal_id}"[:255],
        description=(
            f"{target.get('description') or ''}\n"
            f"Validation: {validation.get('explanation') or ''}\n"
            f"Proposal: {proposal_id}"
        )[:4000],
        target_field=str(target.get("target_field") or conditions["conditions"][0]["target_field"])[:100],
        pattern=str(target.get("pattern") or conditions["conditions"][0]["pattern"])[:500],
        severity=str(target.get("severity") or "MEDIUM").upper()[:20],
        is_active=bool(activate),
        mitre_tactic_id=target.get("mitre_tactic_id"),
        mitre_tactic=target.get("mitre_tactic"),
        mitre_technique_id=target.get("mitre_technique_id"),
        mitre_technique=target.get("mitre_technique"),
        logic_type="and",
        conditions=conditions,
        whitelist=None,
        auto_remediation=None,
    )
    db.add(rule)
    await db.flush()
    target["status"] = "approved"
    target["review"] = {
        "required": True,
        "approved_by": actor_username,
        "approved_by_id": actor_id,
        "approved_at": now.isoformat(),
        "rule_id": rule.id,
        "active": bool(activate),
        "reason": (reason or "")[:500] or None,
    }
    payload["items"] = items
    if row:
        row.value = json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str)
        row.updated_by = actor_id
        row.updated_at = now
    else:
        db.add(AppSetting(
            key=PROPOSALS_SETTING_KEY,
            value=json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str),
            updated_by=actor_id, updated_at=now,
        ))
    await db.flush()
    if commit:
        await db.commit()
    return target, rule


async def refresh_rule_proposals(db: AsyncSession, *, force: bool = False) -> Optional[Dict[str, Any]]:
    """Automatic bounded refresh used by the existing 15s enrichment loop."""
    global _last_auto_scan
    import time as _time
    now_mono = _time.monotonic()
    if not force and _last_auto_scan and (now_mono - _last_auto_scan) < AUTO_SCAN_INTERVAL_S:
        return None
    _last_auto_scan = now_mono
    return await scan_rule_proposals(db, commit=True)


def reset_auto_scan_state() -> None:
    global _last_auto_scan
    _last_auto_scan = 0.0
