"""Evidence-based alert resolution diagnosis.

Resolve used to be a triage boolean: it could close an alert without saying
why, and a bulk resolve closed everything that had no blocked remediation.
This module adds a read-only diagnosis used by the resolve API, the resolution
plan endpoint and the evidence-based batch workflow.

The diagnosis never mutates remediation, firewall/DNS policy, suppressions or
alert state. It answers four operational questions:

* is there an unverified remediation blocking closure?
* is this alert a duplicate of another open alert with the same signature?
* is it an old alert with no recurrence, or a rejected/low-quality detection?
* is it a telemetry spike that recovered, or an active threat?

Closure stays an explicit operator action. The evidence snapshot is written to
the audit log, and an alert with a clearly active corroborated risk requires
an explicit confirmation. No suppression or muting is created implicitly.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import Alert, Incident, IncidentAlert, Telemetry, ThreatReport
from app.services import alert_lifecycle

RESOLUTION_SCHEMA = "aegis-alert-resolution-v1"
STALE_AFTER_HOURS = 72
DUPLICATE_WINDOW_HOURS = 24
SPIKE_MIN_AGE_MINUTES = 5
ACTIVE_WINDOW_HOURS = 24
_MAX_POOL = 2000
_BAD_QUALITY_PREFIXES = ("degraded", "partial", "sampled", "missing", "incomplete")
_CLOSED_INCIDENT_STATES = ("resolved", "closed")


def _utc(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        raw = str(value).strip()
        if not raw:
            return None
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _evidence(alert: Alert) -> Dict[str, Any]:
    ev = getattr(alert, "evidence", None)
    return ev if isinstance(ev, dict) else {}


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _signature(alert: Alert) -> str:
    ev = _evidence(alert)
    first_rule = None
    rules = ev.get("rules")
    if isinstance(rules, list) and rules and isinstance(rules[0], dict):
        first_rule = rules[0].get("id")
    rule_id = first_rule or ev.get("rule_id") or ""
    metric = ev.get("metric") or ""
    source = ev.get("source") or ""
    kind = ev.get("kind") or ev.get("trigger") or ""
    process = _norm(getattr(alert, "process_name", None)) or "unknown"
    return "|".join([
        _norm(getattr(alert, "event_type", None)) or "unknown",
        process,
        _norm(rule_id),
        _norm(metric),
        _norm(source),
        _norm(kind),
    ])


def _quality_issue(alert: Alert) -> Optional[str]:
    ev = _evidence(alert)
    quality = _norm(ev.get("quality"))
    if quality and (quality.startswith(_BAD_QUALITY_PREFIXES) or "degraded" in quality):
        return f"sensor_quality:{quality[:64]}"
    if ev.get("flow_truncated"):
        return "flow_truncated"
    flow = ev.get("flow") if isinstance(ev.get("flow"), dict) else {}
    if ev.get("flow_loopback") or flow.get("loopback"):
        return "loopback_only"
    for source in (ev, flow):
        if not isinstance(source, dict):
            continue
        q = _norm(source.get("quality"))
        if q and (q.startswith(_BAD_QUALITY_PREFIXES) or "degraded" in q):
            return f"sensor_quality:{q[:64]}"
        state = _norm(source.get("flow_state"))
        if state in ("closed", "failed", "reset", "rejected", "denied", "timeout", "expired"):
            if source.get("flow_bytes") is None or source.get("flow_packets") is None:
                return "closed_without_payload"
    for key in ("flow_bytes", "flow_packets"):
        value = ev.get(key)
        if value is not None and not isinstance(value, bool):
            try:
                if int(value) == 0:
                    return "zero_payload"
            except (TypeError, ValueError):
                pass
    return None


def _false_positive_disposition(disposition: Optional[Dict[str, Any]]) -> bool:
    return _norm((disposition or {}).get("disposition")) == "false_positive"


def _true_positive_disposition(disposition: Optional[Dict[str, Any]]) -> bool:
    return _norm((disposition or {}).get("disposition")) == "true_positive"


_PERSISTENCE_TECHNIQUE_PREFIXES = (
    "T1547", "T1053", "T1543", "T1546", "T1037", "T1112", "T1136", "T1098",
)
_PERSISTENCE_MARKERS = (
    ("persistence", "persistence_rule"),
    ("run key", "run_key"),
    ("runkey", "run_key"),
    ("currentversion\\run", "run_key"),
    ("currentversion/run", "run_key"),
    ("autorun", "autorun"),
    ("autostart", "autostart"),
    ("startup", "startup"),
    ("schtasks", "scheduled_task"),
    ("scheduled task", "scheduled_task"),
    ("crontab", "crontab"),
    ("systemd", "systemd_unit"),
    ("rc.local", "rc_local"),
    ("launchd", "launchd"),
    ("reg add", "registry_add"),
    ("sc create", "service_create"),
    ("new service", "service_create"),
    ("windows service", "service_create"),
    ("login item", "login_item"),
    ("bcdedit", "boot_config"),
)
_MALWARE_MARKERS = (
    ("known attack tool", "known_attack_tool"),
    ("mimikatz", "credential_dumping"),
    ("credential dump", "credential_dumping"),
    ("lsass access", "credential_dumping"),
    ("ransomware", "ransomware"),
    ("trojan", "trojan"),
    ("backdoor", "backdoor"),
    ("webshell", "webshell"),
    ("reverse shell", "reverse_shell"),
    ("bind shell", "reverse_shell"),
    ("encoded command", "encoded_command"),
    ("encodedcommand", "encoded_command"),
    ("-enc", "encoded_command"),
    ("frombase64", "encoded_command"),
    ("downloadstring", "download_cradle"),
    ("downloadfile", "download_cradle"),
    ("double extension", "double_extension"),
    ("defense evasion", "defense_evasion"),
    ("yara", "yara_match"),
    ("malware", "malware"),
)
_SUSPICIOUS_PATH_RE = re.compile(
    r"(?:^|[/\\])(?:temp|tmp|appdata|downloads|public|programdata|dev/shm)(?:[/\\]|$)",
    re.IGNORECASE,
)


def _collect_rule_texts(alert: Alert) -> List[str]:
    ev = _evidence(alert)
    parts: List[str] = [str(getattr(alert, "description", None) or "")]
    for key in ("rule_id", "rule_name", "source", "tag", "technique",
                "verdict", "summaries", "signals"):
        value = ev.get(key)
        if isinstance(value, str):
            parts.append(value)
    rules = ev.get("rules")
    if isinstance(rules, list):
        for rule in rules:
            if isinstance(rule, dict):
                parts.extend(str(rule.get(k) or "") for k in (
                    "rule_id", "id", "description", "name", "confidence",
                ))
            elif isinstance(rule, str):
                parts.append(rule)
    for key in ("behavioral_tags", "tags"):
        tags = ev.get(key)
        if isinstance(tags, list):
            parts.extend(str(tag) for tag in tags)
    return [part for part in parts if part]


def _malware_assessment(
    alert: Alert,
    reports: Iterable[ThreatReport],
    osint_signal: Optional[str],
) -> Dict[str, Any]:
    ev = _evidence(alert)
    texts = _collect_rule_texts(alert)
    blob = " ".join(texts).lower()
    try:
        blob += " " + json.dumps(ev, default=str, ensure_ascii=False).lower()
    except Exception:
        pass
    command_line = str(
        ev.get("command_line") or ev.get("commandLine") or ev.get("cmdline") or ""
    )
    if not command_line:
        command_line = str(getattr(alert, "description", None) or "")
    cmd = command_line.lower()
    path = str(getattr(alert, "process_path", None) or ev.get("process_path") or "")
    technique_ids: List[str] = []
    for source in (
        getattr(alert, "mitre_technique_id", None),
        ev.get("mitre_technique_id"),
        ev.get("technique_id"),
    ):
        if source:
            technique_ids.append(str(source).upper())
    rules = ev.get("rules")
    if isinstance(rules, list):
        for rule in rules:
            if isinstance(rule, dict):
                tid = rule.get("technique_id") or rule.get("mitre_technique_id")
                if tid:
                    technique_ids.append(str(tid).upper())

    persistence: List[str] = []
    for tid in technique_ids:
        if any(tid.startswith(prefix) for prefix in _PERSISTENCE_TECHNIQUE_PREFIXES):
            persistence.append(f"mitre:{tid}")
    for marker, label in _PERSISTENCE_MARKERS:
        if marker in blob or marker in cmd:
            persistence.append(label)
    for key in ("persistence", "autorun", "scheduled_task", "registry_key",
                "service_name", "startup", "startup_entry"):
        value = ev.get(key)
        if value:
            persistence.append(f"evidence:{key}")
    samples = ev.get("persistence_samples") or ev.get("persistence_indicators")
    if isinstance(samples, list):
        for sample in samples[:10]:
            if sample:
                persistence.append(str(sample)[:160])
    persistence = list(dict.fromkeys(persistence))

    malware: List[str] = []
    if osint_signal:
        malware.append(osint_signal)
    verdict = ev.get("verdict") if isinstance(ev.get("verdict"), dict) else {}
    if _norm(verdict.get("label")) in ("malicious", "suspicious"):
        malware.append(f"verdict:{_norm(verdict.get('label'))}")
    for report in reports:
        data = report.osint_data if isinstance(report.osint_data, dict) else {}
        label = _norm(data.get("label"))
        if label in ("malicious", "suspicious"):
            malware.append(f"threat_report:{label}")
    if ev.get("yara_matches") or ev.get("yara") or _norm(ev.get("source")) == "yara":
        malware.append("yara_match")
    for marker, label in _MALWARE_MARKERS:
        if marker in blob or marker in cmd:
            malware.append(label)
    tags = ev.get("behavioral_tags") or ev.get("tags") or []
    if isinstance(tags, list):
        for tag in tags:
            upper = str(tag).upper()
            if any(word in upper for word in (
                "SUSPICIOUS", "MALWARE", "PERSIST", "AUTOSTART", "SCHEDULED_TASK",
                "SERVICE_CREATED", "ENCODED", "HIDDEN", "CREDENTIAL", "INJECTION",
            )):
                malware.append(f"behavioral_tag:{str(tag)[:64]}")
    execution: List[str] = []
    if path and _SUSPICIOUS_PATH_RE.search(path.replace("\\", "/")):
        execution.append("suspicious_path")
    if _norm(ev.get("signature")) and _norm(ev.get("signature")) not in (
        "authenticode-trusted", "trusted", "valid", "signed",
    ):
        execution.append("untrusted_signature")
    if cmd and any(marker in cmd for marker in (
        "powershell", "cmd.exe", "wscript", "mshta", "certutil", "bitsadmin",
        "schtasks", "reg add", "sc create", "curl ", "wget ", "frombase64",
        "/tmp/", "\\temp\\", "appdata", "currentversion\\run",  # nosec B108
    )):
        execution.append("suspicious_command_line")
    if ev.get("file_hash") and (execution or persistence):
        execution.append("binary_hash_observed")
    malware = list(dict.fromkeys(malware))
    execution = list(dict.fromkeys(execution))
    severity = (_norm(alert.severity) or "low").upper()
    suspected = bool(
        (malware and (persistence or execution or severity in ("HIGH", "CRITICAL")))
        or (persistence and (execution or severity in ("HIGH", "CRITICAL")))
    )
    return {
        "suspected_malware": suspected,
        "has_persistence": bool(persistence),
        "malware_indicators": malware[:20],
        "persistence_indicators": persistence[:20],
        "execution_indicators": execution[:20],
        "technique_ids": list(dict.fromkeys(technique_ids))[:20],
        "confidence": (
            "high" if malware and persistence
            else "medium" if suspected
            else "low"
        ),
    }


def _containment_plan(
    alert: Alert,
    protection: Dict[str, Any],
    assessment: Dict[str, Any],
    severity: str,
) -> Dict[str, Any]:
    if protection.get("protected"):
        return {
            "eligible": False,
            "requires_confirmation": False,
            "blocked_reason": "protected_system_process",
            "actions": [],
        }
    if not assessment.get("suspected_malware"):
        return {
            "eligible": False,
            "requires_confirmation": False,
            "blocked_reason": "no_malware_or_persistence_evidence",
            "actions": [],
        }
    has_pid = bool(getattr(alert, "pid", None))
    actions: List[Dict[str, Any]] = []
    def add(action: str, label: str, reason: str, *, optional: bool = False) -> None:
        actions.append({
            "action": action,
            "label": label,
            "reason": reason,
            "order": len(actions) + 1,
            "requires_approval": True,
            "optional": optional,
            "available": has_pid if action in (
                "collect_ioc", "quarantine_binary", "kill_process_tree",
            ) else True,
        })
    if has_pid:
        add("collect_ioc", "Collect process and binary indicators",
            "; ".join(assessment.get("malware_indicators") or [])[:500])
        add("quarantine_binary", "Quarantine the suspicious binary",
            "preserve evidence before termination")
    add("kill_process_tree", "Stop the malicious process and child tree",
        "malware/persistence detected; stops re-spawns", optional=False)
    if not has_pid:
        actions = [item for item in actions if item["action"] != "kill_process_tree"]
    add("remove_persistence", "Remove persistence entries",
        "; ".join(assessment.get("persistence_indicators") or ["malware persistence"])[:500])
    if severity in ("HIGH", "CRITICAL") and assessment.get("has_persistence"):
        add("isolate_host", "Isolate the host if lateral movement is suspected",
            "high-severity malware with persistence", optional=True)
    eligible = bool(actions) and not bool(getattr(alert, "is_resolved", False))
    return {
        "eligible": eligible,
        "requires_confirmation": bool(actions),
        "blocked_reason": None if eligible else ("alert_already_resolved" if actions else "no_executable_target"),
        "actions": actions,
    }


def _osint_signal(alert: Alert, reports: Iterable[ThreatReport]) -> Optional[str]:
    ev = _evidence(alert)
    verdict = ev.get("verdict") if isinstance(ev.get("verdict"), dict) else {}
    label = _norm(verdict.get("label"))
    if label in ("malicious", "suspicious"):
        return f"verdict:{label}"
    for report in reports:
        data = report.osint_data if isinstance(report.osint_data, dict) else {}
        rlabel = _norm(data.get("label"))
        if rlabel in ("malicious", "suspicious"):
            return f"threat_report:{rlabel}"
        if _norm(report.confidence) in ("high", "confirmed") and _norm(report.summary).find("malicious") >= 0:
            return "threat_report:malicious_summary"
    return None


def _metric_matches(metric: str, name: str) -> bool:
    metric = _norm(metric)
    name = _norm(name)
    return bool(metric and name and (name in metric or metric in name))


def _telemetry_diagnosis(
    alert: Alert,
    samples: List[Telemetry],
    now: datetime,
) -> Dict[str, Any]:
    ev = _evidence(alert)
    if _norm(alert.event_type) != "statistical_anomaly":
        return {"applicable": False}
    metric = str(ev.get("metric") or "")
    alert_ts = _utc(alert.timestamp)
    value_raw = ev.get("value")
    try:
        alert_value = float(value_raw) if value_raw is not None else None
    except (TypeError, ValueError):
        alert_value = None
    absolute_raw = ev.get("absolute_threshold")
    try:
        absolute = float(absolute_raw) if absolute_raw is not None else None
    except (TypeError, ValueError):
        absolute = None
    if absolute is None:
        if "cpu" in metric.lower():
            absolute = 85.0
        elif "ram" in metric.lower() or "memory" in metric.lower():
            absolute = 90.0
    after: List[Dict[str, Any]] = []
    for sample in samples:
        ts = _utc(getattr(sample, "timestamp", None))
        if ts is None or (alert_ts is not None and ts <= alert_ts):
            continue
        name = "cpu_usage" if _metric_matches(metric, "cpu") else (
            "ram_usage" if _metric_matches(metric, "ram") or _metric_matches(metric, "memory") else ""
        )
        raw = getattr(sample, name, None) if name else None
        try:
            val = float(raw) if raw is not None else None
        except (TypeError, ValueError):
            val = None
        if val is not None:
            after.append({"timestamp": ts.isoformat(), "value": val})
    after.sort(key=lambda item: item["timestamp"])
    latest = after[-1]["value"] if after else None
    recovered = bool(
        latest is not None
        and absolute is not None
        and latest < absolute
        and (alert_value is None or latest < alert_value - 5.0)
    )
    still_high = bool(latest is not None and absolute is not None and latest >= absolute)
    age_minutes = 0.0
    if alert_ts is not None:
        age_minutes = max(0.0, (now - alert_ts).total_seconds() / 60.0)
    return {
        "applicable": True,
        "metric": metric,
        "alert_value": alert_value,
        "absolute_threshold": absolute,
        "latest_value": latest,
        "samples_after": len(after),
        "latest_sample_at": after[-1]["timestamp"] if after else None,
        "recovered": recovered,
        "still_high": still_high,
        "age_minutes": round(age_minutes, 1),
        "corroborated": bool(ev.get("corroborated")),
        "host_wide": _norm(ev.get("context")) == "host-wide" or not bool(ev.get("corroborated")),
    }


async def _unresolved_pool(db: AsyncSession) -> List[Alert]:
    rows = (await db.execute(
        select(Alert)
        .where((Alert.is_resolved == False) | (Alert.is_resolved == None))  # noqa: E711
        .order_by(Alert.timestamp.desc(), Alert.id.desc())
        .limit(_MAX_POOL)
    )).scalars().all()
    return list(rows)


async def _diagnose_one(
    db: AsyncSession,
    alert: Alert,
    *,
    now: datetime,
    pool: Optional[List[Alert]] = None,
    stale_after_hours: int = STALE_AFTER_HOURS,
    duplicate_window_hours: int = DUPLICATE_WINDOW_HOURS,
) -> Dict[str, Any]:
    evidence = _evidence(alert)
    alert_ts = _utc(alert.timestamp) or now
    age_seconds = max(0, int((now - alert_ts).total_seconds()))
    age_hours = round(age_seconds / 3600.0, 2)
    severity = (_norm(alert.severity) or "low").upper()
    signature = _signature(alert)

    remediation = await alert_lifecycle.remediation_evidence(db, [alert.id])
    blockers = alert_lifecycle.remediation_blockers(remediation)
    disposition = await alert_lifecycle.latest_disposition(db, alert.id)

    if pool is None:
        siblings = (await db.execute(
            select(Alert).where(
                Alert.agent_id == alert.agent_id,
                Alert.id != alert.id,
                (Alert.is_resolved == False) | (Alert.is_resolved == None),  # noqa: E711
            ).order_by(Alert.timestamp.desc(), Alert.id.desc()).limit(200)
        )).scalars().all()
    else:
        siblings = [
            item for item in pool
            if item.id != alert.id and str(item.agent_id) == str(alert.agent_id)
        ]
    window = timedelta(hours=max(1, int(duplicate_window_hours)))
    duplicates: List[Alert] = []
    for sibling in siblings:
        if _signature(sibling) != signature:
            continue
        sibling_ts = _utc(sibling.timestamp) or now
        if abs((sibling_ts - alert_ts).total_seconds()) <= window.total_seconds():
            duplicates.append(sibling)
    duplicates.sort(key=lambda item: (_utc(item.timestamp) or now, item.id), reverse=True)
    newest_sibling = duplicates[0] if duplicates else None
    is_canonical = newest_sibling is None or (
        (_utc(alert.timestamp) or now, alert.id)
        >= (_utc(newest_sibling.timestamp) or now, newest_sibling.id)
    )
    newer_same_signature = [
        sibling for sibling in duplicates
        if (_utc(sibling.timestamp) or now, sibling.id) > (alert_ts, alert.id)
    ]
    canonical_id = None if is_canonical else newest_sibling.id
    duplicate_ids = [sibling.id for sibling in duplicates]
    stale = age_hours >= max(1, int(stale_after_hours))
    recurrence = len(newer_same_signature) > 0

    samples: List[Telemetry] = []
    if _norm(alert.event_type) == "statistical_anomaly":
        samples = list((await db.execute(
            select(Telemetry)
            .where(Telemetry.device_id == alert.agent_id)
            .order_by(Telemetry.timestamp.desc())
            .limit(50)
        )).scalars().all())
    spike = _telemetry_diagnosis(alert, samples, now)

    reports = list((await db.execute(
        select(ThreatReport).where(ThreatReport.alert_id == alert.id)
        .order_by(ThreatReport.created_at.desc()).limit(5)
    )).scalars().all())
    osint_signal = _osint_signal(alert, reports)
    from app.services.system_processes import classify_alert_process
    protection = classify_alert_process(alert)
    assessment = _malware_assessment(alert, reports, osint_signal)
    containment = _containment_plan(alert, protection, assessment, severity)

    incident_rows = (await db.execute(
        select(Incident.id, Incident.status, Incident.title)
        .join(IncidentAlert, IncidentAlert.incident_id == Incident.id)
        .where(IncidentAlert.alert_id == alert.id)
    )).all()
    open_incidents = [
        {"id": row[0], "status": row[1], "title": row[2]}
        for row in incident_rows
        if _norm(row[1]) not in _CLOSED_INCIDENT_STATES
    ]

    quality_issue = _quality_issue(alert)
    fp_disposition = _false_positive_disposition(disposition)
    tp_disposition = _true_positive_disposition(disposition)
    confidence = _norm(evidence.get("confidence"))
    first_rules = evidence.get("rules") if isinstance(evidence.get("rules"), list) else []
    rule_confidence = ""
    if first_rules and isinstance(first_rules[0], dict):
        rule_confidence = _norm(first_rules[0].get("confidence"))
    confidence = confidence or rule_confidence
    recent = age_hours <= ACTIVE_WINDOW_HOURS
    corroborated_high = (
        severity in ("HIGH", "CRITICAL")
        and (confidence in ("high", "critical") or bool(evidence.get("corroborated")))
        and recent
    )
    active_signals: List[str] = []
    if tp_disposition:
        active_signals.append("disposition_true_positive")
    if osint_signal:
        active_signals.append(osint_signal)
    if corroborated_high and not quality_issue and not fp_disposition:
        active_signals.append("high_confidence_recent")
    if open_incidents:
        active_signals.append("linked_open_incident")
    if assessment.get("suspected_malware"):
        active_signals.append("suspected_malware")
    if assessment.get("has_persistence"):
        active_signals.append("malware_persistence")
    protected_benign = bool(
        protection.get("protected")
        and not assessment.get("suspected_malware")
        and not osint_signal
        and not tp_disposition
    )

    reasons: List[str] = []
    if blockers:
        recommendation = "blocked_unverified_remediation"
        reasons.append("unverified_remediation")
    elif protected_benign:
        recommendation = "close_safe"
        reasons.append(
            "protected_system_process:"
            f"{protection.get('name') or _norm(alert.process_name)}:{protection.get('reason') or 'trusted'}"
        )
    elif active_signals:
        recommendation = "needs_investigation"
        reasons.extend(active_signals)
    elif fp_disposition:
        recommendation = "close_safe"
        reasons.append("false_positive_disposition")
    elif quality_issue and not tp_disposition:
        recommendation = "close_safe"
        reasons.append(f"untrusted_detection:{quality_issue}")
    elif canonical_id is not None:
        recommendation = "close_safe"
        reasons.append(f"duplicate_of_alert:{canonical_id}")
    elif spike.get("applicable"):
        if spike.get("recovered") and spike.get("age_minutes", 0) >= SPIKE_MIN_AGE_MINUTES:
            recommendation = "close_safe"
            reasons.append("telemetry_spike_recovered")
        elif spike.get("host_wide") and severity in ("LOW", "MEDIUM"):
            recommendation = "close_safe"
            reasons.append("host_wide_telemetry_observation")
        elif spike.get("still_high"):
            recommendation = "needs_investigation"
            reasons.append("telemetry_spike_still_high")
        else:
            recommendation = "manual_review"
            reasons.append("telemetry_spike_unverified")
    elif stale and not recurrence:
        recommendation = "close_safe"
        reasons.append("stale_no_recurrence")
    elif severity == "CRITICAL":
        recommendation = "needs_investigation"
        reasons.append("critical_open")
    else:
        recommendation = "manual_review"
        reasons.append("recent_alert_requires_operator_review")

    # An open incident link is useful context, but the legacy contract allows
    # an operator to resolve the alert first and then close the incident. It is
    # therefore excluded from the confirmation gate.
    confirmation_signals = [
        signal for signal in active_signals if signal != "linked_open_incident"
    ]
    requires_confirmation = bool(confirmation_signals) and recommendation == "needs_investigation"

    proposed_actions: List[Dict[str, Any]] = []
    if blockers:
        proposed_actions.append({
            "action": "verify_remediation",
            "label": "Verify or attest the pending remediation before closing",
            "requires_approval": True,
            "reason": alert_lifecycle.remediation_blocker_summary(blockers),
        })
    if recommendation == "close_safe":
        proposed_actions.append({
            "action": "close_with_evidence",
            "label": "Close this alert with the diagnosis evidence",
            "requires_approval": True,
            "reason": "; ".join(reasons),
        })
    if fp_disposition or quality_issue or recommendation == "close_safe":
        proposed_actions.append({
            "action": "record_false_positive",
            "label": "Record a false-positive disposition (no automatic suppression)",
            "requires_approval": True,
            "reason": "Triage classification is append-only and does not mute detections",
        })
        proposed_actions.append({
            "action": "propose_suppression",
            "label": "Create a scoped, time-limited suppression if the pattern repeats",
            "requires_approval": True,
            "reason": "Suppressions are explicit operator actions with TTL and audit",
        })
    if recommendation in ("needs_investigation", "manual_review"):
        proposed_actions.append({
            "action": "review_evidence",
            "label": "Investigate the alert evidence and linked context",
            "requires_approval": False,
            "reason": "; ".join(reasons),
        })
    if containment.get("eligible"):
        action_names = [item["action"] for item in containment.get("actions") or []]
        proposed_actions.append({
            "action": "request_containment",
            "label": "Request approval-gated containment: " + ", ".join(action_names),
            "requires_approval": True,
            "requires_confirmation": True,
            "reason": "; ".join(
                str(item) for item in (
                    assessment.get("malware_indicators") or []
                ) + (assessment.get("persistence_indicators") or [])
            )[:500] or "suspected malware/persistence",
            "containment_actions": action_names,
            "note": "No command is sent by resolve; each action needs explicit confirmation and approval.",
        })
    if protection.get("protected"):
        proposed_actions.append({
            "action": "verify_system_process",
            "label": "Verified OS process baseline: destructive actions are blocked",
            "requires_approval": False,
            "reason": f"{protection.get('name')}: {protection.get('reason')}",
        })
    if severity in ("HIGH", "CRITICAL") and recommendation == "close_safe":
        proposed_actions.append({
            "action": "tune_detection",
            "label": "Propose a detection tuning or exception for this benign pattern",
            "requires_approval": True,
            "reason": "Repeated benign patterns should become a reviewed rule change",
        })

    return {
        "schema": RESOLUTION_SCHEMA,
        "generated_at": now.isoformat(),
        "alert_id": alert.id,
        "agent_id": str(alert.agent_id),
        "event_type": alert.event_type,
        "severity": severity,
        "signature": signature,
        "age_hours": age_hours,
        "stale": stale,
        "disposition": disposition,
        "remediation_evidence": remediation[:20],
        "remediation_blockers": blockers,
        "duplicates": {
            "count": len(duplicates),
            "ids": duplicate_ids[:50],
            "canonical_alert_id": canonical_id,
            "newer_same_signature_count": len(newer_same_signature),
            "window_hours": max(1, int(duplicate_window_hours)),
        },
        "telemetry": spike,
        "quality_issue": quality_issue,
        "osint_signal": osint_signal,
        "threat_reports": len(reports),
        "open_incidents": open_incidents,
        "system_process": protection,
        "malware": assessment,
        "containment": containment,
        "active_signals": active_signals,
        "recommendation": recommendation,
        "reasons": reasons,
        "requires_confirmation": requires_confirmation,
        "proposed_actions": proposed_actions,
        "auto_remediation_attempted": False,
        "triage_muted_seconds": 0,
    }


async def diagnose_alert(
    db: AsyncSession,
    alert: Alert,
    *,
    now: Optional[datetime] = None,
    stale_after_hours: int = STALE_AFTER_HOURS,
    duplicate_window_hours: int = DUPLICATE_WINDOW_HOURS,
) -> Dict[str, Any]:
    """Return the read-only diagnosis for one alert."""
    return await _diagnose_one(
        db, alert, now=now or datetime.now(timezone.utc), pool=None,
        stale_after_hours=stale_after_hours, duplicate_window_hours=duplicate_window_hours,
    )


async def diagnose_pool(
    db: AsyncSession,
    alerts: List[Alert],
    *,
    now: Optional[datetime] = None,
    stale_after_hours: int = STALE_AFTER_HOURS,
    duplicate_window_hours: int = DUPLICATE_WINDOW_HOURS,
) -> List[Dict[str, Any]]:
    """Diagnose many alerts against one unresolved pool (avoids N+1 scans)."""
    current = now or datetime.now(timezone.utc)
    if not alerts:
        return []
    pool = list(alerts)
    return [
        await _diagnose_one(
            db, alert, now=current, pool=pool,
            stale_after_hours=stale_after_hours,
            duplicate_window_hours=duplicate_window_hours,
        )
        for alert in alerts
    ]


def eligible_for_scope(diagnosis: Dict[str, Any], scope: str) -> bool:
    """True when a diagnosis may be closed by the evidence-based batch workflow."""
    if diagnosis.get("remediation_blockers"):
        return False
    if diagnosis.get("recommendation") != "close_safe":
        return False
    reasons = [str(item) for item in diagnosis.get("reasons") or []]
    scope = _norm(scope) or "safe"
    if scope == "safe":
        return True
    if scope == "stale":
        return any(reason == "stale_no_recurrence" for reason in reasons)
    if scope == "duplicates":
        return any(reason.startswith("duplicate_of_alert:") for reason in reasons)
    if scope == "spikes":
        return any(
            reason in (
                "telemetry_spike_recovered",
                "host_wide_telemetry_observation",
            )
            or reason.startswith("untrusted_detection:")
            for reason in reasons
        )
    return False


def compact_evidence(diagnosis: Dict[str, Any], *, reason: str = "",
                     operator_evidence: Any = None) -> Dict[str, Any]:
    """Compact, safe snapshot written to the audit log for each closure."""
    telemetry = diagnosis.get("telemetry") if isinstance(diagnosis.get("telemetry"), dict) else {}
    return {
        "schema": RESOLUTION_SCHEMA,
        "generated_at": diagnosis.get("generated_at"),
        "recommendation": diagnosis.get("recommendation"),
        "reasons": diagnosis.get("reasons") or [],
        "age_hours": diagnosis.get("age_hours"),
        "duplicates": diagnosis.get("duplicates") or {},
        "telemetry": {
            key: telemetry.get(key)
            for key in (
                "applicable", "metric", "alert_value", "absolute_threshold",
                "latest_value", "samples_after", "recovered", "still_high",
                "age_minutes", "host_wide",
            )
            if key in telemetry
        },
        "quality_issue": diagnosis.get("quality_issue"),
        "osint_signal": diagnosis.get("osint_signal"),
        "open_incidents": diagnosis.get("open_incidents") or [],
        "active_signals": diagnosis.get("active_signals") or [],
        "operator_reason": (str(reason).strip()[:2000] or None),
        "operator_evidence_present": operator_evidence is not None,
        "operator_evidence": operator_evidence if isinstance(operator_evidence, dict) else None,
        "auto_remediation_attempted": False,
        "triage_muted_seconds": 0,
    }
