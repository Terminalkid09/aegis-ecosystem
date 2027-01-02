"""SOC normalized entity engine and cross-store pivot/aggregation.

The engine does not duplicate telemetry: it normalizes observables at query
time and pivots over the existing ``siem_events``, ``alerts`` and
``flow_records`` stores. All windows and scans are bounded so a pivot cannot
turn into an unbounded table scan.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlparse

from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.severity import SEV_INFO
from app.database.models import Agent, Alert, FlowRecord, SiemEvent
from app.services import siem_store

ENTITY_TYPES = ("ip", "domain", "hash", "process", "user", "host", "file")
MAX_WINDOW_DAYS = 90
PIVOT_MAX_LIMIT = 500
AGGREGATE_SCAN_LIMIT = 2000
HISTOGRAM_MAX_BUCKETS = 500
DEFAULT_BUCKET_CHOICES = (5, 15, 30, 60, 180, 360, 720, 1440)

_HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$|^[0-9a-f]{96}$|^[0-9a-f]{128}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


# ─── time helpers ─────────────────────────────────────────────────────────────

def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    return as_utc(value).isoformat()


def resolve_window(
    *, hours: Optional[int] = 24, since: Optional[datetime] = None,
    until: Optional[datetime] = None, now: Optional[datetime] = None,
) -> tuple[datetime, datetime]:
    """Resolve and bound a UTC window. Raises ValueError on invalid input."""
    reference = as_utc(now) if now is not None else datetime.now(timezone.utc)
    end = as_utc(until) if until is not None else reference
    if since is not None:
        start = as_utc(since)
        if end < start:
            raise ValueError("since must be before or equal to until")
        if end - start > timedelta(days=MAX_WINDOW_DAYS):
            raise ValueError(f"window too large (max {MAX_WINDOW_DAYS} days)")
    else:
        bounded_hours = max(1, min(int(hours or 24), MAX_WINDOW_DAYS * 24))
        start = end - timedelta(hours=bounded_hours)
    return start, end


# ─── entity normalization ────────────────────────────────────────────────────

def normalize_ip(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    text = str(raw).strip().strip('"\'')
    if not text:
        return None
    if text.startswith("["):
        closing = text.find("]")
        if closing > 1:
            remainder = text[closing + 1:]
            if remainder == "" or (remainder.startswith(":") and remainder[1:].isdigit()):
                text = text[1:closing]
    candidates = [text]
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        if port.isdigit():
            candidates.insert(0, host)
    for candidate in candidates:
        try:
            return str(ip_address(candidate))
        except ValueError:
            continue
    return None


def normalize_domain(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    text = str(raw).strip().strip('"\'')
    if not text:
        return None
    if "://" in text:
        try:
            text = urlparse(text).hostname or ""
        except ValueError:
            return None
    if "@" in text and "." in text:
        text = text.rsplit("@", 1)[-1]
    if text.startswith("*."):
        text = text[2:]
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    if text.count(":") == 1 and not text.startswith(":"):
        maybe_host, _, port = text.partition(":")
        if port.isdigit():
            text = maybe_host
    text = text.rstrip(".").lower()
    if not text or normalize_ip(text):
        return None
    if not _DOMAIN_RE.match(text):
        return None
    return text


def normalize_hash(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    text = str(raw).strip().lower().strip('"\'')
    if text.startswith("0x"):
        text = text[2:]
    for prefix in ("sha256:", "sha1:", "md5:", "sha512:"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    if not _HASH_RE.match(text):
        return None
    return text


def normalize_process(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    text = str(raw).strip().strip('"\'')
    if not text:
        return None
    # Basename on both Windows and POSIX paths without importing OS-specific code.
    text = text.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if not text:
        return None
    if text.lower().endswith(".exe"):
        text = text[:-4]
    text = text.lower()
    if not text or len(text) > 255 or any(ch in text for ch in "\r\n\t"):
        return None
    return text


def normalize_user(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    text = str(raw).strip().strip('"\'')
    if not text:
        return None
    text = text.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if "@" in text:
        text = text.split("@", 1)[0]
    text = text.lower()
    if not text or len(text) > 255 or any(ch in text for ch in "\r\n\t"):
        return None
    return text


def normalize_host(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    text = str(raw).strip().strip('"\'')
    if not text:
        return None
    ip = normalize_ip(text)
    if ip:
        return ip
    text = text.rstrip(".").lower()
    if not text or len(text) > 253 or any(ch in text for ch in " \t\r\n/\\"):
        return None
    return text


def normalize_file(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    text = str(raw).strip().strip('"\'')
    if not text:
        return None
    text = text.replace("\\", "/").lower()
    if len(text) > 1024 or any(ch in text for ch in "\r\n\t"):
        return None
    return text


_NORMALIZERS = {
    "ip": normalize_ip,
    "domain": normalize_domain,
    "hash": normalize_hash,
    "process": normalize_process,
    "user": normalize_user,
    "host": normalize_host,
    "file": normalize_file,
}


def normalize_entity(entity_type: str, raw: Any) -> Optional[str]:
    normalizer = _NORMALIZERS.get((entity_type or "").lower())
    if normalizer is None:
        return None
    return normalizer(raw)


# ─── SQL matching helpers ─────────────────────────────────────────────────────

def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _process_candidates(value: str) -> List[str]:
    return [value, value + ".exe"]


def _normalized_path_column(column):
    return func.lower(func.replace(column, "\\", "/"))


def siem_clauses_for_entity(entity_type: str, value: str) -> List[Any]:
    """SQL clauses matching one normalized entity against SiemEvent columns."""
    if not value:
        return []
    if entity_type == "ip":
        return [
            func.lower(SiemEvent.src_ip) == value,
            func.lower(SiemEvent.dst_ip) == value,
            func.lower(SiemEvent.ip) == value,
        ]
    if entity_type == "domain":
        return [
            func.lower(SiemEvent.domain) == value,
            func.lower(SiemEvent.dns_query) == value,
        ]
    if entity_type == "hash":
        return [func.lower(SiemEvent.file_hash) == value]
    if entity_type == "process":
        clauses = []
        for candidate in _process_candidates(value):
            clauses.extend([
                func.lower(SiemEvent.process_name) == candidate,
                func.lower(SiemEvent.parent_process_name) == candidate,
            ])
            path_col = _normalized_path_column(SiemEvent.process_path)
            clauses.append(path_col.like("%/" + _escape_like(candidate), escape="\\"))
        return clauses
    if entity_type == "user":
        user_col = func.lower(func.replace(SiemEvent.user, "\\", "/"))
        clauses = [user_col == value]
        if "/" not in value and "@" not in value:
            clauses.append(user_col.like("%/" + _escape_like(value), escape="\\"))
            clauses.append(func.lower(SiemEvent.user).like(_escape_like(value) + "@%", escape="\\"))
        return clauses
    if entity_type == "host":
        return [func.lower(SiemEvent.hostname) == value]
    if entity_type == "file":
        path_col = _normalized_path_column(SiemEvent.file_path)
        base = value.rsplit("/", 1)[-1]
        return [
            path_col == value,
            func.lower(SiemEvent.file_name) == base,
            path_col.like("%/" + _escape_like(base), escape="\\"),
        ]
    return []


def siem_clauses_for_entities(entities: Iterable[Dict[str, str]]) -> List[Any]:
    clauses: List[Any] = []
    seen: set[tuple[str, str]] = set()
    for entity in entities:
        etype = str(entity.get("type") or "").lower()
        value = str(entity.get("value") or "")
        key = (etype, value)
        if not value or key in seen:
            continue
        seen.add(key)
        clauses.extend(siem_clauses_for_entity(etype, value))
    return clauses


# ─── observable extraction ───────────────────────────────────────────────────

_SKIP_EVIDENCE_KEYS = {
    "message", "description", "command_line", "commandline", "cmdline",
    "stdout", "stderr", "reason", "note", "notes", "summary", "details",
    "rule_id", "rule_name", "event_id", "process_id", "pid", "parent_pid",
    "ppid", "port", "dst_port", "src_port", "sport", "dport", "count",
    "connection_count", "severity", "risk", "confidence",
}
_EXPLICIT_INDICATOR_KEYS = {
    "indicator", "indicators", "ioc", "iocs", "indicator_value", "value",
    "observable", "observables",
}


def _add_observable(
    out: List[Dict[str, Any]], entity_type: str, raw: Any, key_path: str,
    *, highlight: bool = True,
) -> None:
    if raw is None or isinstance(raw, (dict, list, tuple, set)):
        return
    text = str(raw).strip()
    if not text or len(text) > 1024:
        return
    normalized = normalize_entity(entity_type, text)
    if not normalized:
        return
    out.append({
        "type": entity_type,
        "value": normalized,
        "raw_value": text[:512],
        "key_path": key_path[:200],
        "indicator": True,
        "highlight": bool(highlight),
    })


def _loose_observables(out: List[Dict[str, Any]], raw: Any, key_path: str) -> None:
    if raw is None or isinstance(raw, (dict, list, tuple, set)):
        return
    text = str(raw).strip()
    if not text or len(text) > 1024:
        return
    url = urlparse(text) if "://" in text else None
    if url is not None:
        out.append({
            "type": "url", "value": text[:512], "raw_value": text[:512],
            "key_path": key_path[:200], "indicator": True, "highlight": True,
        })
        hostname = normalize_domain(url.hostname or "")
        if hostname:
            _add_observable(out, "domain", hostname, key_path)
        return
    ip = normalize_ip(text)
    if ip:
        _add_observable(out, "ip", ip, key_path)
        return
    digest = normalize_hash(text)
    if digest:
        _add_observable(out, "hash", digest, key_path)
        return
    file_value = normalize_file(text)
    if file_value and ("/" in text or "\\" in text or "." in file_value):
        _add_observable(out, "file", file_value, key_path)
        return
    domain = normalize_domain(text)
    if domain:
        _add_observable(out, "domain", domain, key_path)


def extract_evidence_observables(evidence: Any) -> List[Dict[str, Any]]:
    """Extract typed, normalized observables from alert evidence JSON.

    Only explicit keys/indicator lists are parsed; free-text fields such as
    ``command_line``/``message`` are never scraped for observables.
    """
    out: List[Dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(etype: str, raw: Any, path: str, highlight: bool = True) -> None:
        before = len(out)
        _add_observable(out, etype, raw, path, highlight=highlight)
        for item in out[before:]:
            key = (item["type"], item["value"], item["key_path"])
            if key in seen:
                out.pop()
            else:
                seen.add(key)

    def walk(value: Any, path: str, key_hint: str = "") -> None:
        if value is None:
            return
        if isinstance(value, dict):
            explicit_type = value.get("type") if isinstance(value.get("type"), str) else None
            if explicit_type and "value" in value:
                alias = explicit_type.strip().lower()
                mapped = {
                    "ipv4": "ip", "ipv6": "ip", "address": "ip", "dns": "domain",
                    "fqdn": "domain", "hostname": "host", "host": "host",
                    "sha256": "hash", "sha1": "hash", "md5": "hash", "sha512": "hash",
                    "filename": "file", "path": "file", "dll": "file",
                    "file_name": "file", "file_path": "file", "module": "file",
                    "process_name": "process", "exe": "process", "comm": "process",
                    "username": "user", "account": "user",
                }.get(alias, alias)
                if mapped in ENTITY_TYPES:
                    add(mapped, value.get("value"), f"{path}.value")
                    return
                _loose_observables(out, value.get("value"), f"{path}.value")
            for key, item in value.items():
                child_path = f"{path}.{key}" if path else str(key)
                walk(item, child_path, str(key).lower())
            return
        if isinstance(value, (list, tuple)):
            for index, item in enumerate(value):
                walk(item, f"{path}[{index}]", key_hint)
            return

        key = key_hint.lower().replace("-", "_")
        if key in _SKIP_EVIDENCE_KEYS or any(
            token in key for token in ("description", "message", "command_line", "cmdline", "stdout", "stderr")
        ):
            return
        if key in {"url", "uri", "uri_string"} or key.endswith("_url"):
            text = str(value).strip()
            if text:
                if "://" in text:
                    out.append({
                        "type": "url", "value": text[:512], "raw_value": text[:512],
                        "key_path": path[:200], "indicator": True, "highlight": True,
                    })
                    hostname = normalize_domain(urlparse(text).hostname or "")
                    if hostname:
                        add("domain", hostname, path)
                else:
                    add("domain", text, path)
            return
        if key in _EXPLICIT_INDICATOR_KEYS:
            _loose_observables(out, value, path)
            return
        if "hash" in key or key in {"sha256", "sha1", "md5", "sha512"}:
            add("hash", value, path)
            return
        if "ip" in key or key in {"remote", "destination", "address", "addr"}:
            add("ip", value, path)
            return
        if key in {"hostname", "host", "computer", "host_name"}:
            add("host", value, path)
            return
        if key in {"domain", "fqdn", "dns", "dns_query", "qname"} or key.endswith("_domain"):
            add("domain", value, path)
            return
        if key in {"processes", "process_list"} and isinstance(value, list):
            return
        if "process" in key or key in {"image", "comm", "exe", "executable"}:
            add("process", value, path)
            if isinstance(value, str) and ("\\" in value or "/" in value):
                add("file", value, path)
            return
        if "user" in key or "account" in key or key in {"owner", "username", "user_name"}:
            add("user", value, path)
            return
        if any(token in key for token in ("file", "path", "module", "dll")):
            add("file", value, path)
            return
        if key in {"name"} and key_hint == "name":
            add("process", value, path)
            return

    walk(evidence, "evidence")
    # Deduplicate by type+value while preserving the first key provenance.
    deduped: Dict[tuple[str, str], Dict[str, Any]] = {}
    for item in out:
        deduped.setdefault((item["type"], item["value"]), item)
    return list(deduped.values())


def _siem_row_entities(row: SiemEvent) -> List[Dict[str, str]]:
    result: List[Dict[str, str]] = []

    def add(etype: str, raw: Any) -> None:
        value = normalize_entity(etype, raw)
        if value:
            result.append({"type": etype, "value": value})

    for etype, raw in (
        ("ip", row.src_ip), ("ip", row.dst_ip), ("ip", row.ip),
        ("domain", row.domain), ("domain", row.dns_query),
        ("hash", row.file_hash), ("process", row.process_name),
        ("process", row.parent_process_name), ("user", row.user),
        ("host", row.hostname), ("file", row.file_path), ("file", row.file_name),
    ):
        add(etype, raw)
    return result


def extract_alert_entities(alert: Alert, hostname: Optional[str] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def add(etype: str, raw: Any, source: str, highlight: bool = False) -> None:
        value = normalize_entity(etype, raw)
        if value:
            out.append({"type": etype, "value": value, "source": source,
                        "raw_value": str(raw)[:512] if raw is not None else None,
                        "highlight": highlight})

    add("host", hostname, "agent.hostname")
    add("process", alert.process_name, "alert.process_name")
    add("process", alert.parent_process_name, "alert.parent_process_name")
    if alert.process_path:
        add("process", alert.process_path, "alert.process_path")
        add("file", alert.process_path, "alert.process_path")
    for observable in extract_evidence_observables(alert.evidence):
        if observable["type"] in ENTITY_TYPES:
            add(observable["type"], observable["raw_value"], f"alert.evidence:{observable['key_path']}",
                highlight=observable["highlight"])
    deduped: Dict[tuple[str, str], Dict[str, Any]] = {}
    for item in out:
        deduped.setdefault((item["type"], item["value"]), item)
    return list(deduped.values())


def _flow_entities(flow: FlowRecord, agent_hostnames: Optional[Dict[str, str]] = None) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []

    def add(etype: str, raw: Any) -> None:
        value = normalize_entity(etype, raw)
        if value:
            out.append({"type": etype, "value": value})

    add("ip", flow.src_ip)
    add("ip", flow.dst_ip)
    add("domain", flow.dns_qname)
    add("process", flow.owner_process)
    if agent_hostnames:
        add("host", agent_hostnames.get(str(flow.agent_id)))
    add("host", flow.exporter)
    add("host", flow.flow_sensor)
    return out


# ─── serializers for pivot items ─────────────────────────────────────────────

def _siem_item(row: SiemEvent) -> Dict[str, Any]:
    base = siem_store._row_out(row)
    return {
        "store": "siem",
        "ref": f"siem:{row.id}",
        "time": base.get("time"),
        "severity": base.get("severity") or SEV_INFO,
        "summary": (row.message or row.signature or f"{row.source_type} event")[:300],
        "source": base.get("source"),
        "source_type": base.get("source_type"),
        "event_id": base.get("event_id"),
        "hostname": base.get("hostname"),
        "user": base.get("user"),
        "process_name": base.get("process_name"),
        "pid": base.get("pid"),
        "parent_process_name": base.get("parent_process_name"),
        "process_path": base.get("process_path"),
        "command_line": (base.get("command_line") or None),
        "file_path": base.get("file_path"),
        "file_name": base.get("file_name"),
        "file_hash": base.get("file_hash"),
        "src_ip": base.get("src_ip"),
        "src_port": base.get("src_port"),
        "dst_ip": base.get("dst_ip"),
        "dst_port": base.get("dst_port"),
        "protocol": base.get("protocol"),
        "domain": base.get("domain"),
        "dns_query": base.get("dns_query"),
        "url": base.get("url"),
        "signature": base.get("signature"),
        "message_id": base.get("message_id"),
    }


def _alert_item(alert: Alert, hostname: Optional[str]) -> Dict[str, Any]:
    return {
        "store": "alert",
        "ref": f"alert:{alert.id}",
        "time": iso(alert.timestamp),
        "severity": alert.severity,
        "summary": (alert.description or "")[:300],
        "event_type": alert.event_type,
        "process_name": alert.process_name,
        "process_path": alert.process_path,
        "pid": alert.pid,
        "parent_process_name": alert.parent_process_name,
        "parent_pid": alert.parent_pid,
        "hostname": hostname,
        "is_resolved": bool(alert.is_resolved),
        "mitre_tactic_id": alert.mitre_tactic_id,
        "mitre_technique_id": alert.mitre_technique_id,
        "mitre_technique_name": alert.mitre_technique_name,
    }


def _flow_item(flow: FlowRecord, hostname: Optional[str] = None) -> Dict[str, Any]:
    src = f"{flow.src_ip or '?'}:{flow.src_port}" if flow.src_port is not None else (flow.src_ip or "?")
    dst = f"{flow.dst_ip or '?'}:{flow.dst_port}" if flow.dst_port is not None else (flow.dst_ip or "?")
    return {
        "store": "flow",
        "ref": f"flow:{flow.id}",
        "time": iso(flow.timestamp),
        "severity": SEV_INFO,
        "summary": f"{flow.flow_proto or 'flow'} {src} -> {dst}"[:300],
        "hostname": hostname,
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "flow_proto": flow.flow_proto,
        "direction": flow.direction,
        "flow_state": flow.flow_state,
        "flow_bytes": flow.flow_bytes,
        "flow_packets": flow.flow_packets,
        "owner_process": flow.owner_process,
        "dns_qname": flow.dns_qname,
        "exporter": flow.exporter,
        "flow_sensor": flow.flow_sensor,
        "agent_id": flow.agent_id,
        "flow_truncated": bool(flow.flow_truncated),
    }


# ─── agent / alert matching ───────────────────────────────────────────────────

async def agent_ids_for_host(db: AsyncSession, normalized_host: str) -> List[str]:
    rows = (await db.execute(
        select(Agent.agent_id).where(func.lower(Agent.hostname) == normalized_host)
    )).scalars().all()
    return [str(value) for value in rows]


async def host_label_for_agent(db: AsyncSession, agent_id: Any) -> Optional[str]:
    if agent_id is None:
        return None
    try:
        import uuid as _uuid
        parsed = _uuid.UUID(str(agent_id))
    except (ValueError, TypeError, AttributeError):
        return None
    agent = await db.get(Agent, parsed)
    return agent.hostname if agent else None


def _alert_evidence_prefilter(alert_column, entity_type: str, value: str):
    needle = value
    if entity_type == "file":
        needle = value.rsplit("/", 1)[-1]
    if not needle:
        return None
    return cast(alert_column, String).ilike("%" + _escape_like(needle) + "%", escape="\\")


def _alert_sql_clauses(entity_type: str, value: str, host_agent_ids: Sequence[str] = ()):
    clauses: List[Any] = []
    if entity_type == "host":
        if host_agent_ids:
            import uuid as _uuid
            uuids = []
            for raw_id in host_agent_ids:
                try:
                    uuids.append(_uuid.UUID(str(raw_id)))
                except (ValueError, TypeError, AttributeError):
                    continue
            if uuids:
                clauses.append(Alert.agent_id.in_(uuids))
        return clauses
    if entity_type == "process":
        for candidate in _process_candidates(value):
            clauses.extend([
                func.lower(Alert.process_name) == candidate,
                func.lower(Alert.parent_process_name) == candidate,
            ])
            clauses.append(_normalized_path_column(Alert.process_path).like("%/" + _escape_like(candidate), escape="\\"))
        prefilter = _alert_evidence_prefilter(Alert.evidence, entity_type, value)
        if prefilter is not None:
            clauses.append(prefilter)
        return clauses
    prefilter = _alert_evidence_prefilter(Alert.evidence, entity_type, value)
    if prefilter is not None:
        clauses.append(prefilter)
    if entity_type == "file":
        path_col = _normalized_path_column(Alert.process_path)
        clauses.append(path_col.like("%/" + _escape_like(value.rsplit("/", 1)[-1]), escape="\\"))
    return clauses


def _alert_has_entity(alert: Alert, hostname: Optional[str], entity_type: str, value: str) -> bool:
    return any(
        item["type"] == entity_type and item["value"] == value
        for item in extract_alert_entities(alert, hostname)
    )


def _flow_sql_clauses(entity_type: str, value: str, host_agent_ids: Sequence[str] = ()):
    if entity_type == "ip":
        return [func.lower(FlowRecord.src_ip) == value, func.lower(FlowRecord.dst_ip) == value]
    if entity_type == "domain":
        return [func.lower(FlowRecord.dns_qname) == value]
    if entity_type == "process":
        clauses = []
        for candidate in _process_candidates(value):
            clauses.extend([
                func.lower(FlowRecord.owner_process) == candidate,
                _normalized_path_column(FlowRecord.owner_process).like("%/" + _escape_like(candidate), escape="\\"),
            ])
        return clauses
    if entity_type == "host":
        host_clauses = [
            func.lower(FlowRecord.exporter) == value,
            func.lower(FlowRecord.flow_sensor) == value,
        ]
        if host_agent_ids:
            host_clauses.append(FlowRecord.agent_id.in_(host_agent_ids))
        return host_clauses
    return []


async def _flow_hostnames(db: AsyncSession, flows: Sequence[FlowRecord]) -> Dict[str, str]:
    """Map flow.agent_id -> hostname without inventing values."""
    ids: List[Any] = []
    import uuid as _uuid
    for flow in flows:
        try:
            ids.append(_uuid.UUID(str(flow.agent_id)))
        except (ValueError, TypeError, AttributeError):
            continue
    if not ids:
        return {}
    rows = (await db.execute(
        select(Agent.agent_id, Agent.hostname).where(Agent.agent_id.in_(ids))
    )).all()
    return {str(agent_id): hostname for agent_id, hostname in rows if hostname}


# ─── histogram ───────────────────────────────────────────────────────────────

def _auto_bucket_minutes(start: datetime, end: datetime, bucket_minutes: Optional[int]) -> int:
    span_minutes = max(1.0, (end - start).total_seconds() / 60.0)
    if bucket_minutes is None:
        for choice in DEFAULT_BUCKET_CHOICES:
            if span_minutes / choice <= 120:
                return choice
        return 1440
    bucket = int(bucket_minutes)
    if bucket < 1 or bucket > 10080:
        raise ValueError("bucket_minutes must be between 1 and 10080")
    if span_minutes / bucket > HISTOGRAM_MAX_BUCKETS:
        raise ValueError(f"bucket_minutes too small for window (max {HISTOGRAM_MAX_BUCKETS} buckets)")
    return bucket


def _empty_buckets(start: datetime, end: datetime, bucket_minutes: int) -> List[Dict[str, Any]]:
    span_seconds = max(1.0, (end - start).total_seconds())
    count = min(HISTOGRAM_MAX_BUCKETS, max(1, int((span_seconds + bucket_minutes * 60 - 1) // (bucket_minutes * 60))))
    return [
        {
            "start": iso(start + timedelta(minutes=bucket_minutes * index)),
            "count": 0,
        }
        for index in range(count)
    ]


def _bucket_index(moment: datetime, start: datetime, bucket_minutes: int, total: int) -> int:
    delta = max(0.0, (as_utc(moment) - start).total_seconds())
    return min(total - 1, int(delta // (bucket_minutes * 60)))


# ─── pivot ────────────────────────────────────────────────────────────────────

async def pivot_entity(
    db: AsyncSession, *, entity_type: str, value: str,
    hours: Optional[int] = 24, since: Optional[datetime] = None,
    until: Optional[datetime] = None, limit: int = 100,
    bucket_minutes: Optional[int] = None, now: Optional[datetime] = None,
) -> Dict[str, Any]:
    etype = (entity_type or "").strip().lower()
    if etype not in ENTITY_TYPES:
        raise ValueError(f"entity_type must be one of {', '.join(ENTITY_TYPES)}")
    normalized = normalize_entity(etype, value)
    if not normalized:
        raise ValueError(f"invalid {etype} value")
    start, end = resolve_window(hours=hours, since=since, until=until, now=now)
    bounded_limit = max(1, min(int(limit), PIVOT_MAX_LIMIT))
    host_agent_ids = await agent_ids_for_host(db, normalized) if etype == "host" else []

    totals = {"siem": 0, "alert": 0, "flow": 0}
    fetched = {"siem": 0, "alert": 0, "flow": 0}
    raw_items: List[tuple[str, Any]] = []

    siem_clauses = siem_clauses_for_entity(etype, normalized)
    if siem_clauses:
        base = select(SiemEvent).where(SiemEvent.time >= start, SiemEvent.time <= end,
                                       or_(*siem_clauses))
        totals["siem"] = int(await db.scalar(
            select(func.count(SiemEvent.id)).where(SiemEvent.time >= start, SiemEvent.time <= end,
                                                    or_(*siem_clauses))
        ) or 0)
        rows = (await db.execute(
            base.order_by(SiemEvent.time.desc()).limit(bounded_limit)
        )).scalars().all()
        fetched["siem"] = len(rows)
        raw_items.extend(("siem", row) for row in rows)

    alert_clauses = _alert_sql_clauses(etype, normalized, host_agent_ids)
    if alert_clauses:
        alert_base = (
            select(Alert, Agent.hostname)
            .outerjoin(Agent, Agent.agent_id == Alert.agent_id)
            .where(Alert.timestamp >= start, Alert.timestamp <= end, or_(*alert_clauses))
        )
        candidate_rows = (await db.execute(
            alert_base.order_by(Alert.timestamp.desc()).limit(PIVOT_MAX_LIMIT)
        )).all()
        matched_alerts: List[tuple[Alert, Optional[str]]] = [
            (alert, hostname) for alert, hostname in candidate_rows
            if _alert_has_entity(alert, hostname, etype, normalized)
        ]
        totals["alert"] = len(matched_alerts)
        matched_alerts = matched_alerts[:bounded_limit]
        fetched["alert"] = len(matched_alerts)
        raw_items.extend(("alert", pair) for pair in matched_alerts)

    flow_clauses = _flow_sql_clauses(etype, normalized, host_agent_ids)
    if flow_clauses:
        totals["flow"] = int(await db.scalar(
            select(func.count(FlowRecord.id)).where(
                FlowRecord.timestamp >= start, FlowRecord.timestamp <= end, or_(*flow_clauses))
        ) or 0)
        flow_rows = (await db.execute(
            select(FlowRecord)
            .where(FlowRecord.timestamp >= start, FlowRecord.timestamp <= end, or_(*flow_clauses))
            .order_by(FlowRecord.timestamp.desc()).limit(bounded_limit)
        )).scalars().all()
        fetched["flow"] = len(flow_rows)
        raw_items.extend(("flow", row) for row in flow_rows)

    flow_host_map = await _flow_hostnames(
        db, [item for kind, item in raw_items if kind == "flow"]
    )

    # Build serialized items and gather co-occurring entities for related pivots.
    related_counts: Counter[tuple[str, str]] = Counter()
    related_stores: Dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    serialized: List[Dict[str, Any]] = []
    for kind, item in raw_items:
        if kind == "siem":
            entities = _siem_row_entities(item)
            serialized.append(_siem_item(item))
        elif kind == "alert":
            alert, hostname = item
            entities = extract_alert_entities(alert, hostname)
            serialized.append(_alert_item(alert, hostname))
        else:
            hostname = flow_host_map.get(str(item.agent_id))
            entities = _flow_entities(item, flow_host_map)
            serialized.append(_flow_item(item, hostname))
        for entity in entities:
            key = (entity["type"], entity["value"])
            if key == (etype, normalized):
                continue
            related_counts[key] += 1
            related_stores[key][kind] += 1

    def _sort_key(entry: Dict[str, Any]):
        moment = entry.get("time")
        return moment or ""

    serialized.sort(key=_sort_key, reverse=True)
    total = sum(totals.values())
    returned_items = serialized[:bounded_limit]
    truncated = total > len(returned_items)

    related = [
        {
            "type": etype_k, "value": value_k, "count": count,
            "stores": dict(related_stores[(etype_k, value_k)]),
        }
        for (etype_k, value_k), count in related_counts.most_common(50)
    ]

    # Histogram is computed over returned items and says so explicitly.
    bucket = _auto_bucket_minutes(start, end, bucket_minutes)
    buckets = _empty_buckets(start, end, bucket)
    for item in returned_items:
        moment_raw = item.get("time")
        if not moment_raw:
            continue
        try:
            moment = datetime.fromisoformat(moment_raw)
        except ValueError:
            continue
        index = _bucket_index(moment, start, bucket, len(buckets))
        buckets[index]["count"] += 1
        store = item["store"]
        buckets[index][store] = buckets[index].get(store, 0) + 1

    return {
        "schema": "aegis-soc-entity-pivot-v1",
        "entity": {"type": etype, "value": normalized},
        "window": {"start": iso(start), "end": iso(end), "hours": round((end - start).total_seconds() / 3600, 3)},
        "stores": {
            store: {"matched": totals[store], "returned": sum(1 for item in returned_items if item["store"] == store)}
            for store in ("siem", "alert", "flow")
        },
        "total": total,
        "returned": len(returned_items),
        "limit": bounded_limit,
        "truncated": truncated,
        "items": returned_items,
        "related": related,
        "histogram": {
            "bucket_minutes": bucket,
            "basis": "returned_items",
            "buckets": buckets,
        },
        "provenance": {
            "stores_queried": ["siem_events", "alerts", "flow_records"],
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "bounded": True,
        },
    }


# ─── aggregate / top-N / histogram ────────────────────────────────────────────

async def aggregate_entities(
    db: AsyncSession, *, entity_type: Optional[str] = None, group_by: str = "entity",
    hours: Optional[int] = 24, since: Optional[datetime] = None,
    until: Optional[datetime] = None, limit: int = 20,
    bucket_minutes: Optional[int] = None, now: Optional[datetime] = None,
) -> Dict[str, Any]:
    group = (group_by or "entity").strip().lower()
    if group not in {"entity", "source", "severity"}:
        raise ValueError("group_by must be entity, source or severity")
    etype = None
    if group == "entity":
        etype = (entity_type or "").strip().lower()
        if etype not in ENTITY_TYPES:
            raise ValueError(f"entity_type must be one of {', '.join(ENTITY_TYPES)}")
    elif entity_type:
        etype = (entity_type or "").strip().lower()
        if etype not in ENTITY_TYPES:
            raise ValueError(f"entity_type must be one of {', '.join(ENTITY_TYPES)}")
    start, end = resolve_window(hours=hours, since=since, until=until, now=now)
    bounded_limit = max(1, min(int(limit), 100))
    bucket = _auto_bucket_minutes(start, end, bucket_minutes)
    buckets = _empty_buckets(start, end, bucket)

    scanned: Dict[str, Any] = {}
    raw: Dict[str, List[Any]] = {"siem": [], "alert": [], "flow": []}

    siem_total = int(await db.scalar(
        select(func.count(SiemEvent.id)).where(SiemEvent.time >= start, SiemEvent.time <= end)
    ) or 0)
    raw["siem"] = (await db.execute(
        select(SiemEvent).where(SiemEvent.time >= start, SiemEvent.time <= end)
        .order_by(SiemEvent.time.desc()).limit(AGGREGATE_SCAN_LIMIT)
    )).scalars().all()
    scanned["siem"] = {"scanned": len(raw["siem"]), "total": siem_total,
                       "truncated": siem_total > len(raw["siem"])}

    alert_total = int(await db.scalar(
        select(func.count(Alert.id)).where(Alert.timestamp >= start, Alert.timestamp <= end)
    ) or 0)
    alert_rows = (await db.execute(
        select(Alert, Agent.hostname)
        .outerjoin(Agent, Agent.agent_id == Alert.agent_id)
        .where(Alert.timestamp >= start, Alert.timestamp <= end)
        .order_by(Alert.timestamp.desc()).limit(AGGREGATE_SCAN_LIMIT)
    )).all()
    raw["alert"] = alert_rows
    scanned["alert"] = {"scanned": len(alert_rows), "total": alert_total,
                        "truncated": alert_total > len(alert_rows)}

    flow_total = int(await db.scalar(
        select(func.count(FlowRecord.id)).where(FlowRecord.timestamp >= start, FlowRecord.timestamp <= end)
    ) or 0)
    raw["flow"] = (await db.execute(
        select(FlowRecord).where(FlowRecord.timestamp >= start, FlowRecord.timestamp <= end)
        .order_by(FlowRecord.timestamp.desc()).limit(AGGREGATE_SCAN_LIMIT)
    )).scalars().all()
    scanned["flow"] = {"scanned": len(raw["flow"]), "total": flow_total,
                       "truncated": flow_total > len(raw["flow"])}

    flow_host_map = await _flow_hostnames(db, raw["flow"])

    counts: Counter[str] = Counter()
    stores_by_value: Dict[str, Counter[str]] = defaultdict(Counter)
    first_seen: Dict[str, str] = {}
    last_seen: Dict[str, str] = {}
    total_events = 0
    total_observations = 0

    def observe_value(value: str, store: str, moment_raw: Optional[datetime]) -> None:
        nonlocal total_observations
        counts[value] += 1
        stores_by_value[value][store] += 1
        total_observations += 1
        stamp = iso(moment_raw)
        if stamp:
            if value not in first_seen or stamp < first_seen[value]:
                first_seen[value] = stamp
            if value not in last_seen or stamp > last_seen[value]:
                last_seen[value] = stamp

    def add_hist(moment_raw: Optional[datetime], store: str, amount: int = 1) -> None:
        if moment_raw is None or amount <= 0:
            return
        index = _bucket_index(moment_raw, start, bucket, len(buckets))
        buckets[index]["count"] += amount
        buckets[index][store] = buckets[index].get(store, 0) + amount

    # SIEM rows.
    for row in raw["siem"]:
        total_events += 1
        if group == "entity":
            observations = [item for item in _siem_row_entities(row) if item["type"] == etype]
            seen_values = set()
            for item in observations:
                value = item["value"]
                if value in seen_values:
                    continue
                seen_values.add(value)
                observe_value(value, "siem", row.time)
            add_hist(row.time, "siem", len(seen_values))
        elif group == "source":
            key = f"siem:{row.source or 'unknown'}"
            counts[key] += 1
            stores_by_value[key]["siem"] += 1
            stamp = iso(row.time)
            if stamp:
                first_seen.setdefault(key, stamp)
                last_seen[key] = stamp
            add_hist(row.time, "siem", 1)
        else:
            key = (row.severity or SEV_INFO).upper()
            counts[key] += 1
            stores_by_value[key]["siem"] += 1
            stamp = iso(row.time)
            if stamp:
                first_seen.setdefault(key, stamp)
                last_seen[key] = stamp
            add_hist(row.time, "siem", 1)

    # Alert rows.
    for alert, hostname in raw["alert"]:
        total_events += 1
        if group == "entity":
            values = {
                item["value"] for item in extract_alert_entities(alert, hostname)
                if item["type"] == etype
            }
            for value in values:
                observe_value(value, "alert", alert.timestamp)
            add_hist(alert.timestamp, "alert", len(values))
        elif group == "source":
            key = "alert"
            counts[key] += 1
            stores_by_value[key]["alert"] += 1
            stamp = iso(alert.timestamp)
            if stamp:
                first_seen.setdefault(key, stamp)
                last_seen[key] = stamp
            add_hist(alert.timestamp, "alert", 1)
        else:
            key = (alert.severity or SEV_INFO).upper()
            counts[key] += 1
            stores_by_value[key]["alert"] += 1
            stamp = iso(alert.timestamp)
            if stamp:
                first_seen.setdefault(key, stamp)
                last_seen[key] = stamp
            add_hist(alert.timestamp, "alert", 1)

    # Flow rows.
    for flow in raw["flow"]:
        total_events += 1
        if group == "entity":
            values = {
                item["value"] for item in _flow_entities(flow, flow_host_map)
                if item["type"] == etype
            }
            for value in values:
                observe_value(value, "flow", flow.timestamp)
            add_hist(flow.timestamp, "flow", len(values))
        elif group == "source":
            key = "flow"
            counts[key] += 1
            stores_by_value[key]["flow"] += 1
            stamp = iso(flow.timestamp)
            if stamp:
                first_seen.setdefault(key, stamp)
                last_seen[key] = stamp
            add_hist(flow.timestamp, "flow", 1)
        else:
            key = SEV_INFO.upper()
            counts[key] += 1
            stores_by_value[key]["flow"] += 1
            stamp = iso(flow.timestamp)
            if stamp:
                first_seen.setdefault(key, stamp)
                last_seen[key] = stamp
            add_hist(flow.timestamp, "flow", 1)

    top = [
        {
            "value": value,
            "count": count,
            "stores": dict(stores_by_value[value]),
            "first_seen": first_seen.get(value),
            "last_seen": last_seen.get(value),
        }
        for value, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))[:bounded_limit]
    ]
    truncated = any(meta["truncated"] for meta in scanned.values()) or len(counts) > bounded_limit

    return {
        "schema": "aegis-soc-entity-aggregate-v1",
        "group_by": group,
        "entity_type": etype,
        "window": {"start": iso(start), "end": iso(end), "hours": round((end - start).total_seconds() / 3600, 3)},
        "limit": bounded_limit,
        "scanned": scanned,
        "total_events": total_events,
        "total_observations": total_observations,
        "distinct_values": len(counts),
        "truncated": truncated,
        "top": top,
        "histogram": {
            "bucket_minutes": bucket,
            "basis": "entity_observations" if group == "entity" else "events",
            "buckets": buckets,
        },
        "provenance": {
            "stores_queried": ["siem_events", "alerts", "flow_records"],
            "scan_limit_per_store": AGGREGATE_SCAN_LIMIT,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "bounded": True,
        },
    }
