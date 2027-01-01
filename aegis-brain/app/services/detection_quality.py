"""Quality and context gates shared by live flow/UEBA detections.

These gates do not hide raw telemetry: POST /telemetry/report and the Redis
consumer still persist events and flow_records. They only stop a detection
from promoting a record that has no corroborating network/identity evidence:

* loopback-only traffic (localhost scans, health checks, local IPC);
* zero-byte or closed flows with no payload counters;
* telemetry the sensor itself declared degraded/truncated/sampled;
* malformed flows without endpoints.

A rule-level exclusion in the correlation YAML covers SIEM logs that bypass
the live-flow adapter (for example a firewall log with src_ip 127.0.0.1).
"""
from __future__ import annotations

import ipaddress
from typing import Any

_LOOPBACK_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
}
_CLOSED_STATES = {
    "closed",
    "failed",
    "reset",
    "rejected",
    "denied",
    "timeout",
    "expired",
}
_DEGRADED_QUALITY_PREFIXES = ("degraded", "partial", "sampled")


def _text(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _field(source: Any, name: str, alias: str | None = None) -> Any:
    if isinstance(source, dict):
        if name in source:
            return source.get(name)
        if alias and alias in source:
            return source.get(alias)
        return None
    value = getattr(source, name, None)
    if value is None and alias:
        value = getattr(source, alias, None)
    return value


def is_loopback_address(value: Any) -> bool:
    """True for 127.0.0.0/8, ::1 and localhost hostnames (not 0.0.0.0)."""
    text = _text(value).strip("[]")
    if not text:
        return False
    if text.lower() in _LOOPBACK_HOSTNAMES:
        return True
    # IPv6 zone id (fe80::1%eth0) is not valid for ip_address.
    candidate = text.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def is_loopback_flow(
    src_ip: Any = None,
    dst_ip: Any = None,
    hostname: Any = None,
) -> bool:
    """True when the flow has no non-loopback endpoint.

    If both endpoints are present, both must be loopback. If only one is
    present (common for a DNS query to a local resolver), that endpoint is
    enough. A host literally named localhost is also treated as loopback.
    """
    src = _text(src_ip)
    dst = _text(dst_ip)
    if not src and not dst:
        return _text(hostname).lower() in _LOOPBACK_HOSTNAMES
    if src and dst:
        return is_loopback_address(src) and is_loopback_address(dst)
    return is_loopback_address(src or dst)


def event_quality_issue(source: Any) -> str | None:
    """Return a reason when the sensor declared the event degraded.

    ``quality='truncated:command_line'`` only says an unrelated string was
    shortened and is not treated as a degraded sensor here. Flow truncation
    is declared separately by ``flow_truncated``.
    """
    quality = _text(_field(source, "quality")).lower()
    if quality:
        if quality.startswith(_DEGRADED_QUALITY_PREFIXES) or "degraded" in quality:
            return "event_quality_degraded"
        if quality in {"sampled", "partial"}:
            return "event_quality_sampled"
    sampling = _text(_field(source, "sampling")).lower()
    if sampling and sampling not in {"none", "off", "full", "0", "false"}:
        return "event_sampled"
    if _text(_field(source, "drop_reason", "dropReason")):
        return "event_drop_reason"
    return None


def _zero_counter(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return False
    try:
        return int(value) == 0
    except (TypeError, ValueError):
        return False


def flow_detection_skip_reason(data: Any) -> str | None:
    """Reason to skip a live NETWORK_FLOW detection, or None to evaluate it."""
    if not isinstance(data, dict):
        return "malformed_flow"
    issue = event_quality_issue(data)
    if issue:
        return issue
    if data.get("flow_truncated"):
        return "flow_truncated"
    src_ip = data.get("src_ip")
    dst_ip = data.get("dst_ip")
    if not _text(src_ip) and not _text(dst_ip):
        return "missing_endpoints"
    if is_loopback_flow(src_ip, dst_ip, data.get("hostname")):
        return "loopback_only"
    state = _text(data.get("flow_state")).lower()
    if _zero_counter(data.get("flow_bytes")) or _zero_counter(data.get("flow_packets")):
        return "zero_payload"
    if state in _CLOSED_STATES and (
        data.get("flow_bytes") is None or data.get("flow_packets") is None
    ):
        return "closed_without_payload"
    return None


def missing_evidence_fields(source: Any) -> list[str]:
    """Campi di contesto assenti che indeboliscono l'attribuzione.

    Non e' un giudizio di colpevolezza: serve solo a limitare severita' e
    confidenza quando il sensore non ha fornito PID/path/utente/rete.
    """
    missing: list[str] = []
    event_type = _text(_field(source, "event_type", "eventType")).upper()
    if event_type == "PROCESS_CREATED":
        pid = _field(source, "pid")
        if pid in (None, "", 0, "0"):
            missing.append("missing_pid")
        if not _text(_field(source, "process_path", "processPath")):
            missing.append("missing_path")
        if not _text(_field(source, "user")):
            missing.append("missing_user")
    elif event_type in {"NETWORK_FLOW", "CONNECTION_ESTABLISHED"}:
        if not _text(_field(source, "src_ip", "srcIp")) and not _text(
            _field(source, "dst_ip", "dstIp")
        ):
            missing.append("missing_network")
    return missing


def assess_event_evidence(source: Any) -> dict[str, Any]:
    """Raccoglie qualita', provenienza e campi mancanti di un evento."""
    issues: list[str] = []
    quality_issue = event_quality_issue(source)
    if quality_issue:
        issues.append(quality_issue)
    quality = _text(_field(source, "quality")).lower()
    if "degraded" in quality and quality_issue != "event_quality_degraded":
        issues.append("event_quality_degraded")
    if "parent-chain-incomplete" in quality:
        issues.append("parent_chain_incomplete")
    provenance = _text(_field(source, "provenance")).lower()
    if provenance == "polling":
        issues.append("provenance_polling")
    issues.extend(missing_evidence_fields(source))
    # Deduplica preservando l'ordine.
    unique = list(dict.fromkeys(issues))
    return {
        "issues": unique,
        "missing": [item for item in unique if item.startswith("missing_")],
        "degraded": bool(unique),
        "provenance": provenance or None,
        "quality": quality or None,
    }


def apply_evidence_penalty(
    severity: Any,
    confidence: Any,
    assessment: dict[str, Any] | None,
) -> tuple[Any, str, list[str]]:
    """Cap di severita' e confidenza per evidenza debole/degradata.

    - qualita' degradata o provenienza polling: severita' massima MEDIUM;
    - 2+ campi mancanti senza degrado esplicito: HIGH/CRITICAL -> MEDIUM;
    - un solo campo mancante: solo confidenza ridotta di un livello.
    Non alza mai severita' o confidenza.
    """
    from app.core.severity import normalize as normalize_severity

    impact: list[str] = []
    if not assessment or not assessment.get("degraded"):
        return severity, str(confidence or "medium").lower(), impact
    issues = list(assessment.get("issues") or [])
    missing = list(assessment.get("missing") or [])
    quality_degraded = any(
        issue in {
            "event_quality_degraded", "event_quality_sampled", "event_sampled",
            "event_drop_reason", "provenance_polling", "parent_chain_incomplete",
        }
        for issue in issues
    )
    sev = normalize_severity(severity)
    rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    cap_to_medium = quality_degraded or len(missing) >= 2
    if cap_to_medium and rank.get(sev, 2) > rank["MEDIUM"]:
        impact.append(f"severity_capped:{sev}->MEDIUM")
        sev = "MEDIUM"
    conf = str(confidence or "medium").lower()
    if conf not in {"low", "medium", "high"}:
        conf = "medium"
    if quality_degraded or len(missing) >= 2:
        if conf != "low":
            impact.append(f"confidence_capped:{conf}->low")
        conf = "low"
    elif conf == "high":
        impact.append("confidence_capped:high->medium")
        conf = "medium"
    return sev, conf, impact


def ueba_flow_skip_reason(event: Any) -> str | None:
    """Reason to exclude a flow from the UEBA rate baseline, or None."""
    issue = event_quality_issue(event)
    if issue:
        return issue
    src_ip = _field(event, "src_ip")
    dst_ip = _field(event, "dst_ip")
    hostname = _field(event, "hostname")
    if not _text(src_ip) and not _text(dst_ip):
        return "missing_endpoints"
    if is_loopback_flow(src_ip, dst_ip, hostname):
        return "loopback_only"
    state = _text(_field(event, "flow_state")).lower()
    bytes_value = _field(event, "flow_bytes")
    packets_value = _field(event, "flow_packets")
    if _zero_counter(bytes_value) or _zero_counter(packets_value):
        return "zero_payload"
    if state in _CLOSED_STATES and (bytes_value is None or packets_value is None):
        return "closed_without_payload"
    if _field(event, "flow_truncated"):
        return "flow_truncated"
    return None
