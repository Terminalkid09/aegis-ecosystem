"""Firewall/DNS detections applied to live NETWORK_FLOW metadata.

The SIEM pipeline runs Sigma and correlation rules on external logs (Zeek,
pfSense, iptables, Windows Firewall). Agent NETWORK_FLOW events carry the same
network facts (5-tuple, direction, owner, dns_qname) and must feed the same
detection catalog, not only UEBA/SentinelX. This adapter normalizes a flow into
a UnifiedEvent with source_type ``flow`` and runs the Sigma rules whose
logsource is ``aegis``/``flow`` plus correlation rules with source ``flow``.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.core.severity import SEV_INFO
from app.database.models import Alert
from app.ingest.base import UnifiedEvent, normalize_protocol, parse_timestamp
from app.rules.mitre import tactic_from_tags, technique_name
from app.rules.sigma import get_engine as get_sigma_engine
from app.services import sentinelx
from app.services.correlation import get_correlation_engine
from app.services.detection_quality import flow_detection_skip_reason, is_loopback_flow

logger = get_logger(__name__)


def _utc(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    parsed = parse_timestamp(value) if value else None
    if isinstance(parsed, datetime):
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def _agent_uuid(agent_id: Any) -> uuid.UUID:
    if isinstance(agent_id, uuid.UUID):
        return agent_id
    try:
        return uuid.UUID(str(agent_id))
    except (ValueError, AttributeError, TypeError):
        return uuid.uuid5(uuid.NAMESPACE_DNS, str(agent_id))


def flow_unified_event(agent_id: Any, data: Dict[str, Any]) -> UnifiedEvent:
    ts = _utc(data.get("timestamp"))
    qname = str(data.get("dns_qname") or "").strip().rstrip(".") or None
    flow_id = str(data.get("flow_id") or "") or None
    src_ip = str(data.get("src_ip") or "") or None
    dst_ip = str(data.get("dst_ip") or "") or None
    proto = normalize_protocol(data.get("flow_proto"))
    owner = str(data.get("owner_process") or "") or None
    src_port = data.get("src_port")
    dst_port = data.get("dst_port")
    raw = json.dumps(
        {
            "flow_id": flow_id, "src_ip": src_ip, "src_port": src_port,
            "dst_ip": dst_ip, "dst_port": dst_port, "flow_proto": proto,
            "direction": data.get("direction"), "dns_qname": qname,
            "owner_process": owner, "agent_id": str(agent_id),
        },
        sort_keys=True, default=str,
    )[:4000]
    identity = f"{agent_id}:{flow_id or ''}:{ts.isoformat()}:{src_ip}:{dst_ip}:{dst_port}:{qname or ''}"
    event_id = "flow-" + hashlib.sha256(identity.encode("utf-8", "replace")).hexdigest()[:32]
    message = (
        f"NETWORK_FLOW {src_ip or '-'}:{src_port if src_port is not None else '-'} -> "
        f"{dst_ip or '-'}:{dst_port if dst_port is not None else '-'} "
        f"proto={proto or '-'} dns={qname or '-'} process={owner or '-'}"
    )
    extra: Dict[str, Any] = {
        "event_type": "network_flow",
        "flow_id": flow_id,
        "direction": data.get("direction"),
        "flow_state": data.get("flow_state"),
        "flow_bytes": data.get("flow_bytes"),
        "flow_packets": data.get("flow_packets"),
        "flow_sensor": data.get("flow_sensor"),
        "flow_truncated": bool(data.get("flow_truncated")),
        "flow_exporter": data.get("flow_exporter"),
        "flow_loopback": is_loopback_flow(src_ip, dst_ip, data.get("hostname")),
        "quality": data.get("quality"),
    }
    return UnifiedEvent(
        time=ts,
        source=f"agent:{agent_id}",
        source_type="flow",
        event_id=event_id,
        ocsf_class_uid=4001,
        severity=SEV_INFO,
        hostname=data.get("hostname") or None,
        process_name=owner,
        src_ip=src_ip,
        src_port=int(src_port) if isinstance(src_port, int) else None,
        dst_ip=dst_ip,
        dst_port=int(dst_port) if isinstance(dst_port, int) else None,
        protocol=proto or None,
        dns_query=qname,
        message=message[:2000],
        raw=raw,
        extra=extra,
    )


async def _suppressed(db: AsyncSession, rule_id: str, event: UnifiedEvent, severity: str) -> bool:
    try:
        from app.services.suppressions import is_suppressed
        return bool(await is_suppressed(db, rule_id, event, severity=severity))
    except Exception:
        return False


def _flow_evidence(data: Dict[str, Any], agent_id: Any) -> Dict[str, Any]:
    return {
        "flow_id": data.get("flow_id"),
        "agent_id": str(agent_id),
        "src_ip": data.get("src_ip"),
        "src_port": data.get("src_port"),
        "dst_ip": data.get("dst_ip"),
        "dst_port": data.get("dst_port"),
        "flow_proto": data.get("flow_proto"),
        "direction": data.get("direction"),
        "flow_state": data.get("flow_state"),
        "dns_qname": data.get("dns_qname"),
        "owner_process": data.get("owner_process"),
        "flow_sensor": data.get("flow_sensor"),
        "flow_exporter": data.get("flow_exporter"),
        "flow_bytes": data.get("flow_bytes"),
        "flow_packets": data.get("flow_packets"),
        "flow_truncated": bool(data.get("flow_truncated")),
        "quality": data.get("quality"),
        "loopback": is_loopback_flow(
            data.get("src_ip"), data.get("dst_ip"), data.get("hostname")
        ),
    }


def _indicator(event: UnifiedEvent) -> str:
    if event.dns_query:
        return event.dns_query.lower()
    return f"{event.dst_ip or '-'}:{event.dst_port if event.dst_port is not None else '-'}"


async def evaluate_flow(
    db: AsyncSession, agent_id: Any, data: Dict[str, Any],
    rollback_callbacks=None,
) -> List[Alert]:
    """Run Sigma + correlation detections for one NETWORK_FLOW (best effort)."""
    skip_reason = flow_detection_skip_reason(data)
    if skip_reason:
        # The raw flow row is persisted by the caller; only the detection is
        # held back because the record lacks corroborating network evidence.
        logger.debug("Flow detection skipped (%s) on agent %s", skip_reason, agent_id)
        return []
    try:
        event = flow_unified_event(agent_id, data)
    except Exception:
        logger.exception("Flow detection adapter failed")
        return []
    agent_uuid = _agent_uuid(agent_id)
    sigma_matches = []
    try:
        sigma_matches = get_sigma_engine().evaluate(event)
    except Exception:
        logger.exception("Sigma flow evaluation failed")
    correlation_matches = []
    try:
        correlation_matches = await get_correlation_engine().evaluate([event])
    except Exception as exc:
        logger.warning("Correlation flow evaluation skipped: %s", type(exc).__name__)

    alerts: List[Alert] = []
    owner = (event.process_name or "network-flow")[:255]
    for match in sigma_matches:
        from app.rules.sigma.matcher import level_to_severity
        severity = level_to_severity(match.level)
        if await _suppressed(db, match.rule_id, event, severity):
            continue
        indicator = _indicator(event)
        cooldown = f"flowdet:sigma:{match.rule_id}:{agent_uuid}:{indicator}"
        if not await sentinelx._claim_cooldown(cooldown, 900):
            continue
        if rollback_callbacks is not None:
            async def _release_sigma_cooldown(key=cooldown):
                await sentinelx._release_cooldown(key)

            rollback_callbacks.append(_release_sigma_cooldown)
        technique = match.mitre_techniques[0] if match.mitre_techniques else None
        tactic = tactic_from_tags(match.tags)
        confidence = "low" if severity == SEV_INFO else "medium"
        flow_evidence = _flow_evidence(data, agent_uuid)
        evidence_sigma = {
            "source": "flow-detection",
            "engine": "sigma",
            "rule_id": match.rule_id,
            "rule_title": match.title,
            "mitre_techniques": match.mitre_techniques,
            "event_id": event.event_id,
            "event_time": event.time.isoformat(),
            "confidence": confidence,
            "flow": flow_evidence,
        }
        try:
            from app.services.alert_explanation import build_flow_explanation
            evidence_sigma["explanation"] = build_flow_explanation(
                engine="sigma",
                rule_id=match.rule_id,
                rule_title=match.title,
                severity=severity,
                confidence=confidence,
                flow=flow_evidence,
                event_id=event.event_id,
                event_time=event.time.isoformat(),
                rule_level=match.level,
                mitre_techniques=match.mitre_techniques,
            )
        except Exception:
            pass
        alerts.append(Alert(
            agent_id=agent_uuid,
            severity=severity,
            process_name=owner,
            event_type="network_flow",
            description=(
                f"[SIGMA_FLOW {match.rule_id}] {match.title} — "
                f"{event.dns_query or f'{event.dst_ip}:{event.dst_port}'} "
                f"({event.src_ip or 'unknown host'})"
            )[:2000],
            mitre_tactic_id=tactic[0] if tactic else None,
            mitre_tactic_name=tactic[1] if tactic else None,
            mitre_technique_id=technique,
            mitre_technique_name=technique_name(technique),
            evidence=evidence_sigma,
        ))

    for match in correlation_matches:
        if await _suppressed(db, match.rule_id, event, match.severity):
            continue
        key = f"flowdet:corr:{match.rule_id}:{agent_uuid}:{match.group_key}"
        if not await sentinelx._claim_cooldown(key, 900):
            continue
        if rollback_callbacks is not None:
            async def _release_corr_cooldown(cd_key=key):
                await sentinelx._release_cooldown(cd_key)

            rollback_callbacks.append(_release_corr_cooldown)
        technique = match.mitre[0] if match.mitre else None
        tactic = tactic_from_tags(match.tags)
        flow_evidence = _flow_evidence(data, agent_uuid)
        source_event_ids = list(match.source_event_ids or [])
        if event.event_id and event.event_id not in source_event_ids:
            source_event_ids.append(event.event_id)
        evidence_corr = {
            "source": "flow-detection",
            "engine": "correlation",
            "rule_id": match.rule_id,
            "rule_title": match.title,
            "observed": match.observed,
            "window_seconds": match.window_seconds,
            "group": match.group_label,
            "mitre_techniques": match.mitre,
            "event_id": event.event_id,
            "event_time": event.time.isoformat(),
            "source_event_ids": source_event_ids[:50],
            "source_event_ids_count": len(source_event_ids[:50]),
            "confidence": "medium",
            "flow": flow_evidence,
        }
        try:
            from app.services.alert_explanation import build_flow_explanation
            evidence_corr["explanation"] = build_flow_explanation(
                engine="correlation",
                rule_id=match.rule_id,
                rule_title=match.title,
                severity=match.severity,
                confidence="medium",
                flow=flow_evidence,
                event_id=event.event_id,
                event_time=event.time.isoformat(),
                observed=match.observed,
                window_seconds=match.window_seconds,
                group=match.group_label,
                mitre_techniques=match.mitre,
                source_event_ids=source_event_ids[:50],
            )
        except Exception:
            pass
        alerts.append(Alert(
            agent_id=agent_uuid,
            severity=match.severity,
            process_name=owner,
            event_type="network_flow",
            description=(
                f"[CORRELATION_FLOW {match.rule_id}] {match.title} "
                f"({match.group_label or event.src_ip or 'flow'}) — "
                f"{match.observed} eventi in {match.window_seconds}s"
            )[:2000],
            mitre_tactic_id=tactic[0] if tactic else None,
            mitre_tactic_name=tactic[1] if tactic else None,
            mitre_technique_id=technique,
            mitre_technique_name=technique_name(technique),
            evidence=evidence_corr,
        ))
    for alert in alerts:
        db.add(alert)
    if alerts:
        await db.flush()
    return alerts
