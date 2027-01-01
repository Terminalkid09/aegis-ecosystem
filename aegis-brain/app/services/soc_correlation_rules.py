"""Durable, versioned correlation rules over normalized SIEM events.

Rules are immutable per version: a new definition with the same name gets the
next version. Evaluation is a bounded batch read over a time window; matches
are deduplicated by rule version + entity + source event rows and emit one
alert with evidence references. No detection rule is mutated, no playbook is
executed and no response action is attempted.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import (
    Alert,
    SiemEvent,
    SocCorrelationMatch,
    SocCorrelationRule,
)
from app.rules.mitre import technique_name
from app.services import soc_entities
from app.services.siem_pipeline import get_or_create_source_agent

SEVERITIES = frozenset({"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"})
ENTITY_TYPES = frozenset({
    "hostname", "ip", "src_ip", "dst_ip", "user", "process_name",
    "domain", "file_hash",
})
STAGE_FIELDS = frozenset({
    "source", "source_type", "severity", "hostname", "ip", "user",
    "user_domain", "process_name", "parent_process_name", "command_line",
    "file_path", "file_name", "file_hash", "src_ip", "dst_ip", "protocol",
    "url", "http_method", "http_status", "domain", "dns_query", "signature",
    "category", "message",
})
STAGE_OPERATORS = frozenset({"equals", "contains", "in", "startswith", "endswith"})
MIN_WINDOW_SECONDS = 60
MAX_WINDOW_SECONDS = 24 * 3600
MAX_STAGES = 10
MAX_STAGE_VALUE_LENGTH = 512
MAX_MATCHES_PER_RULE = 20
MAX_RULES_LIMIT = 500
MAX_EVENTS_LIMIT = 50000
MIN_EVENTS_LIMIT = 100
CORRELATION_SOURCE_NAME = "correlation-rules"
CORRELATION_SOURCE_TYPE = "correlation"
_ALERT_EVENT_TYPE = "CORRELATION_RULE"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    return soc_entities.as_utc(value)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return soc_entities.iso(value)


def validate_stages(stages: Any) -> List[Dict[str, Any]]:
    if not isinstance(stages, list) or not 1 <= len(stages) <= MAX_STAGES:
        raise ValueError(f"stages must be a list of 1..{MAX_STAGES} objects")
    normalized: List[Dict[str, Any]] = []
    for index, stage in enumerate(stages):
        if not isinstance(stage, dict):
            raise ValueError(f"stages[{index}] must be an object")
        allowed_keys = {"field", "operator", "value"}
        extra_keys = set(stage) - allowed_keys
        if extra_keys:
            raise ValueError(f"stages[{index}] has unsupported keys: {', '.join(sorted(extra_keys))}")
        field = str(stage.get("field") or "").strip().lower()
        if field not in STAGE_FIELDS:
            raise ValueError(
                f"stages[{index}].field must be one of {', '.join(sorted(STAGE_FIELDS))}")
        operator = str(stage.get("operator") or "").strip().lower()
        if operator not in STAGE_OPERATORS:
            raise ValueError(
                f"stages[{index}].operator must be one of {', '.join(sorted(STAGE_OPERATORS))}")
        value = stage.get("value")
        if operator == "in":
            if not isinstance(value, list) or not 1 <= len(value) <= 50:
                raise ValueError(f"stages[{index}].value must be a list of 1..50 values for 'in'")
            clean_values = []
            for item in value:
                if isinstance(item, bool) or not isinstance(item, (str, int, float)):
                    raise ValueError(f"stages[{index}].value items must be strings or numbers")
                text = str(item).strip()
                if not text or len(text) > MAX_STAGE_VALUE_LENGTH:
                    raise ValueError(
                        f"stages[{index}].value items must be 1..{MAX_STAGE_VALUE_LENGTH} characters")
                clean_values.append(text)
            clean_value: Any = clean_values
        else:
            if isinstance(value, bool) or not isinstance(value, (str, int, float)):
                raise ValueError(f"stages[{index}].value must be a string or number")
            clean_value = str(value).strip()
            if not clean_value or len(clean_value) > MAX_STAGE_VALUE_LENGTH:
                raise ValueError(
                    f"stages[{index}].value must be 1..{MAX_STAGE_VALUE_LENGTH} characters")
        normalized.append({"field": field, "operator": operator, "value": clean_value})
    return normalized


def validate_rule_fields(
    *, name: Any, description: Any, severity: Any, entity_type: Any,
    window_seconds: Any, mitre_technique_id: Any,
) -> Dict[str, Any]:
    clean_name = (name or "").strip() if isinstance(name, str) else ""
    if not 1 <= len(clean_name) <= 128:
        raise ValueError("name must be 1..128 characters")
    clean_description = None
    if description is not None:
        if not isinstance(description, str):
            raise ValueError("description must be a string")
        clean_description = description.strip()[:4000] or None
    clean_severity = str(severity or "MEDIUM").strip().upper()
    if clean_severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {', '.join(sorted(SEVERITIES))}")
    clean_entity = str(entity_type or "").strip().lower()
    if clean_entity not in ENTITY_TYPES:
        raise ValueError(f"entity_type must be one of {', '.join(sorted(ENTITY_TYPES))}")
    if isinstance(window_seconds, bool):
        raise ValueError("window_seconds must be an integer")
    try:
        clean_window = int(window_seconds)
    except (TypeError, ValueError) as exc:
        raise ValueError("window_seconds must be an integer") from exc
    if not MIN_WINDOW_SECONDS <= clean_window <= MAX_WINDOW_SECONDS:
        raise ValueError(
            f"window_seconds must be between {MIN_WINDOW_SECONDS} and {MAX_WINDOW_SECONDS}")
    clean_technique = None
    if mitre_technique_id is not None:
        if not isinstance(mitre_technique_id, str):
            raise ValueError("mitre_technique_id must be a string")
        clean_technique = mitre_technique_id.strip().upper()[:32] or None
    return {
        "name": clean_name,
        "description": clean_description,
        "severity": clean_severity,
        "entity_type": clean_entity,
        "window_seconds": clean_window,
        "mitre_technique_id": clean_technique,
    }


def serialize_rule(rule: SocCorrelationRule) -> Dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.name,
        "version": rule.version,
        "description": rule.description,
        "severity": rule.severity,
        "enabled": bool(rule.enabled),
        "window_seconds": rule.window_seconds,
        "entity_type": rule.entity_type,
        "stages": rule.stages or [],
        "mitre_technique_id": rule.mitre_technique_id,
        "created_by": rule.created_by,
        "created_at": _iso(rule.created_at),
        "updated_at": _iso(rule.updated_at),
        "immutable_definition": True,
    }


def serialize_match(match: SocCorrelationMatch) -> Dict[str, Any]:
    evidence = match.evidence or {}
    return {
        "id": match.id,
        "rule_id": match.rule_id,
        "rule_version": match.rule_version,
        "dedupe_key": match.dedupe_key,
        "entity_type": match.entity_type,
        "entity_value": match.entity_value,
        "alert_id": match.alert_id,
        "matched_at": _iso(match.matched_at),
        "event_ids": evidence.get("source_event_ids") or [],
        "evidence": evidence,
        "created_at": _iso(match.created_at),
    }


async def get_rule(db: AsyncSession, rule_id: int) -> Optional[SocCorrelationRule]:
    return await db.get(SocCorrelationRule, rule_id)


async def list_rules(
    db: AsyncSession, *, name: Optional[str] = None, enabled: Optional[bool] = None,
) -> List[SocCorrelationRule]:
    stmt = select(SocCorrelationRule)
    if name:
        stmt = stmt.where(SocCorrelationRule.name == name.strip())
    if enabled is not None:
        stmt = stmt.where(SocCorrelationRule.enabled.is_(bool(enabled)))
    stmt = stmt.order_by(
        SocCorrelationRule.name.asc(), SocCorrelationRule.version.desc(), SocCorrelationRule.id.desc()
    ).limit(MAX_RULES_LIMIT)
    return list((await db.execute(stmt)).scalars().all())


async def create_rule(
    db: AsyncSession, *, name: str, description: Optional[str], severity: str,
    entity_type: str, window_seconds: int, stages: Any,
    mitre_technique_id: Optional[str] = None, enabled: bool = False,
    created_by: Optional[int] = None,
) -> SocCorrelationRule:
    clean = validate_rule_fields(
        name=name, description=description, severity=severity,
        entity_type=entity_type, window_seconds=window_seconds,
        mitre_technique_id=mitre_technique_id,
    )
    clean_stages = validate_stages(stages)
    current_max = (await db.execute(
        select(func.max(SocCorrelationRule.version)).where(
            SocCorrelationRule.name == clean["name"])
    )).scalar() or 0
    rule = SocCorrelationRule(
        name=clean["name"],
        version=int(current_max) + 1,
        description=clean["description"],
        severity=clean["severity"],
        enabled=bool(enabled),
        window_seconds=clean["window_seconds"],
        entity_type=clean["entity_type"],
        stages=clean_stages,
        mitre_technique_id=clean["mitre_technique_id"],
        created_by=created_by,
    )
    db.add(rule)
    if rule.enabled:
        await _disable_other_versions(db, rule.name, exclude_id=None)
    await db.flush()
    await db.refresh(rule)
    return rule


async def _disable_other_versions(
    db: AsyncSession, name: str, *, exclude_id: Optional[int],
) -> List[int]:
    rows = list((await db.execute(
        select(SocCorrelationRule).where(
            SocCorrelationRule.name == name,
            SocCorrelationRule.enabled.is_(True),
        )
    )).scalars().all())
    disabled: List[int] = []
    for row in rows:
        if exclude_id is not None and row.id == exclude_id:
            continue
        row.enabled = False
        row.updated_at = _now()
        disabled.append(row.id)
    return disabled


async def update_rule(
    db: AsyncSession, rule: SocCorrelationRule, *, enabled: Optional[bool] = None,
    description: Optional[str] = None, has_description: bool = False,
) -> Tuple[SocCorrelationRule, List[int]]:
    disabled_other: List[int] = []
    if has_description:
        if description is not None and not isinstance(description, str):
            raise ValueError("description must be a string")
        rule.description = (description or "").strip()[:4000] or None
    if enabled is not None:
        if bool(enabled):
            disabled_other = await _disable_other_versions(
                db, rule.name, exclude_id=rule.id)
            rule.enabled = True
        else:
            rule.enabled = False
    rule.updated_at = _now()
    await db.flush()
    await db.refresh(rule)
    return rule, disabled_other


def _event_value(event: SiemEvent, field: str) -> Optional[str]:
    if field == "http_status":
        value = event.http_status
    else:
        value = getattr(event, field, None)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _stage_matches(event: SiemEvent, stage: Dict[str, Any]) -> bool:
    actual = _event_value(event, str(stage["field"]))
    if actual is None:
        return False
    actual_lower = actual.lower()
    operator = stage["operator"]
    expected = stage["value"]
    if operator == "in":
        return any(actual_lower == str(item).lower() for item in expected)
    target = str(expected).lower()
    if operator == "equals":
        return actual_lower == target
    if operator == "contains":
        return target in actual_lower
    if operator == "startswith":
        return actual_lower.startswith(target)
    if operator == "endswith":
        return actual_lower.endswith(target)
    return False


def find_sequences(
    events: Sequence[SiemEvent], *, stages: Sequence[Dict[str, Any]],
    entity_type: str, max_matches: int = MAX_MATCHES_PER_RULE,
) -> List[Tuple[str, List[SiemEvent]]]:
    """Return non-overlapping ordered stage chains grouped by entity value."""
    groups: Dict[str, List[SiemEvent]] = {}
    for event in events:
        entity_value = _event_value(event, entity_type)
        if not entity_value:
            continue
        groups.setdefault(entity_value, []).append(event)
    found: List[Tuple[str, List[SiemEvent]]] = []
    for entity_value in sorted(groups):
        group = sorted(groups[entity_value], key=lambda e: (e.time, e.id))
        start = 0
        while start < len(group) and len(found) < max_matches:
            if not _stage_matches(group[start], stages[0]):
                start += 1
                continue
            chain = [group[start]]
            cursor = start
            matched = True
            for stage in stages[1:]:
                next_index = None
                for index in range(cursor + 1, len(group)):
                    if _stage_matches(group[index], stage):
                        next_index = index
                        break
                if next_index is None:
                    matched = False
                    break
                cursor = next_index
                chain.append(group[cursor])
            if matched:
                found.append((entity_value, chain))
                start = cursor + 1
            else:
                start += 1
    return found


def _dedupe_key(
    rule: SocCorrelationRule, *, entity_type: str, entity_value: str,
    chain: Sequence[SiemEvent],
) -> str:
    raw = "|".join([
        str(rule.id), str(rule.version), entity_type, entity_value,
        ",".join(str(event.id) for event in chain),
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _chain_evidence(
    rule: SocCorrelationRule, *, entity_type: str, entity_value: str,
    chain: Sequence[SiemEvent], dedupe_key: str, now: datetime,
) -> Dict[str, Any]:
    stages = rule.stages or []
    stage_evidence = []
    for index, event in enumerate(chain):
        stage = stages[index] if index < len(stages) else {}
        stage_evidence.append({
            "stage": index + 1,
            "event_row_id": event.id,
            "event_id": event.event_id,
            "time": _iso(event.time),
            "field": stage.get("field"),
            "operator": stage.get("operator"),
            "matched_value": _event_value(event, str(stage.get("field") or "")) if stage else None,
        })
    return {
        "detector": "correlation_rule",
        "rule_id": rule.id,
        "rule_name": rule.name,
        "rule_version": rule.version,
        "dedupe_key": dedupe_key,
        "entity": {"type": entity_type, "value": entity_value},
        "window_seconds": rule.window_seconds,
        "stages": stage_evidence,
        "source_event_ids": [event.event_id for event in chain],
        "source_event_rows": [event.id for event in chain],
        "matched_at": now.isoformat(),
        "auto_response": False,
        "confidence": "correlation_rule",
    }


def _build_alert(
    rule: SocCorrelationRule, *, agent_id: Any, entity_type: str, entity_value: str,
    chain: Sequence[SiemEvent], evidence: Dict[str, Any],
) -> Alert:
    last = chain[-1]
    technique = rule.mitre_technique_id
    description = (
        f"[CORRELATION_RULE {rule.name} v{rule.version}] "
        f"{rule.description or 'sequence matched'} — {len(chain)} stages within "
        f"{rule.window_seconds}s on {entity_type}={entity_value}"
    )[:2000]
    process_name = (last.process_name or entity_value or rule.name)[:255]
    return Alert(
        agent_id=agent_id,
        severity=rule.severity,
        pid=last.pid,
        process_name=process_name,
        event_type=_ALERT_EVENT_TYPE,
        description=description,
        mitre_technique_id=technique,
        mitre_technique_name=technique_name(technique) if technique else None,
        evidence=evidence,
    )


async def evaluate_rules(
    db: AsyncSession, *, dry_run: bool = True, now: Optional[datetime] = None,
    limit_rules: int = MAX_RULES_LIMIT, max_events: int = 5000,
) -> Dict[str, Any]:
    if isinstance(limit_rules, bool) or not 1 <= int(limit_rules) <= MAX_RULES_LIMIT:
        raise ValueError(f"limit_rules must be between 1 and {MAX_RULES_LIMIT}")
    if isinstance(max_events, bool) or not MIN_EVENTS_LIMIT <= int(max_events) <= MAX_EVENTS_LIMIT:
        raise ValueError(
            f"max_events must be between {MIN_EVENTS_LIMIT} and {MAX_EVENTS_LIMIT}")
    current = _as_utc(now) if now is not None else _now()
    rules = list((await db.execute(
        select(SocCorrelationRule)
        .where(SocCorrelationRule.enabled.is_(True))
        .order_by(SocCorrelationRule.id.asc())
        .limit(int(limit_rules))
    )).scalars().all())

    remaining_events = int(max_events)
    events_scanned = 0
    events_truncated = False
    matches_out: List[Dict[str, Any]] = []
    emitted_alerts: List[Dict[str, Any]] = []
    rules_skipped = 0
    source_agent_id = None

    for rule in rules:
        if remaining_events <= 0:
            rules_skipped += 1
            continue
        cutoff = current - timedelta(seconds=int(rule.window_seconds))
        rows = list((await db.execute(
            select(SiemEvent)
            .where(SiemEvent.time >= cutoff, SiemEvent.time <= current)
            .order_by(SiemEvent.time.asc(), SiemEvent.id.asc())
            .limit(remaining_events + 1)
        )).scalars().all())
        if len(rows) > remaining_events:
            events_truncated = True
            rows = rows[:remaining_events]
        events_scanned += len(rows)
        remaining_events -= len(rows)
        if not rows:
            continue
        try:
            stages = validate_stages(rule.stages or [])
        except ValueError:
            continue
        sequences = find_sequences(
            rows, stages=stages, entity_type=rule.entity_type,
            max_matches=MAX_MATCHES_PER_RULE)
        if not sequences:
            continue
        candidate_keys = [
            _dedupe_key(rule, entity_type=rule.entity_type, entity_value=value, chain=chain)
            for value, chain in sequences
        ]
        existing_rows = list((await db.execute(
            select(SocCorrelationMatch).where(
                SocCorrelationMatch.dedupe_key.in_(candidate_keys))
        )).scalars().all()) if candidate_keys else []
        existing_by_key = {row.dedupe_key: row for row in existing_rows}
        for (entity_value, chain), key in zip(sequences, candidate_keys):
            evidence = _chain_evidence(
                rule, entity_type=rule.entity_type, entity_value=entity_value,
                chain=chain, dedupe_key=key, now=current)
            preview = {
                "rule_id": rule.id,
                "rule_name": rule.name,
                "rule_version": rule.version,
                "severity": rule.severity,
                "entity_type": rule.entity_type,
                "entity_value": entity_value,
                "dedupe_key": key,
                "matched_at": current.isoformat(),
                "event_ids": [event.event_id for event in chain],
                "stage_count": len(stages),
                "already_emitted": key in existing_by_key,
                "emitted": False,
                "match_id": None,
                "alert_id": existing_by_key[key].alert_id if key in existing_by_key else None,
            }
            if key not in existing_by_key and not dry_run:
                if source_agent_id is None:
                    source_agent = await get_or_create_source_agent(
                        db, CORRELATION_SOURCE_NAME, CORRELATION_SOURCE_TYPE)
                    source_agent_id = source_agent.agent_id
                alert = _build_alert(
                    rule, agent_id=source_agent_id, entity_type=rule.entity_type,
                    entity_value=entity_value, chain=chain, evidence=evidence)
                db.add(alert)
                await db.flush()
                match_row = SocCorrelationMatch(
                    rule_id=rule.id,
                    rule_version=rule.version,
                    dedupe_key=key,
                    entity_type=rule.entity_type,
                    entity_value=entity_value[:512],
                    alert_id=alert.id,
                    matched_at=current,
                    evidence=evidence,
                )
                db.add(match_row)
                await db.flush()
                preview.update({
                    "emitted": True,
                    "match_id": match_row.id,
                    "alert_id": alert.id,
                })
                emitted_alerts.append({
                    "alert_id": alert.id,
                    "match_id": match_row.id,
                    "rule_id": rule.id,
                    "rule_name": rule.name,
                    "rule_version": rule.version,
                    "dedupe_key": key,
                    "entity_type": rule.entity_type,
                    "entity_value": entity_value,
                })
            matches_out.append(preview)

    return {
        "generated_at": current.isoformat(),
        "dry_run": bool(dry_run),
        "rules_scanned": len(rules) - rules_skipped,
        "rules_skipped": rules_skipped,
        "events_scanned": events_scanned,
        "events_truncated": events_truncated,
        "matches": matches_out,
        "match_count": len(matches_out),
        "emitted_alert_count": len(emitted_alerts),
        "emitted_alerts": emitted_alerts,
        "limits": {
            "limit_rules": int(limit_rules),
            "max_events": int(max_events),
            "max_matches_per_rule": MAX_MATCHES_PER_RULE,
        },
        "automatic_actions": False,
        "note": (
            "Preview only; no alert or match row was written."
            if dry_run else
            "Alerts and match rows written; no playbook, suppression or response action was run."
        ),
    }


async def list_matches(
    db: AsyncSession, *, rule_id: Optional[int] = None, limit: int = 50,
) -> List[SocCorrelationMatch]:
    stmt = select(SocCorrelationMatch)
    if rule_id is not None:
        stmt = stmt.where(SocCorrelationMatch.rule_id == rule_id)
    stmt = stmt.order_by(
        SocCorrelationMatch.matched_at.desc(), SocCorrelationMatch.id.desc()
    ).limit(max(1, min(int(limit), 200)))
    return list((await db.execute(stmt)).scalars().all())
