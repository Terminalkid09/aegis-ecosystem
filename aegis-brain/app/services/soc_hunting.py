"""SOC threat hunting workspace: cases, versioned hypotheses, open questions,
bounded/comparable runs, cited evidence and draft-only detection proposals.

No function in this module creates, updates or activates a detection rule.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import (
    Alert,
    Incident,
    SocDetectionProposal,
    SocHuntingCase,
    SocHuntingEvidence,
    SocHuntingHypothesis,
    SocHuntingQuestion,
    SocHuntingRun,
    SocSavedQuery,
)
from app.services import soc_entities, soc_investigation, soc_saved_queries, siem_store

CASE_STATUSES = frozenset({"open", "active", "blocked", "closed"})
HYPOTHESIS_STATUSES = frozenset({"open", "supported", "refuted", "inconclusive"})
QUESTION_STATUSES = frozenset({"open", "answered", "deferred"})
PROPOSAL_SEVERITIES = frozenset({"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"})
EVIDENCE_STORES = frozenset({"siem", "alert", "flow", "incident", "deception", "timeline", "manual"})
MAX_RESULT_REFS = 200
_FIELD_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return soc_entities.iso(value)


def _parse_optional_dt(value: Any, field: str) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return soc_entities.as_utc(value)
    if isinstance(value, str):
        try:
            return soc_entities.as_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
        except ValueError as exc:
            raise ValueError(f"{field} must be an ISO-8601 datetime") from exc
    raise ValueError(f"{field} must be an ISO-8601 datetime")


def _validate_text(value: Any, field: str, *, max_length: int, required: bool = False) -> Optional[str]:
    if value is None:
        if required:
            raise ValueError(f"{field} is required")
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    text = value.strip()
    if required and not text:
        raise ValueError(f"{field} is required")
    if len(text) > max_length:
        raise ValueError(f"{field} too long (max {max_length})")
    return text or None


# ─── serializers ──────────────────────────────────────────────────────────────

def serialize_case(case: SocHuntingCase) -> Dict[str, Any]:
    return {
        "id": case.id, "title": case.title, "description": case.description,
        "status": case.status, "alert_id": case.alert_id,
        "incident_id": case.incident_id, "hostname": case.hostname,
        "created_by": case.created_by,
        "created_at": _iso(case.created_at), "updated_at": _iso(case.updated_at),
    }


def serialize_hypothesis(item: SocHuntingHypothesis) -> Dict[str, Any]:
    return {
        "id": item.id, "case_id": item.case_id, "version": item.version,
        "statement": item.statement, "status": item.status,
        "rationale": item.rationale, "created_by": item.created_by,
        "created_at": _iso(item.created_at), "immutable": True,
    }


def serialize_question(item: SocHuntingQuestion) -> Dict[str, Any]:
    return {
        "id": item.id, "case_id": item.case_id, "text": item.text,
        "status": item.status, "answer": item.answer,
        "linked_entity_type": item.linked_entity_type,
        "linked_entity_value": item.linked_entity_value,
        "created_by": item.created_by,
        "created_at": _iso(item.created_at), "updated_at": _iso(item.updated_at),
    }


def serialize_run(run: SocHuntingRun) -> Dict[str, Any]:
    return {
        "id": run.id, "case_id": run.case_id,
        "hypothesis_version_id": run.hypothesis_version_id,
        "saved_query_id": run.saved_query_id, "query_type": run.query_type,
        "query": run.query, "summary": run.summary,
        "result_refs": run.result_refs or [], "result_hash": run.result_hash,
        "result_count": run.result_count, "refs_truncated": bool(run.refs_truncated),
        "created_by": run.created_by, "created_at": _iso(run.created_at),
    }


def serialize_evidence(item: SocHuntingEvidence) -> Dict[str, Any]:
    return {
        "id": item.id, "case_id": item.case_id, "run_id": item.run_id,
        "hypothesis_version_id": item.hypothesis_version_id,
        "alert_id": item.alert_id, "store": item.store,
        "event_ref": item.event_ref, "entity_type": item.entity_type,
        "entity_value": item.entity_value, "label": item.label,
        "note": item.note, "created_by": item.created_by,
        "created_at": _iso(item.created_at),
    }


def serialize_proposal(item: SocDetectionProposal) -> Dict[str, Any]:
    return {
        "id": item.id, "case_id": item.case_id,
        "hypothesis_version_id": item.hypothesis_version_id,
        "alert_id": item.alert_id, "title": item.title,
        "description": item.description, "severity": item.severity,
        "target_field": item.target_field, "pattern": item.pattern,
        "conditions": item.conditions or [], "status": item.status,
        "created_by": item.created_by,
        "created_at": _iso(item.created_at), "updated_at": _iso(item.updated_at),
        "rule_created": False, "rule_activated": False,
    }


# ─── cases / hypotheses / questions ──────────────────────────────────────────

async def get_case(db: AsyncSession, case_id: int) -> Optional[SocHuntingCase]:
    return await db.get(SocHuntingCase, case_id)


async def list_cases(
    db: AsyncSession, *, status: Optional[str] = None, alert_id: Optional[int] = None,
    limit: int = 100,
) -> List[SocHuntingCase]:
    stmt = select(SocHuntingCase)
    if status:
        normalized = status.strip().lower()
        if normalized not in CASE_STATUSES:
            raise ValueError(f"status must be one of {', '.join(sorted(CASE_STATUSES))}")
        stmt = stmt.where(SocHuntingCase.status == normalized)
    if alert_id is not None:
        stmt = stmt.where(SocHuntingCase.alert_id == alert_id)
    stmt = stmt.order_by(SocHuntingCase.updated_at.desc(), SocHuntingCase.id.desc())
    stmt = stmt.limit(max(1, min(int(limit), 200)))
    return list((await db.execute(stmt)).scalars().all())


async def create_case(
    db: AsyncSession, *, title: str, description: Optional[str] = None,
    status: Optional[str] = None, alert_id: Optional[int] = None,
    incident_id: Optional[int] = None, hostname: Optional[str] = None,
    created_by: Optional[int] = None,
) -> SocHuntingCase:
    clean_title = _validate_text(title, "title", max_length=255, required=True)
    clean_status = (status or "open").strip().lower()
    if clean_status not in CASE_STATUSES:
        raise ValueError(f"status must be one of {', '.join(sorted(CASE_STATUSES))}")
    if alert_id is not None and await db.get(Alert, alert_id) is None:
        raise ValueError("alert not found")
    if incident_id is not None and await db.get(Incident, incident_id) is None:
        raise ValueError("incident not found")
    clean_host = None
    if hostname:
        clean_host = soc_entities.normalize_host(hostname)
        if not clean_host:
            raise ValueError("invalid hostname")
    case = SocHuntingCase(
        title=clean_title,
        description=_validate_text(description, "description", max_length=4000),
        status=clean_status, alert_id=alert_id, incident_id=incident_id,
        hostname=clean_host, created_by=created_by,
    )
    db.add(case)
    await db.flush()
    await db.refresh(case)
    return case


async def update_case(db: AsyncSession, case: SocHuntingCase, changes: Dict[str, Any]) -> SocHuntingCase:
    if "title" in changes and changes["title"] is not None:
        case.title = _validate_text(changes["title"], "title", max_length=255, required=True)
    if "description" in changes:
        case.description = _validate_text(changes["description"], "description", max_length=4000)
    if "status" in changes and changes["status"] is not None:
        normalized = str(changes["status"]).strip().lower()
        if normalized not in CASE_STATUSES:
            raise ValueError(f"status must be one of {', '.join(sorted(CASE_STATUSES))}")
        case.status = normalized
    if "hostname" in changes:
        raw = changes["hostname"]
        if raw:
            clean_host = soc_entities.normalize_host(raw)
            if not clean_host:
                raise ValueError("invalid hostname")
            case.hostname = clean_host
        else:
            case.hostname = None
    case.updated_at = _now()
    await db.flush()
    await db.refresh(case)
    return case


async def delete_case(db: AsyncSession, case: SocHuntingCase) -> None:
    await db.delete(case)
    await db.flush()


async def list_hypotheses(db: AsyncSession, case_id: int) -> List[SocHuntingHypothesis]:
    rows = (await db.execute(
        select(SocHuntingHypothesis).where(SocHuntingHypothesis.case_id == case_id)
        .order_by(SocHuntingHypothesis.version.asc())
    )).scalars().all()
    return list(rows)


async def add_hypothesis(
    db: AsyncSession, *, case: SocHuntingCase, statement: str,
    rationale: Optional[str] = None, status: Optional[str] = None,
    created_by: Optional[int] = None,
) -> SocHuntingHypothesis:
    clean_statement = _validate_text(statement, "statement", max_length=4000, required=True)
    clean_status = (status or "open").strip().lower()
    if clean_status not in HYPOTHESIS_STATUSES:
        raise ValueError(f"status must be one of {', '.join(sorted(HYPOTHESIS_STATUSES))}")
    current_max = (await db.execute(
        select(func.max(SocHuntingHypothesis.version)).where(SocHuntingHypothesis.case_id == case.id)
    )).scalar() or 0
    item = SocHuntingHypothesis(
        case_id=case.id, version=int(current_max) + 1, statement=clean_statement,
        status=clean_status,
        rationale=_validate_text(rationale, "rationale", max_length=4000),
        created_by=created_by,
    )
    db.add(item)
    case.updated_at = _now()
    await db.flush()
    await db.refresh(item)
    return item


async def list_questions(db: AsyncSession, case_id: int) -> List[SocHuntingQuestion]:
    rows = (await db.execute(
        select(SocHuntingQuestion).where(SocHuntingQuestion.case_id == case_id)
        .order_by(SocHuntingQuestion.id.asc())
    )).scalars().all()
    return list(rows)


def _normalize_linked_entity(
    entity_type: Optional[str], entity_value: Optional[str],
) -> tuple[Optional[str], Optional[str]]:
    if not entity_type and not entity_value:
        return None, None
    if not entity_type or not entity_value:
        raise ValueError("linked_entity_type and linked_entity_value must be provided together")
    normalized_type = entity_type.strip().lower()
    if normalized_type not in soc_entities.ENTITY_TYPES:
        raise ValueError(f"linked_entity_type must be one of {', '.join(soc_entities.ENTITY_TYPES)}")
    normalized_value = soc_entities.normalize_entity(normalized_type, entity_value)
    if not normalized_value:
        raise ValueError(f"invalid linked {normalized_type} value")
    return normalized_type, normalized_value


async def add_question(
    db: AsyncSession, *, case: SocHuntingCase, text: str,
    linked_entity_type: Optional[str] = None, linked_entity_value: Optional[str] = None,
    created_by: Optional[int] = None,
) -> SocHuntingQuestion:
    clean_text = _validate_text(text, "text", max_length=2000, required=True)
    entity_type, entity_value = _normalize_linked_entity(linked_entity_type, linked_entity_value)
    item = SocHuntingQuestion(
        case_id=case.id, text=clean_text, status="open",
        linked_entity_type=entity_type, linked_entity_value=entity_value,
        created_by=created_by,
    )
    db.add(item)
    case.updated_at = _now()
    await db.flush()
    await db.refresh(item)
    return item


async def update_question(
    db: AsyncSession, question: SocHuntingQuestion, changes: Dict[str, Any],
) -> SocHuntingQuestion:
    if "text" in changes and changes["text"] is not None:
        question.text = _validate_text(changes["text"], "text", max_length=2000, required=True)
    if "answer" in changes:
        question.answer = _validate_text(changes["answer"], "answer", max_length=4000)
    if "status" in changes and changes["status"] is not None:
        normalized = str(changes["status"]).strip().lower()
        if normalized not in QUESTION_STATUSES:
            raise ValueError(f"status must be one of {', '.join(sorted(QUESTION_STATUSES))}")
        if normalized == "answered" and not (changes.get("answer") or question.answer):
            raise ValueError("answer is required when status is answered")
        question.status = normalized
    if "linked_entity_type" in changes or "linked_entity_value" in changes:
        entity_type, entity_value = _normalize_linked_entity(
            changes.get("linked_entity_type", question.linked_entity_type),
            changes.get("linked_entity_value", question.linked_entity_value),
        )
        question.linked_entity_type = entity_type
        question.linked_entity_value = entity_value
    case = await db.get(SocHuntingCase, question.case_id)
    if case:
        case.updated_at = _now()
    question.updated_at = _now()
    await db.flush()
    await db.refresh(question)
    return question


# ─── query execution for runs ─────────────────────────────────────────────────

def _hash_result(refs: List[str], result_count: int, extra: Optional[Dict[str, Any]] = None) -> str:
    payload = {"refs": sorted(refs), "result_count": int(result_count), "extra": extra or {}}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _limit_from_query(query: Dict[str, Any], default: int = 100) -> int:
    try:
        value = int(query.get("limit", default))
    except (TypeError, ValueError) as exc:
        raise ValueError("limit must be an integer") from exc
    return max(1, min(value, MAX_RESULT_REFS))


async def execute_hunting_query(
    db: AsyncSession, *, query_type: str, query: Dict[str, Any],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Run one bounded hunting query and return summary + comparable refs."""
    qtype = (query_type or "").strip().lower()
    params = query or {}
    if not isinstance(params, dict):
        raise ValueError("query must be an object")
    reference = soc_entities.as_utc(now) if now is not None else _now()

    if qtype == "search":
        since = _parse_optional_dt(params.get("since"), "since")
        until = _parse_optional_dt(params.get("until"), "until")
        hours = params.get("hours", 24)
        try:
            hours = max(1, min(int(hours or 24), 720))
        except (TypeError, ValueError) as exc:
            raise ValueError("hours must be an integer") from exc
        start, end = soc_entities.resolve_window(
            hours=hours, since=since, until=until, now=reference)
        filters = params.get("filters") or {}
        if not isinstance(filters, dict):
            raise ValueError("filters must be an object")
        text = _validate_text(params.get("text"), "text", max_length=256)
        order = str(params.get("order") or "desc").lower()
        if order not in {"asc", "desc"}:
            raise ValueError("order must be asc or desc")
        limit = _limit_from_query(params)
        result = await siem_store.query_events(
            db, since=start, until=end, text=text, filters=filters,
            limit=limit, offset=0, order=order,
        )
        items = result.get("items") or []
        refs = [f"siem:{item['id']}" for item in items if item.get("id") is not None][:MAX_RESULT_REFS]
        total = int(result.get("total") or 0)
        summary = {
            "query_type": "search",
            "total": total,
            "returned": len(items),
            "limit": limit,
            "text_present": bool(text),
            "filter_keys": sorted(str(key) for key in filters.keys()),
            "window": {"start": _iso(start), "end": _iso(end)},
            "items": items[:20],
        }
        refs_truncated = total > len(refs) or len(items) > len(refs)
        result_count = total
        result_hash = _hash_result(refs, result_count, {"type": "search", "total": total})
        return {
            "summary": summary, "result_refs": refs, "result_count": result_count,
            "result_hash": result_hash, "refs_truncated": refs_truncated,
        }

    if qtype == "entity_pivot":
        entity_type = str(params.get("entity_type") or "").strip().lower()
        value = params.get("value")
        since = _parse_optional_dt(params.get("since"), "since")
        until = _parse_optional_dt(params.get("until"), "until")
        hours = params.get("hours", 24)
        try:
            hours = max(1, min(int(hours or 24), 720))
        except (TypeError, ValueError) as exc:
            raise ValueError("hours must be an integer") from exc
        limit = _limit_from_query(params, default=100)
        bucket_minutes = params.get("bucket_minutes")
        if bucket_minutes is not None:
            try:
                bucket_minutes = int(bucket_minutes)
            except (TypeError, ValueError) as exc:
                raise ValueError("bucket_minutes must be an integer") from exc
        pivot = await soc_entities.pivot_entity(
            db, entity_type=entity_type, value=value, hours=hours,
            since=since, until=until, limit=limit,
            bucket_minutes=bucket_minutes, now=reference,
        )
        refs = [str(item["ref"]) for item in pivot["items"]][:MAX_RESULT_REFS]
        total = int(pivot["total"])
        summary = {
            "query_type": "entity_pivot",
            "entity": pivot["entity"],
            "window": pivot["window"],
            "total": total,
            "returned": pivot["returned"],
            "limit": pivot["limit"],
            "stores": pivot["stores"],
            "truncated": pivot["truncated"],
            "related_top": pivot["related"][:10],
            "histogram_bucket_minutes": pivot["histogram"]["bucket_minutes"],
        }
        refs_truncated = bool(pivot["truncated"] or total > len(refs))
        result_hash = _hash_result(refs, total, {"type": "entity_pivot", "entity": pivot["entity"]})
        return {
            "summary": summary, "result_refs": refs, "result_count": total,
            "result_hash": result_hash, "refs_truncated": refs_truncated,
        }

    if qtype == "entity_aggregate":
        entity_type = params.get("entity_type")
        if entity_type is not None:
            entity_type = str(entity_type).strip().lower()
        group_by = str(params.get("group_by") or "entity").strip().lower()
        since = _parse_optional_dt(params.get("since"), "since")
        until = _parse_optional_dt(params.get("until"), "until")
        hours = params.get("hours", 24)
        try:
            hours = max(1, min(int(hours or 24), 720))
        except (TypeError, ValueError) as exc:
            raise ValueError("hours must be an integer") from exc
        limit = _limit_from_query(params, default=20)
        bucket_minutes = params.get("bucket_minutes")
        if bucket_minutes is not None:
            try:
                bucket_minutes = int(bucket_minutes)
            except (TypeError, ValueError) as exc:
                raise ValueError("bucket_minutes must be an integer") from exc
        aggregate = await soc_entities.aggregate_entities(
            db, entity_type=entity_type, group_by=group_by, hours=hours,
            since=since, until=until, limit=limit,
            bucket_minutes=bucket_minutes, now=reference,
        )
        top = aggregate["top"]
        refs = [f"agg:{aggregate['group_by']}:{item['value']}" for item in top][:MAX_RESULT_REFS]
        result_count = len(top)
        summary = {
            "query_type": "entity_aggregate",
            "group_by": aggregate["group_by"],
            "entity_type": aggregate["entity_type"],
            "window": aggregate["window"],
            "top": top,
            "distinct_values": aggregate["distinct_values"],
            "total_events": aggregate["total_events"],
            "total_observations": aggregate["total_observations"],
            "truncated": aggregate["truncated"],
            "scanned": aggregate["scanned"],
            "histogram_bucket_minutes": aggregate["histogram"]["bucket_minutes"],
        }
        refs_truncated = bool(aggregate["truncated"] or aggregate["distinct_values"] > len(refs))
        result_hash = _hash_result(
            refs, result_count,
            {"type": "entity_aggregate", "top": [[item["value"], item["count"]] for item in top]},
        )
        return {
            "summary": summary, "result_refs": refs, "result_count": result_count,
            "result_hash": result_hash, "refs_truncated": refs_truncated,
        }

    if qtype == "investigation":
        try:
            alert_id = int(params.get("alert_id"))
        except (TypeError, ValueError) as exc:
            raise ValueError("alert_id must be an integer") from exc
        since = _parse_optional_dt(params.get("since"), "since")
        until = _parse_optional_dt(params.get("until"), "until")
        hours = params.get("hours", 24)
        try:
            hours = max(1, min(int(hours or 24), 720))
        except (TypeError, ValueError) as exc:
            raise ValueError("hours must be an integer") from exc
        limit = _limit_from_query(params, default=200)
        gap_minutes = params.get("gap_minutes", 15)
        try:
            gap_minutes = max(0, min(int(gap_minutes), 1440))
        except (TypeError, ValueError) as exc:
            raise ValueError("gap_minutes must be an integer") from exc
        investigation = await soc_investigation.investigate_alert(
            db, alert_id=alert_id, hours=hours, since=since, until=until,
            limit=min(limit, 500), gap_minutes=gap_minutes, now=reference,
        )
        if investigation is None:
            raise ValueError("alert not found")
        timeline_items = investigation["timeline"]["items"]
        refs = [str(item["id"]) for item in timeline_items][:MAX_RESULT_REFS]
        total_items = int(investigation["timeline"]["total_items"])
        summary = {
            "query_type": "investigation",
            "alert_id": alert_id,
            "window": investigation["window"],
            "counts_by_source": investigation["timeline"]["counts_by_source"],
            "counts_by_phase": investigation["timeline"]["counts_by_phase"],
            "total_items": total_items,
            "returned_items": investigation["timeline"]["returned_items"],
            "timeline_truncated": investigation["timeline"]["truncated"],
            "indicator_count": len(investigation["indicators"]),
            "indicators": investigation["indicators"][:20],
            "gap_notes": investigation["gaps"]["notes"],
            "gap_intervals": investigation["gaps"]["interval_count"],
            "unresolved_parent_pids": investigation["process_tree"]["unresolved_parent_pids"],
            "entities": investigation["entities"][:30],
        }
        refs_truncated = total_items > len(refs) or investigation["timeline"]["truncated"]
        result_hash = _hash_result(
            refs, total_items,
            {"type": "investigation", "alert_id": alert_id,
             "counts_by_source": investigation["timeline"]["counts_by_source"]},
        )
        return {
            "summary": summary, "result_refs": refs, "result_count": total_items,
            "result_hash": result_hash, "refs_truncated": refs_truncated,
        }

    raise ValueError(
        f"unsupported query_type; use one of {', '.join(sorted(soc_saved_queries.SAVED_QUERY_KINDS))}"
    )


async def create_run(
    db: AsyncSession, *, case: SocHuntingCase, hypothesis_version_id: Optional[int] = None,
    saved_query_id: Optional[int] = None, query_type: Optional[str] = None,
    query: Optional[Dict[str, Any]] = None, created_by: Optional[int] = None,
    user_id: Optional[int] = None, now: Optional[datetime] = None,
) -> SocHuntingRun:
    if hypothesis_version_id is not None:
        hypothesis = await db.get(SocHuntingHypothesis, hypothesis_version_id)
        if hypothesis is None or hypothesis.case_id != case.id:
            raise ValueError("hypothesis version not found for this case")
    resolved_query_type = query_type
    resolved_query: Dict[str, Any] = dict(query or {})
    if saved_query_id is not None:
        saved = await db.get(SocSavedQuery, saved_query_id)
        if saved is None:
            raise ValueError("saved query not found")
        owner_id = user_id if user_id is not None else created_by
        if not saved.is_shared and owner_id is not None and saved.user_id != owner_id:
            raise PermissionError("saved query is private")
        resolved_query_type = resolved_query_type or saved.kind
        if saved.kind != resolved_query_type:
            raise ValueError("query_type does not match saved query kind")
        merged = dict(saved.params or {})
        merged.update(resolved_query)
        resolved_query = merged
    if not resolved_query_type:
        raise ValueError("query_type or saved_query_id is required")
    resolved_query_type = resolved_query_type.strip().lower()
    if resolved_query_type not in soc_saved_queries.SAVED_QUERY_KINDS:
        raise ValueError(
            f"query_type must be one of {', '.join(sorted(soc_saved_queries.SAVED_QUERY_KINDS))}")
    soc_saved_queries.validate_saved_query(resolved_query_type, resolved_query)
    result = await execute_hunting_query(
        db, query_type=resolved_query_type, query=resolved_query, now=now)
    run = SocHuntingRun(
        case_id=case.id,
        hypothesis_version_id=hypothesis_version_id,
        saved_query_id=saved_query_id,
        query_type=resolved_query_type,
        query=resolved_query,
        summary=result["summary"],
        result_refs=result["result_refs"],
        result_hash=result["result_hash"],
        result_count=result["result_count"],
        refs_truncated=bool(result["refs_truncated"]),
        created_by=created_by,
    )
    db.add(run)
    case.updated_at = _now()
    await db.flush()
    await db.refresh(run)
    return run


async def list_runs(db: AsyncSession, case_id: int) -> List[SocHuntingRun]:
    rows = (await db.execute(
        select(SocHuntingRun).where(SocHuntingRun.case_id == case_id)
        .order_by(SocHuntingRun.id.desc()).limit(100)
    )).scalars().all()
    return list(rows)


async def compare_runs(
    db: AsyncSession, *, case_id: int, run_id: int, against_run_id: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    run = await db.get(SocHuntingRun, run_id)
    if run is None or run.case_id != case_id:
        return None
    against: Optional[SocHuntingRun] = None
    if against_run_id is not None:
        if against_run_id == run_id:
            raise ValueError("against_run_id must differ from run_id")
        against = await db.get(SocHuntingRun, against_run_id)
        if against is None or against.case_id != case_id:
            raise ValueError("comparison run not found for this case")
    else:
        against = (await db.execute(
            select(SocHuntingRun)
            .where(SocHuntingRun.case_id == case_id, SocHuntingRun.id < run.id)
            .order_by(SocHuntingRun.id.desc()).limit(1)
        )).scalar_one_or_none()
    if against is None:
        return {
            "run": serialize_run(run), "against_run": None,
            "identical": False, "hash_changed": None,
            "note": "No previous run exists for this case; nothing to compare.",
        }
    current_refs = set(run.result_refs or [])
    previous_refs = set(against.result_refs or [])
    added = sorted(current_refs - previous_refs)
    removed = sorted(previous_refs - current_refs)
    common = sorted(current_refs & previous_refs)
    return {
        "run": serialize_run(run),
        "against_run": serialize_run(against),
        "identical": run.result_hash == against.result_hash and run.result_count == against.result_count,
        "hash_changed": run.result_hash != against.result_hash,
        "result_count_delta": int(run.result_count) - int(against.result_count),
        "refs": {
            "compared": True,
            "common_count": len(common),
            "added_count": len(added),
            "removed_count": len(removed),
            "added": added[:100],
            "removed": removed[:100],
            "truncated": bool(run.refs_truncated or against.refs_truncated)
            or len(added) > 100 or len(removed) > 100,
        },
        "query_changed": (
            run.query_type != against.query_type
            or (run.query or {}) != (against.query or {})
            or run.saved_query_id != against.saved_query_id
        ),
    }


# ─── evidence ────────────────────────────────────────────────────────────────

async def list_evidence(
    db: AsyncSession, case_id: int, *, alert_id: Optional[int] = None,
) -> List[SocHuntingEvidence]:
    stmt = select(SocHuntingEvidence).where(SocHuntingEvidence.case_id == case_id)
    if alert_id is not None:
        stmt = stmt.where(SocHuntingEvidence.alert_id == alert_id)
    stmt = stmt.order_by(SocHuntingEvidence.created_at.desc(), SocHuntingEvidence.id.desc()).limit(200)
    return list((await db.execute(stmt)).scalars().all())


async def add_evidence(
    db: AsyncSession, *, case: SocHuntingCase, run_id: Optional[int] = None,
    hypothesis_version_id: Optional[int] = None, alert_id: Optional[int] = None,
    store: Optional[str] = None, event_ref: Optional[str] = None,
    entity_type: Optional[str] = None, entity_value: Optional[str] = None,
    label: Optional[str] = None, note: Optional[str] = None,
    created_by: Optional[int] = None,
) -> SocHuntingEvidence:
    if run_id is not None:
        run = await db.get(SocHuntingRun, run_id)
        if run is None or run.case_id != case.id:
            raise ValueError("run not found for this case")
    if hypothesis_version_id is not None:
        hyp = await db.get(SocHuntingHypothesis, hypothesis_version_id)
        if hyp is None or hyp.case_id != case.id:
            raise ValueError("hypothesis version not found for this case")
    if alert_id is not None and await db.get(Alert, alert_id) is None:
        raise ValueError("alert not found")
    clean_store = None
    if store:
        clean_store = store.strip().lower()
        if clean_store not in EVIDENCE_STORES:
            raise ValueError(f"store must be one of {', '.join(sorted(EVIDENCE_STORES))}")
    clean_ref = _validate_text(event_ref, "event_ref", max_length=128)
    etype, evalue = _normalize_linked_entity(entity_type, entity_value)
    clean_label = _validate_text(label, "label", max_length=128)
    clean_note = _validate_text(note, "note", max_length=4000)
    if not any([clean_ref, clean_label, clean_note, alert_id is not None, etype]):
        raise ValueError("evidence needs at least one of event_ref, alert_id, entity, label or note")
    item = SocHuntingEvidence(
        case_id=case.id, run_id=run_id, hypothesis_version_id=hypothesis_version_id,
        alert_id=alert_id, store=clean_store, event_ref=clean_ref,
        entity_type=etype, entity_value=evalue, label=clean_label,
        note=clean_note, created_by=created_by,
    )
    db.add(item)
    case.updated_at = _now()
    await db.flush()
    await db.refresh(item)
    return item


# ─── draft detection proposals ───────────────────────────────────────────────

async def list_proposals(db: AsyncSession, case_id: int) -> List[SocDetectionProposal]:
    rows = (await db.execute(
        select(SocDetectionProposal).where(SocDetectionProposal.case_id == case_id)
        .order_by(SocDetectionProposal.id.desc()).limit(100)
    )).scalars().all()
    return list(rows)


async def create_proposal(
    db: AsyncSession, *, case: SocHuntingCase, title: str,
    description: Optional[str] = None, severity: Optional[str] = None,
    target_field: str, pattern: Optional[str] = None,
    conditions: Optional[List[Dict[str, Any]]] = None,
    hypothesis_version_id: Optional[int] = None, alert_id: Optional[int] = None,
    created_by: Optional[int] = None,
) -> SocDetectionProposal:
    clean_title = _validate_text(title, "title", max_length=255, required=True)
    clean_severity = (severity or "MEDIUM").upper()
    if clean_severity not in PROPOSAL_SEVERITIES:
        raise ValueError(f"severity must be one of {', '.join(sorted(PROPOSAL_SEVERITIES))}")
    clean_field = (target_field or "").strip()
    if not _FIELD_RE.match(clean_field):
        raise ValueError("target_field must be a snake_case field name")
    clean_pattern = _validate_text(pattern, "pattern", max_length=4000)
    clean_conditions: List[Dict[str, Any]] = []
    if conditions is not None:
        if not isinstance(conditions, list) or len(conditions) > 50:
            raise ValueError("conditions must be a list of at most 50 objects")
        for index, condition in enumerate(conditions):
            if not isinstance(condition, dict):
                raise ValueError(f"conditions[{index}] must be an object")
        clean_conditions = conditions
        encoded = json.dumps(clean_conditions, ensure_ascii=False).encode("utf-8")
        if len(encoded) > 16384:
            raise ValueError("conditions too large (max 16384 bytes)")
    if hypothesis_version_id is not None:
        hyp = await db.get(SocHuntingHypothesis, hypothesis_version_id)
        if hyp is None or hyp.case_id != case.id:
            raise ValueError("hypothesis version not found for this case")
    if alert_id is not None and await db.get(Alert, alert_id) is None:
        raise ValueError("alert not found")
    if not any([clean_pattern, clean_conditions]):
        raise ValueError("a detection proposal needs pattern or conditions")
    item = SocDetectionProposal(
        case_id=case.id, hypothesis_version_id=hypothesis_version_id,
        alert_id=alert_id, title=clean_title,
        description=_validate_text(description, "description", max_length=4000),
        severity=clean_severity, target_field=clean_field,
        pattern=clean_pattern, conditions=clean_conditions,
        status="draft", created_by=created_by,
    )
    db.add(item)
    case.updated_at = _now()
    await db.flush()
    await db.refresh(item)
    return item


async def case_detail(db: AsyncSession, case: SocHuntingCase) -> Dict[str, Any]:
    hypotheses = await list_hypotheses(db, case.id)
    questions = await list_questions(db, case.id)
    runs = await list_runs(db, case.id)
    evidence = await list_evidence(db, case.id)
    proposals = await list_proposals(db, case.id)
    return {
        "schema": "aegis-soc-hunting-case-v1",
        "case": serialize_case(case),
        "latest_hypothesis": serialize_hypothesis(hypotheses[-1]) if hypotheses else None,
        "hypotheses": [serialize_hypothesis(item) for item in hypotheses],
        "questions": [serialize_question(item) for item in questions],
        "runs": [serialize_run(item) for item in runs],
        "evidence": [serialize_evidence(item) for item in evidence],
        "proposals": [serialize_proposal(item) for item in proposals],
        "open_question_count": sum(1 for q in questions if q.status == "open"),
        "provenance": {
            "generated_at": _now().isoformat(),
            "automatic_actions": False,
            "note": "Hunting workspace only; proposals stay draft and never create or activate rules.",
        },
    }
