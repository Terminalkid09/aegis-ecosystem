"""SOC SOC API: alert-centric investigation, normalized entity pivots,
saved queries and the threat-hunting workspace.

All mutations require the ``triage`` permission and are audited. Nothing in
this router creates, modifies or activates firewall, DNS, alert or detection
rules; detection proposals remain draft records only.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import log_audit
from app.core.deps import get_current_user, require_perm
from app.database.connection import get_db
from app.services import (
    soc_correlation_rules,
    soc_detection_lifecycle,
    soc_entities,
    soc_hunting,
    soc_ingest_health,
    soc_investigation,
    soc_saved_queries,
    soc_scheduled_hunts,
)

router = APIRouter(tags=["SOC Investigation"])
_triage = require_perm("triage")

ENTITY_NOTES = {
    "ip": "IPv4/IPv6 canonicalized with ipaddress; accepts host:port in evidence.",
    "domain": "Lowercase hostname/domain without scheme, trailing dot or port; wildcard '*.' prefix stripped.",
    "hash": "MD5/SHA1/SHA256/SHA384/SHA512 hex digest, lowercase, 0x and algorithm prefix stripped.",
    "process": "Lowercase executable basename without .exe; Windows and POSIX paths accepted.",
    "user": "Lowercase account name; DOMAIN\\user, user@domain and domain/user reduced to the account component.",
    "host": "Lowercase hostname or canonical IP; matched to agents and flow exporters/sensors.",
    "file": "Lowercase path with forward slashes; basename and path suffix matching supported.",
}


async def _audit(db: AsyncSession, user: Any, action: str, resource: str,
                 resource_id: Any, details: Optional[Dict[str, Any]] = None) -> None:
    await log_audit(
        db, action=action, resource=resource,
        resource_id=str(resource_id) if resource_id is not None else None,
        details=details or {}, user_id=getattr(user, "id", None),
        username=getattr(user, "username", None),
    )


def _bad_request(exc: ValueError) -> HTTPException:
    return HTTPException(status_code=400, detail=str(exc))


async def _case_or_404(db: AsyncSession, case_id: int):
    case = await soc_hunting.get_case(db, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Hunting case not found")
    return case


async def _saved_query_or_404(db: AsyncSession, query_id: int):
    query = await soc_saved_queries.get_saved_query(db, query_id)
    if query is None:
        raise HTTPException(status_code=404, detail="Saved query not found")
    return query


# ─── request models ──────────────────────────────────────────────────────────

class SavedQueryCreate(BaseModel):
    name: str = Field(..., max_length=128)
    description: Optional[str] = Field(None, max_length=4000)
    kind: str = Field(..., max_length=32)
    params: Dict[str, Any] = Field(default_factory=dict)
    is_shared: bool = False


class SavedQueryPatch(BaseModel):
    name: Optional[str] = Field(None, max_length=128)
    description: Optional[str] = Field(None, max_length=4000)
    kind: Optional[str] = Field(None, max_length=32)
    params: Optional[Dict[str, Any]] = None
    is_shared: Optional[bool] = None


class CaseCreate(BaseModel):
    title: str = Field(..., max_length=255)
    description: Optional[str] = Field(None, max_length=4000)
    status: Optional[str] = Field(None, max_length=24)
    alert_id: Optional[int] = None
    incident_id: Optional[int] = None
    hostname: Optional[str] = Field(None, max_length=255)


class CasePatch(BaseModel):
    title: Optional[str] = Field(None, max_length=255)
    description: Optional[str] = Field(None, max_length=4000)
    status: Optional[str] = Field(None, max_length=24)
    hostname: Optional[str] = Field(None, max_length=255)


class HypothesisCreate(BaseModel):
    statement: str = Field(..., max_length=4000)
    rationale: Optional[str] = Field(None, max_length=4000)
    status: Optional[str] = Field(None, max_length=24)


class QuestionCreate(BaseModel):
    text: str = Field(..., max_length=2000)
    linked_entity_type: Optional[str] = Field(None, max_length=16)
    linked_entity_value: Optional[str] = Field(None, max_length=512)


class QuestionPatch(BaseModel):
    text: Optional[str] = Field(None, max_length=2000)
    status: Optional[str] = Field(None, max_length=24)
    answer: Optional[str] = Field(None, max_length=4000)
    linked_entity_type: Optional[str] = Field(None, max_length=16)
    linked_entity_value: Optional[str] = Field(None, max_length=512)


class RunCreate(BaseModel):
    hypothesis_version_id: Optional[int] = None
    saved_query_id: Optional[int] = None
    query_type: Optional[str] = Field(None, max_length=32)
    query: Dict[str, Any] = Field(default_factory=dict)


class EvidenceCreate(BaseModel):
    run_id: Optional[int] = None
    hypothesis_version_id: Optional[int] = None
    alert_id: Optional[int] = None
    store: Optional[str] = Field(None, max_length=16)
    event_ref: Optional[str] = Field(None, max_length=128)
    entity_type: Optional[str] = Field(None, max_length=16)
    entity_value: Optional[str] = Field(None, max_length=512)
    label: Optional[str] = Field(None, max_length=128)
    note: Optional[str] = Field(None, max_length=4000)


class ProposalCreate(BaseModel):
    title: str = Field(..., max_length=255)
    description: Optional[str] = Field(None, max_length=4000)
    severity: Optional[str] = Field(None, max_length=20)
    target_field: str = Field(..., max_length=64)
    pattern: Optional[str] = Field(None, max_length=4000)
    conditions: Optional[List[Dict[str, Any]]] = None
    hypothesis_version_id: Optional[int] = None
    alert_id: Optional[int] = None


class CorrelationRuleCreate(BaseModel):
    name: str = Field(..., max_length=128)
    description: Optional[str] = Field(None, max_length=4000)
    severity: str = Field("MEDIUM", max_length=20)
    entity_type: str = Field(..., max_length=32)
    window_seconds: int = Field(300, ge=60, le=86400)
    stages: List[Dict[str, Any]] = Field(..., min_length=1, max_length=10)
    mitre_technique_id: Optional[str] = Field(None, max_length=32)
    enabled: bool = False


class CorrelationRulePatch(BaseModel):
    enabled: Optional[bool] = None
    description: Optional[str] = Field(None, max_length=4000)


class CorrelationEvaluateRequest(BaseModel):
    dry_run: bool = True
    limit_rules: int = Field(100, ge=1, le=500)
    max_events: int = Field(5000, ge=100, le=50000)


class ProposalTransitionCreate(BaseModel):
    to_status: str = Field(..., max_length=24)
    note: Optional[str] = Field(None, max_length=4000)
    backtest_report: Optional[Dict[str, Any]] = None


class HuntScheduleCreate(BaseModel):
    saved_query_id: int
    name: Optional[str] = Field(None, max_length=128)
    interval_seconds: int = Field(3600, ge=60, le=604800)
    enabled: bool = False


class HuntSchedulePatch(BaseModel):
    name: Optional[str] = Field(None, max_length=128)
    interval_seconds: Optional[int] = Field(None, ge=60, le=604800)
    enabled: Optional[bool] = None


class HuntScheduleRunDue(BaseModel):
    limit: int = Field(20, ge=1, le=100)


class IngestSloUpdate(BaseModel):
    enabled: bool = True
    stale_after_seconds: Optional[int] = Field(None, ge=60, le=604800)
    min_recent_events: int = Field(0, ge=0, le=1000000)
    max_invalid_ratio: Optional[float] = Field(None, ge=0, le=1)


class IngestSnapshotCreate(BaseModel):
    stale_after_seconds: Optional[int] = Field(None, ge=60, le=604800)
    lookback_seconds: Optional[int] = Field(None, ge=60, le=604800)


# ─── A: alert investigation ──────────────────────────────────────────────────

@router.get("/alerts/{alert_id}/investigation")
async def get_alert_investigation(
    alert_id: int,
    hours: int = Query(24, ge=1, le=720),
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: int = Query(soc_investigation.DEFAULT_LIMIT, ge=1, le=1000),
    siem_limit: int = Query(soc_investigation.DEFAULT_SIEM_LIMIT, ge=1, le=1000),
    flow_limit: int = Query(soc_investigation.DEFAULT_FLOW_LIMIT, ge=1, le=500),
    history_limit: int = Query(soc_investigation.DEFAULT_HISTORY_LIMIT, ge=1, le=500),
    gap_minutes: int = Query(15, ge=0, le=1440),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    try:
        result = await soc_investigation.investigate_alert(
            db, alert_id=alert_id, hours=hours, since=since, until=until,
            limit=limit, siem_limit=siem_limit, flow_limit=flow_limit,
            history_limit=history_limit, gap_minutes=gap_minutes,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc
    if result is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return result


# ─── B: normalized entities / pivot / aggregate ──────────────────────────────

@router.get("/entities")
async def get_entities_metadata(user=Depends(get_current_user)):
    return {
        "schema": "aegis-soc-entities-v1",
        "entity_types": [
            {"type": etype, "normalization": ENTITY_NOTES[etype],
             "stores": ["siem", "alert", "flow"]}
            for etype in soc_entities.ENTITY_TYPES
        ],
        "bounded": {
            "max_window_days": soc_entities.MAX_WINDOW_DAYS,
            "pivot_max_limit": soc_entities.PIVOT_MAX_LIMIT,
            "aggregate_scan_limit_per_store": soc_entities.AGGREGATE_SCAN_LIMIT,
            "histogram_max_buckets": soc_entities.HISTOGRAM_MAX_BUCKETS,
        },
    }


@router.get("/entities/pivot")
async def pivot_entity(
    entity_type: str = Query(..., max_length=16),
    value: str = Query(..., max_length=1024),
    hours: int = Query(24, ge=1, le=720),
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: int = Query(100, ge=1, le=soc_entities.PIVOT_MAX_LIMIT),
    bucket_minutes: Optional[int] = Query(None, ge=1, le=10080),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    try:
        return await soc_entities.pivot_entity(
            db, entity_type=entity_type, value=value, hours=hours,
            since=since, until=until, limit=limit, bucket_minutes=bucket_minutes,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc


@router.get("/entities/aggregate")
async def aggregate_entities(
    group_by: str = Query("entity", pattern="^(entity|source|severity)$"),
    entity_type: Optional[str] = Query(None, max_length=16),
    hours: int = Query(24, ge=1, le=720),
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: int = Query(20, ge=1, le=100),
    bucket_minutes: Optional[int] = Query(None, ge=1, le=10080),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    try:
        return await soc_entities.aggregate_entities(
            db, entity_type=entity_type, group_by=group_by, hours=hours,
            since=since, until=until, limit=limit, bucket_minutes=bucket_minutes,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc


# ─── B: saved queries ────────────────────────────────────────────────────────

@router.get("/ingest-health")
async def ingest_health(
    stale_after_seconds: int = Query(
        soc_ingest_health.DEFAULT_STALE_AFTER_SECONDS,
        ge=soc_ingest_health.MIN_STALE_AFTER_SECONDS,
        le=soc_ingest_health.MAX_STALE_AFTER_SECONDS,
    ),
    lookback_seconds: int = Query(
        soc_ingest_health.DEFAULT_LOOKBACK_SECONDS,
        ge=soc_ingest_health.MIN_LOOKBACK_SECONDS,
        le=soc_ingest_health.MAX_LOOKBACK_SECONDS,
    ),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """Read-only log-source freshness and recent-volume health summary."""
    try:
        return await soc_ingest_health.get_ingest_health(
            db,
            stale_after_seconds=stale_after_seconds,
            lookback_seconds=lookback_seconds,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc


@router.get("/ingest-health/history")
async def ingest_health_history(
    source: Optional[str] = Query(None, max_length=128),
    hours: int = Query(24, ge=1, le=168),
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    try:
        rows = await soc_ingest_health.list_health_history(
            db, source_name=source, hours=hours, limit=limit)
    except ValueError as exc:
        raise _bad_request(exc) from exc
    return {
        "source": source,
        "hours": hours,
        "limit": limit,
        "items": [soc_ingest_health.serialize_snapshot(row) for row in rows],
        "total": len(rows),
        "note": "History is populated only by explicit snapshots; it does not mutate ingest data.",
    }


@router.get("/ingest-health/slo")
async def list_ingest_slo(
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    rows = await soc_ingest_health.list_slo_configs(db)
    return {
        "items": [soc_ingest_health.serialize_slo(row) for row in rows],
        "total": len(rows),
    }


@router.put("/ingest-health/slo/{source_name}")
async def put_ingest_slo(
    source_name: str, payload: IngestSloUpdate,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    source = await soc_ingest_health.get_source_by_name(db, source_name)
    if source is None:
        raise HTTPException(status_code=404, detail="Log source not found")
    try:
        slo = await soc_ingest_health.upsert_slo(
            db, source=source, enabled=payload.enabled,
            stale_after_seconds=payload.stale_after_seconds,
            min_recent_events=payload.min_recent_events,
            max_invalid_ratio=payload.max_invalid_ratio,
            user_id=user.id,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(slo)
    await _audit(db, user, "soc_ingest_slo_update", "soc_ingest_slo", slo.id, {
        "source_name": source.name,
        "enabled": bool(slo.enabled),
        "stale_after_seconds": slo.stale_after_seconds,
        "min_recent_events": slo.min_recent_events,
        "max_invalid_ratio": slo.max_invalid_ratio,
    })
    await db.commit()
    return soc_ingest_health.serialize_slo(slo)


@router.delete("/ingest-health/slo/{source_name}")
async def remove_ingest_slo(
    source_name: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    source = await soc_ingest_health.get_source_by_name(db, source_name)
    if source is None:
        raise HTTPException(status_code=404, detail="Log source not found")
    slo = await soc_ingest_health.get_slo_for_source(db, source.id)
    if slo is None:
        raise HTTPException(status_code=404, detail="SLO configuration not found")
    slo_id = slo.id
    await soc_ingest_health.delete_slo(db, slo)
    await _audit(db, user, "soc_ingest_slo_delete", "soc_ingest_slo", slo_id, {
        "source_name": source.name,
    })
    await db.commit()
    return {"deleted": True, "source_name": source.name}


@router.post("/ingest-health/snapshot")
async def snapshot_ingest_health(
    payload: IngestSnapshotCreate = IngestSnapshotCreate(),
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    stale_after_seconds = (
        payload.stale_after_seconds
        if payload.stale_after_seconds is not None
        else soc_ingest_health.DEFAULT_STALE_AFTER_SECONDS
    )
    lookback_seconds = (
        payload.lookback_seconds
        if payload.lookback_seconds is not None
        else soc_ingest_health.DEFAULT_LOOKBACK_SECONDS
    )
    try:
        result = await soc_ingest_health.capture_health_snapshot(
            db, stale_after_seconds=stale_after_seconds,
            lookback_seconds=lookback_seconds,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await _audit(db, user, "soc_ingest_health_snapshot", "soc_ingest_health", None, {
        "captured_at": result["captured_at"],
        "snapshot_count": result["snapshot_count"],
        "stale_after_seconds": result["stale_after_seconds"],
        "lookback_seconds": result["lookback_seconds"],
    })
    await db.commit()
    return result


@router.get("/saved-queries")
async def list_saved_queries(
    include_shared: bool = True,
    kind: Optional[str] = Query(None, max_length=32),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    try:
        rows = await soc_saved_queries.list_saved_queries(
            db, user_id=user.id, include_shared=include_shared, kind=kind)
    except ValueError as exc:
        raise _bad_request(exc) from exc
    return {
        "items": [soc_saved_queries.serialize_saved_query(row) for row in rows],
        "total": len(rows),
        "kinds": sorted(soc_saved_queries.SAVED_QUERY_KINDS),
    }


@router.post("/saved-queries")
async def create_saved_query(
    payload: SavedQueryCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    try:
        query = await soc_saved_queries.create_saved_query(
            db, user_id=user.id, name=payload.name, kind=payload.kind,
            params=payload.params, description=payload.description,
            is_shared=payload.is_shared,
        )
    except ValueError as exc:
        detail = str(exc)
        raise HTTPException(status_code=409 if "already exists" in detail else 400,
                            detail=detail) from exc
    await db.commit()
    await db.refresh(query)
    await _audit(db, user, "soc_saved_query_create", "soc_saved_query", query.id,
                 {"name": query.name, "kind": query.kind, "is_shared": bool(query.is_shared)})
    await db.commit()
    return soc_saved_queries.serialize_saved_query(query)


@router.get("/saved-queries/{query_id}")
async def get_saved_query(
    query_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    query = await _saved_query_or_404(db, query_id)
    role = (getattr(user, "role", None) or "").lower()
    if query.user_id != user.id and not query.is_shared and role != "admin":
        raise HTTPException(status_code=403, detail="Saved query is private")
    return soc_saved_queries.serialize_saved_query(query)


@router.patch("/saved-queries/{query_id}")
async def update_saved_query(
    query_id: int, payload: SavedQueryPatch,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    query = await _saved_query_or_404(db, query_id)
    if not soc_saved_queries.can_manage_saved_query(query, user):
        raise HTTPException(status_code=403, detail="Only the owner or an admin can modify this saved query")
    try:
        query = await soc_saved_queries.update_saved_query(
            db, query, changes=payload.model_dump(exclude_unset=True))
    except ValueError as exc:
        detail = str(exc)
        raise HTTPException(status_code=409 if "already exists" in detail else 400,
                            detail=detail) from exc
    await db.commit()
    await db.refresh(query)
    await _audit(db, user, "soc_saved_query_update", "soc_saved_query", query.id,
                 {"name": query.name, "kind": query.kind, "is_shared": bool(query.is_shared)})
    await db.commit()
    return soc_saved_queries.serialize_saved_query(query)


@router.delete("/saved-queries/{query_id}")
async def delete_saved_query(
    query_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    query = await _saved_query_or_404(db, query_id)
    if not soc_saved_queries.can_manage_saved_query(query, user):
        raise HTTPException(status_code=403, detail="Only the owner or an admin can delete this saved query")
    await db.delete(query)
    await db.flush()
    await _audit(db, user, "soc_saved_query_delete", "soc_saved_query", query_id,
                 {"name": query.name})
    await db.commit()
    return {"deleted": True, "id": query_id}


# ─── C: hunting workspace ────────────────────────────────────────────────────

@router.get("/hunting/cases")
async def list_hunting_cases(
    status: Optional[str] = Query(None, max_length=24),
    alert_id: Optional[int] = None,
    limit: int = Query(100, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    try:
        rows = await soc_hunting.list_cases(db, status=status, alert_id=alert_id, limit=limit)
    except ValueError as exc:
        raise _bad_request(exc) from exc
    return {
        "items": [soc_hunting.serialize_case(row) for row in rows],
        "total": len(rows),
        "statuses": sorted(soc_hunting.CASE_STATUSES),
    }


@router.post("/hunting/cases")
async def create_hunting_case(
    payload: CaseCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    try:
        case = await soc_hunting.create_case(
            db, title=payload.title, description=payload.description,
            status=payload.status, alert_id=payload.alert_id,
            incident_id=payload.incident_id, hostname=payload.hostname,
            created_by=user.id,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(case)
    await _audit(db, user, "soc_hunting_case_create", "soc_hunting_case", case.id,
                 {"alert_id": case.alert_id, "incident_id": case.incident_id})
    await db.commit()
    return soc_hunting.serialize_case(case)


@router.get("/hunting/cases/{case_id}")
async def get_hunting_case(
    case_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    case = await _case_or_404(db, case_id)
    return await soc_hunting.case_detail(db, case)


@router.patch("/hunting/cases/{case_id}")
async def update_hunting_case(
    case_id: int, payload: CasePatch,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    case = await _case_or_404(db, case_id)
    try:
        case = await soc_hunting.update_case(db, case, payload.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(case)
    await _audit(db, user, "soc_hunting_case_update", "soc_hunting_case", case.id,
                 {"status": case.status})
    await db.commit()
    return soc_hunting.serialize_case(case)


@router.delete("/hunting/cases/{case_id}")
async def delete_hunting_case(
    case_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    case = await _case_or_404(db, case_id)
    title = case.title
    await soc_hunting.delete_case(db, case)
    await _audit(db, user, "soc_hunting_case_delete", "soc_hunting_case", case_id,
                 {"title": title})
    await db.commit()
    return {"deleted": True, "id": case_id}


@router.get("/hunting/cases/{case_id}/hypotheses")
async def list_hypotheses(
    case_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    await _case_or_404(db, case_id)
    rows = await soc_hunting.list_hypotheses(db, case_id)
    return {
        "items": [soc_hunting.serialize_hypothesis(row) for row in rows],
        "total": len(rows),
        "statuses": sorted(soc_hunting.HYPOTHESIS_STATUSES),
        "note": "Hypothesis versions are immutable; add a new version to revise.",
    }


@router.post("/hunting/cases/{case_id}/hypotheses")
async def create_hypothesis(
    case_id: int, payload: HypothesisCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    case = await _case_or_404(db, case_id)
    try:
        item = await soc_hunting.add_hypothesis(
            db, case=case, statement=payload.statement,
            rationale=payload.rationale, status=payload.status, created_by=user.id,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(item)
    await _audit(db, user, "soc_hypothesis_create", "soc_hunting_hypothesis", item.id,
                 {"case_id": case_id, "version": item.version, "status": item.status})
    await db.commit()
    return soc_hunting.serialize_hypothesis(item)


@router.get("/hunting/cases/{case_id}/questions")
async def list_questions(
    case_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    await _case_or_404(db, case_id)
    rows = await soc_hunting.list_questions(db, case_id)
    return {"items": [soc_hunting.serialize_question(row) for row in rows],
            "total": len(rows), "statuses": sorted(soc_hunting.QUESTION_STATUSES)}


@router.post("/hunting/cases/{case_id}/questions")
async def create_question(
    case_id: int, payload: QuestionCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    case = await _case_or_404(db, case_id)
    try:
        item = await soc_hunting.add_question(
            db, case=case, text=payload.text,
            linked_entity_type=payload.linked_entity_type,
            linked_entity_value=payload.linked_entity_value, created_by=user.id,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(item)
    await _audit(db, user, "soc_question_create", "soc_hunting_question", item.id,
                 {"case_id": case_id})
    await db.commit()
    return soc_hunting.serialize_question(item)


@router.patch("/hunting/cases/{case_id}/questions/{question_id}")
async def patch_question(
    case_id: int, question_id: int, payload: QuestionPatch,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    from app.database.models import SocHuntingQuestion
    await _case_or_404(db, case_id)
    item = await db.get(SocHuntingQuestion, question_id)
    if item is None or item.case_id != case_id:
        raise HTTPException(status_code=404, detail="Question not found")
    try:
        item = await soc_hunting.update_question(
            db, item, payload.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(item)
    await _audit(db, user, "soc_question_update", "soc_hunting_question", item.id,
                 {"case_id": case_id, "status": item.status})
    await db.commit()
    return soc_hunting.serialize_question(item)


@router.post("/hunting/cases/{case_id}/runs")
async def create_run(
    case_id: int, payload: RunCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    case = await _case_or_404(db, case_id)
    try:
        run = await soc_hunting.create_run(
            db, case=case, hypothesis_version_id=payload.hypothesis_version_id,
            saved_query_id=payload.saved_query_id, query_type=payload.query_type,
            query=payload.query, created_by=user.id, user_id=user.id,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(run)
    await _audit(db, user, "soc_hunting_run_create", "soc_hunting_run", run.id,
                 {"case_id": case_id, "query_type": run.query_type,
                  "result_count": run.result_count, "result_hash": run.result_hash,
                  "refs_truncated": bool(run.refs_truncated)})
    await db.commit()
    return soc_hunting.serialize_run(run)


@router.get("/hunting/cases/{case_id}/runs/{run_id}")
async def get_run(
    case_id: int, run_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    from app.database.models import SocHuntingRun
    await _case_or_404(db, case_id)
    run = await db.get(SocHuntingRun, run_id)
    if run is None or run.case_id != case_id:
        raise HTTPException(status_code=404, detail="Run not found")
    return soc_hunting.serialize_run(run)


@router.get("/hunting/cases/{case_id}/runs/{run_id}/compare")
async def compare_run(
    case_id: int, run_id: int,
    against_run_id: Optional[int] = None,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    await _case_or_404(db, case_id)
    try:
        result = await soc_hunting.compare_runs(
            db, case_id=case_id, run_id=run_id, against_run_id=against_run_id)
    except ValueError as exc:
        raise _bad_request(exc) from exc
    if result is None:
        raise HTTPException(status_code=404, detail="Run not found")
    return result


@router.get("/hunting/cases/{case_id}/evidence")
async def list_evidence(
    case_id: int,
    alert_id: Optional[int] = None,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    await _case_or_404(db, case_id)
    rows = await soc_hunting.list_evidence(db, case_id, alert_id=alert_id)
    return {"items": [soc_hunting.serialize_evidence(row) for row in rows], "total": len(rows)}


@router.post("/hunting/cases/{case_id}/evidence")
async def create_evidence(
    case_id: int, payload: EvidenceCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    case = await _case_or_404(db, case_id)
    try:
        item = await soc_hunting.add_evidence(
            db, case=case, run_id=payload.run_id,
            hypothesis_version_id=payload.hypothesis_version_id,
            alert_id=payload.alert_id, store=payload.store,
            event_ref=payload.event_ref, entity_type=payload.entity_type,
            entity_value=payload.entity_value, label=payload.label,
            note=payload.note, created_by=user.id,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(item)
    await _audit(db, user, "soc_evidence_create", "soc_hunting_evidence", item.id,
                 {"case_id": case_id, "alert_id": item.alert_id,
                  "run_id": item.run_id, "store": item.store})
    await db.commit()
    return soc_hunting.serialize_evidence(item)


@router.get("/hunting/cases/{case_id}/proposals")
async def list_proposals(
    case_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    await _case_or_404(db, case_id)
    rows = await soc_hunting.list_proposals(db, case_id)
    return {
        "items": [soc_hunting.serialize_proposal(row) for row in rows],
        "total": len(rows),
        "statuses": sorted(soc_detection_lifecycle.PROPOSAL_STATUSES),
        "note": (
            "Proposals follow draft -> reviewed -> approved -> inactive; approval requires "
            "an admin and a corpus backtest report. No detection rule is created or activated."
        ),
    }


@router.post("/hunting/cases/{case_id}/proposals")
async def create_proposal(
    case_id: int, payload: ProposalCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    case = await _case_or_404(db, case_id)
    try:
        item = await soc_hunting.create_proposal(
            db, case=case, title=payload.title, description=payload.description,
            severity=payload.severity, target_field=payload.target_field,
            pattern=payload.pattern, conditions=payload.conditions,
            hypothesis_version_id=payload.hypothesis_version_id,
            alert_id=payload.alert_id, created_by=user.id,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(item)
    await _audit(db, user, "soc_detection_proposal_create", "soc_detection_proposal", item.id,
                 {"case_id": case_id, "status": item.status,
                  "target_field": item.target_field, "rule_created": False,
                  "rule_activated": False})
    await db.commit()
    return soc_hunting.serialize_proposal(item)


@router.post("/hunting/cases/{case_id}/proposals/{proposal_id}/transition")
async def transition_proposal(
    case_id: int, proposal_id: int, payload: ProposalTransitionCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    from app.database.models import SocDetectionProposal
    await _case_or_404(db, case_id)
    proposal = await db.get(SocDetectionProposal, proposal_id)
    if proposal is None or proposal.case_id != case_id:
        raise HTTPException(status_code=404, detail="Detection proposal not found")
    previous_status = proposal.status
    try:
        row = await soc_detection_lifecycle.transition_proposal(
            db, proposal=proposal, to_status=payload.to_status,
            actor=user, note=payload.note,
            backtest_report=payload.backtest_report,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(proposal)
    await db.refresh(row)
    report = row.backtest_report or {}
    await _audit(db, user, "soc_detection_proposal_transition", "soc_detection_proposal", proposal.id, {
        "case_id": case_id,
        "from_status": previous_status,
        "to_status": proposal.status,
        "backtest_corpus": report.get("corpus"),
        "backtest_corpus_sha256": report.get("corpus_sha256"),
        "backtest_rule_version": report.get("rule_version"),
        "rule_diff_changed_fields": (row.rule_diff or {}).get("changed_fields"),
        "rule_created": False,
        "rule_activated": False,
    })
    await db.commit()
    return {
        "proposal": soc_hunting.serialize_proposal(proposal),
        "transition": soc_detection_lifecycle.serialize_transition(row),
    }


@router.get("/hunting/cases/{case_id}/proposals/{proposal_id}/transitions")
async def list_proposal_transitions(
    case_id: int, proposal_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    from app.database.models import SocDetectionProposal
    await _case_or_404(db, case_id)
    proposal = await db.get(SocDetectionProposal, proposal_id)
    if proposal is None or proposal.case_id != case_id:
        raise HTTPException(status_code=404, detail="Detection proposal not found")
    rows = await soc_detection_lifecycle.list_transitions(db, proposal_id)
    return {
        "items": [soc_detection_lifecycle.serialize_transition(row) for row in rows],
        "total": len(rows),
        "current_status": proposal.status,
        "allowed_next": sorted(
            soc_detection_lifecycle.PROPOSAL_TRANSITIONS.get(proposal.status, frozenset())),
    }


# ─── correlation rules engine ────────────────────────────────────────────────

@router.get("/correlation/rules")
async def list_correlation_rules(
    name: Optional[str] = Query(None, max_length=128),
    enabled: Optional[bool] = None,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    rules = await soc_correlation_rules.list_rules(db, name=name, enabled=enabled)
    return {
        "items": [soc_correlation_rules.serialize_rule(rule) for rule in rules],
        "total": len(rules),
        "note": "Rule definitions are immutable per version; only enabled versions are evaluated.",
    }


@router.post("/correlation/rules")
async def create_correlation_rule(
    payload: CorrelationRuleCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    try:
        rule = await soc_correlation_rules.create_rule(
            db, name=payload.name, description=payload.description,
            severity=payload.severity, entity_type=payload.entity_type,
            window_seconds=payload.window_seconds, stages=payload.stages,
            mitre_technique_id=payload.mitre_technique_id,
            enabled=payload.enabled, created_by=user.id,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(rule)
    await _audit(db, user, "soc_correlation_rule_create", "soc_correlation_rule", rule.id,
                 {"name": rule.name, "version": rule.version,
                  "enabled": bool(rule.enabled), "window_seconds": rule.window_seconds})
    await db.commit()
    return soc_correlation_rules.serialize_rule(rule)


@router.get("/correlation/rules/{rule_id}")
async def get_correlation_rule(
    rule_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    rule = await soc_correlation_rules.get_rule(db, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Correlation rule not found")
    return soc_correlation_rules.serialize_rule(rule)


@router.patch("/correlation/rules/{rule_id}")
async def patch_correlation_rule(
    rule_id: int, payload: CorrelationRulePatch,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    rule = await soc_correlation_rules.get_rule(db, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Correlation rule not found")
    if payload.enabled is None and payload.description is None:
        raise HTTPException(status_code=400, detail="At least one field must be provided")
    try:
        updated, disabled_other = await soc_correlation_rules.update_rule(
            db, rule, enabled=payload.enabled,
            description=payload.description,
            has_description=payload.description is not None,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(updated)
    await _audit(db, user, "soc_correlation_rule_update", "soc_correlation_rule", updated.id,
                 {"enabled": bool(updated.enabled), "disabled_other_versions": disabled_other})
    await db.commit()
    return {
        "rule": soc_correlation_rules.serialize_rule(updated),
        "disabled_other_versions": disabled_other,
    }


@router.post("/correlation/evaluate")
async def evaluate_correlation_rules(
    payload: CorrelationEvaluateRequest,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    try:
        result = await soc_correlation_rules.evaluate_rules(
            db, dry_run=payload.dry_run,
            limit_rules=payload.limit_rules, max_events=payload.max_events,
        )
    except ValueError as exc:
        raise _bad_request(exc) from exc
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        raise
    await _audit(db, user, "soc_correlation_evaluate", "soc_correlation_run", None, {
        "dry_run": payload.dry_run,
        "rules_scanned": result["rules_scanned"],
        "events_scanned": result["events_scanned"],
        "match_count": result["match_count"],
        "emitted_alert_count": result["emitted_alert_count"],
        "events_truncated": result["events_truncated"],
    })
    await db.commit()
    return result


@router.get("/correlation/matches")
async def list_correlation_matches(
    rule_id: Optional[int] = None,
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    rows = await soc_correlation_rules.list_matches(db, rule_id=rule_id, limit=limit)
    return {
        "items": [soc_correlation_rules.serialize_match(row) for row in rows],
        "total": len(rows),
    }


# ─── scheduled hunts and saved-query change detection ────────────────────────

@router.get("/hunting/cases/{case_id}/schedules")
async def list_hunt_schedules(
    case_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    await _case_or_404(db, case_id)
    rows = await soc_scheduled_hunts.list_schedules(db, case_id)
    return {
        "items": [soc_scheduled_hunts.serialize_schedule(row) for row in rows],
        "total": len(rows),
        "note": "Schedules are opt-in; changes create draft case notes only.",
    }


@router.post("/hunting/cases/{case_id}/schedules")
async def create_hunt_schedule(
    case_id: int, payload: HuntScheduleCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    case = await _case_or_404(db, case_id)
    saved = await _saved_query_or_404(db, payload.saved_query_id)
    try:
        schedule = await soc_scheduled_hunts.create_schedule(
            db, case=case, saved_query=saved, user_id=user.id,
            name=payload.name, interval_seconds=payload.interval_seconds,
            enabled=payload.enabled,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(schedule)
    await _audit(db, user, "soc_hunt_schedule_create", "soc_hunt_schedule", schedule.id, {
        "case_id": case_id, "saved_query_id": saved.id,
        "interval_seconds": schedule.interval_seconds,
        "enabled": bool(schedule.enabled),
        "next_run_at": schedule.next_run_at.isoformat() if schedule.next_run_at else None,
    })
    await db.commit()
    return soc_scheduled_hunts.serialize_schedule(schedule)


@router.get("/hunting/schedules/{schedule_id}")
async def get_hunt_schedule(
    schedule_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    schedule = await soc_scheduled_hunts.get_schedule(db, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Hunt schedule not found")
    return soc_scheduled_hunts.serialize_schedule(schedule)


@router.patch("/hunting/schedules/{schedule_id}")
async def patch_hunt_schedule(
    schedule_id: int, payload: HuntSchedulePatch,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    schedule = await soc_scheduled_hunts.get_schedule(db, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Hunt schedule not found")
    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=400, detail="At least one field must be provided")
    try:
        schedule = await soc_scheduled_hunts.update_schedule(
            db, schedule, changes=changes)
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(schedule)
    await _audit(db, user, "soc_hunt_schedule_update", "soc_hunt_schedule", schedule.id, {
        "enabled": bool(schedule.enabled),
        "interval_seconds": schedule.interval_seconds,
        "next_run_at": schedule.next_run_at.isoformat() if schedule.next_run_at else None,
    })
    await db.commit()
    return soc_scheduled_hunts.serialize_schedule(schedule)


@router.post("/hunting/schedules/{schedule_id}/run")
async def run_hunt_schedule_now(
    schedule_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    schedule = await soc_scheduled_hunts.get_schedule(db, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Hunt schedule not found")
    try:
        run, schedule_run, evidence = await soc_scheduled_hunts.run_schedule(
            db, schedule=schedule, user_id=user.id)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await db.refresh(schedule)
    await db.refresh(schedule_run)
    await db.refresh(run)
    if evidence is not None:
        await db.refresh(evidence)
    await _audit(db, user, "soc_hunt_schedule_run", "soc_hunt_schedule", schedule.id, {
        "schedule_run_id": schedule_run.id,
        "run_id": run.id,
        "outcome": schedule_run.outcome,
        "change_detected": bool(schedule_run.change_detected),
        "result_hash": schedule_run.result_hash,
        "previous_hash": schedule_run.previous_hash,
        "evidence_id": evidence.id if evidence is not None else None,
    })
    await db.commit()
    return {
        "schedule": soc_scheduled_hunts.serialize_schedule(schedule),
        "schedule_run": soc_scheduled_hunts.serialize_schedule_run(schedule_run),
        "run": soc_hunting.serialize_run(run),
        "evidence": soc_hunting.serialize_evidence(evidence) if evidence is not None else None,
        "automatic_suppression": False,
        "automatic_actions": False,
    }


@router.get("/hunting/schedules/{schedule_id}/runs")
async def list_hunt_schedule_runs(
    schedule_id: int,
    limit: int = Query(50, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    schedule = await soc_scheduled_hunts.get_schedule(db, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Hunt schedule not found")
    rows = await soc_scheduled_hunts.list_schedule_runs(db, schedule_id, limit=limit)
    return {
        "items": [soc_scheduled_hunts.serialize_schedule_run(row) for row in rows],
        "total": len(rows),
    }


@router.post("/hunting/schedules/run-due")
async def run_due_hunt_schedules(
    payload: HuntScheduleRunDue,
    db: AsyncSession = Depends(get_db),
    user=Depends(_triage),
):
    try:
        result = await soc_scheduled_hunts.run_due_schedules(db, limit=payload.limit)
    except ValueError as exc:
        raise _bad_request(exc) from exc
    await db.commit()
    await _audit(db, user, "soc_hunt_schedules_run_due", "soc_hunt_schedule", None, {
        "due": result["due"],
        "ran": result["ran"],
        "changed": result["changed"],
        "error_count": result["error_count"],
    })
    await db.commit()
    return result
