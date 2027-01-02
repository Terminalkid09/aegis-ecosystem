from app.core.severity import SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL
import uuid

from fastapi import APIRouter, Depends, HTTPException, status, Query, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, or_
from typing import Any, Dict, List, Literal, Optional
from datetime import datetime, timezone, timedelta
from app.database.connection import get_db
from app.database.models import (
    Alert, Agent, Telemetry, ThreatReport, RemediationAction, RevokedCert,
)
from app.core.deps import get_current_user, has_perm, require_perm
from app.core.agent_deps import get_current_agent
from app.api.schemas.common import AlertPageResponse, AlertResponse, ResolveAlertResponse, AgentResponse, StatsResponse, EventSchema
from app.services import telemetry_service
from app.services import alert_lifecycle
from app.services import alert_resolution
from app.services import event_dedup
from app.core.audit import log_audit
from app.core.logging import get_logger
from app.core.metrics import inc, observe_hist, set_gauge, fmt_labels
from app.core.rate_guard import ingest_rate_guard
from app.core.redaction import sanitize_event
from pydantic import BaseModel, Field, ValidationError

router = APIRouter(tags=["Telemetry"])
logger = get_logger(__name__)


async def _revoked_agent_ids(db: AsyncSession) -> set[str]:
    """Agenti con certificato revocato (fonte: DB, il file resta fallback).

    Un revocato non e' un agente della flotta: senza questo insieme il suo
    last_seen continuava a produrre lo stato "online" per 15 minuti dopo la
    revoca, per poi scivolare in stale/offline restando in lista.
    """
    rows = (await db.execute(select(RevokedCert.agent_id))).scalars().all()
    return {str(row) for row in rows if row}

class ResolveRequest(BaseModel):
    resolved: bool = True
    # Additivi e opzionali: i client esistenti possono inviare solo
    # {"resolved": true/false}. Il motivo e l'evidenza vengono registrati
    # nell'audit insieme alla diagnosi read-only.
    reason: str = Field(default="", max_length=2000)
    evidence: Optional[Dict[str, Any]] = None
    confirm_risk: bool = False


class ResolveWorkflowRequest(BaseModel):
    """Batch evidence-based resolve: preview di default, nessuna mutazione."""
    dry_run: bool = True
    scope: Literal["safe", "stale", "duplicates", "spikes"] = "safe"
    older_than_hours: int = Field(default=alert_resolution.STALE_AFTER_HOURS, ge=1, le=24 * 365)
    duplicate_window_hours: int = Field(default=alert_resolution.DUPLICATE_WINDOW_HOURS, ge=1, le=24 * 30)
    limit: int = Field(default=200, ge=1, le=500)
    reason: str = Field(default="", max_length=2000)


class ContainmentRequest(BaseModel):
    """Explicit, approval-gated containment request; resolve never sends commands."""
    actions: Optional[List[str]] = None
    confirm: bool = False
    reason: str = Field(..., min_length=3, max_length=500)


class DetectionProfileUpdate(BaseModel):
    profile: Literal["standard", "dev"]
    reason: str = Field(default="", max_length=500)


def _safe_alert_evidence(alert: Alert) -> Optional[Dict[str, Any]]:
    """Return stored evidence only when it is an object.

    Legacy rows or corrupted JSON may contain a list/string. Returning None
    keeps list/detail/resolve responses valid and logged instead of a 500.
    """
    evidence = alert.evidence
    if evidence is None or isinstance(evidence, dict):
        return evidence
    logger.warning(
        "Ignoring malformed evidence on alert %s (%s)", alert.id, type(evidence).__name__,
    )
    return None


def _alert_model_data(alert: Alert) -> Dict[str, Any]:
    data = {
        column.name: getattr(alert, column.name)
        for column in Alert.__table__.columns
    }
    data["evidence"] = _safe_alert_evidence(alert)
    return data


class DispositionRequest(BaseModel):
    disposition: str = Field(..., min_length=1, max_length=32)
    reason: str = Field(..., min_length=1, max_length=2000)
    evidence: Optional[Dict[str, Any]] = None
    expected_revision: Optional[int] = Field(None, ge=0)

def _escape_like(value: str) -> str:
    """Escape LIKE wildcards so user input is matched literally."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _effective_alert_search(q: Optional[str], search: Optional[str]) -> str:
    term = (q if q is not None else search)
    return (term or "").strip()


def _alert_conditions(
    severity: Optional[str],
    effective_resolved: Optional[bool],
    search_term: str,
) -> list:
    conditions = []
    if severity:
        conditions.append(Alert.severity == severity)
    if effective_resolved is not None:
        if effective_resolved:
            conditions.append(Alert.is_resolved == True)
        else:
            conditions.append(or_(Alert.is_resolved == False, Alert.is_resolved == None))
    if search_term:
        pattern = f"%{_escape_like(search_term)}%"
        host_agent_ids = select(Agent.agent_id).where(
            Agent.hostname.ilike(pattern, escape="\\")
        )
        conditions.append(or_(
            Alert.process_name.ilike(pattern, escape="\\"),
            Alert.process_path.ilike(pattern, escape="\\"),
            Alert.parent_process_name.ilike(pattern, escape="\\"),
            Alert.description.ilike(pattern, escape="\\"),
            Alert.event_type.ilike(pattern, escape="\\"),
            Alert.severity.ilike(pattern, escape="\\"),
            Alert.mitre_tactic_id.ilike(pattern, escape="\\"),
            Alert.mitre_technique_id.ilike(pattern, escape="\\"),
            Alert.mitre_tactic_name.ilike(pattern, escape="\\"),
            Alert.mitre_technique_name.ilike(pattern, escape="\\"),
            Alert.agent_id.in_(host_agent_ids),
        ))
    return conditions


async def _query_alerts(
    db: AsyncSession,
    conditions: list,
    skip: int,
    limit: int,
) -> tuple[list, int]:
    count_stmt = select(func.count(Alert.id)).where(*conditions)
    total = int((await db.execute(count_stmt)).scalar_one())
    stmt = (
        select(Alert)
        .where(*conditions)
        .order_by(Alert.timestamp.desc(), Alert.id.desc())
        .offset(skip)
        .limit(limit)
    )
    alerts = (await db.execute(stmt)).scalars().all()
    return list(alerts), total


async def _serialize_alerts(db: AsyncSession, alerts: list) -> List[AlertResponse]:
    # Hostname in UNA query (non N+1): il triage deve vedere su quale macchina
    # e' scattato l'alert. La response_model scarta i campi non dichiarati,
    # quindi si costruisce esplicitamente l'oggetto di risposta.
    hosts: dict = {}
    agent_ids = {a.agent_id for a in alerts if a.agent_id}
    if agent_ids:
        rows = await db.execute(
            select(Agent.agent_id, Agent.hostname).where(Agent.agent_id.in_(agent_ids))
        )
        hosts = {str(r[0]): r[1] for r in rows}
    dispositions = await alert_lifecycle.latest_dispositions(db, [a.id for a in alerts])
    return [
        AlertResponse.model_validate(_alert_model_data(a)).model_copy(
            update={
                "agent_hostname": hosts.get(str(a.agent_id)),
                "disposition": dispositions.get(a.id),
            }
        )
        for a in alerts
    ]


@router.get("/alerts", response_model=List[AlertResponse])
async def get_alerts(
    response: Response,
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user),
    severity: Optional[str] = None,
    # Senza filtro si vedono TUTTI gli alert: nascondere i risolti per default
    # cancellava la storia del triage (audit UI: i resolved non apparivano mai).
    # `resolved` resta accettato come alias: era il nome che la UI inviava e
    # veniva silenziosamente ignorato.
    is_resolved: Optional[bool] = Query(None),
    resolved: Optional[bool] = Query(None, include_in_schema=False),
    skip: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=1000),
    q: Optional[str] = Query(None, max_length=200, description="Case-insensitive server-side search across alert text fields and agent hostname"),
    search: Optional[str] = Query(None, max_length=200, description="Alias of q"),
):
    effective_resolved = is_resolved if is_resolved is not None else resolved
    search_term = _effective_alert_search(q, search)
    conditions = _alert_conditions(severity, effective_resolved, search_term)
    alerts, total = await _query_alerts(db, conditions, skip, limit)
    # Body remains the legacy list; total is additive in headers for old clients.
    response.headers["X-Total-Count"] = str(total)
    response.headers["X-Limit"] = str(limit)
    response.headers["X-Offset"] = str(skip)
    return await _serialize_alerts(db, alerts)


@router.get("/alerts/page", response_model=AlertPageResponse)
async def get_alerts_page(
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user),
    severity: Optional[str] = None,
    is_resolved: Optional[bool] = Query(None),
    resolved: Optional[bool] = Query(None, include_in_schema=False),
    skip: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=1000),
    q: Optional[str] = Query(None, max_length=200, description="Case-insensitive server-side search across alert text fields and agent hostname"),
    search: Optional[str] = Query(None, max_length=200, description="Alias of q"),
):
    effective_resolved = is_resolved if is_resolved is not None else resolved
    search_term = _effective_alert_search(q, search)
    conditions = _alert_conditions(severity, effective_resolved, search_term)
    alerts, total = await _query_alerts(db, conditions, skip, limit)
    items = await _serialize_alerts(db, alerts)
    return AlertPageResponse(items=items, total=total, skip=skip, limit=limit)


@router.get("/alerts/{alert_id}")
async def get_alert_detail(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user)
):
    alert = await db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    
    agent = await db.get(Agent, alert.agent_id)
    
    threat_reports = []
    tr_result = await db.execute(
        select(ThreatReport).where(ThreatReport.alert_id == alert_id).order_by(ThreatReport.created_at.desc())
    )
    for tr in tr_result.scalars().all():
        threat_reports.append({
            "id": tr.id,
            "summary": tr.summary,
            "confidence": tr.confidence,
            "recommended_actions": tr.recommended_actions,
            "osint_data": tr.osint_data,
            "ai_analysis": tr.ai_analysis,
            "is_auto_generated": tr.is_auto_generated,
            "created_at": tr.created_at.isoformat() if tr.created_at else None,
        })
    
    remediations = []
    rem_result = await db.execute(
        select(RemediationAction).where(RemediationAction.alert_id == alert_id).order_by(RemediationAction.executed_at.desc())
    )
    for r in rem_result.scalars().all():
        remediations.append({
            "id": r.id,
            "action": r.action,
            "target": r.target,
            "status": r.status,
            "verified": alert_lifecycle.is_verified_remediation_status(r.status),
            "attested": alert_lifecycle.is_attested_remediation_status(r.status),
            "resolution_satisfied": alert_lifecycle.is_resolution_satisfied_status(r.status),
            "verification_basis": alert_lifecycle.remediation_verification_basis(r.status),
            "executed_at": r.executed_at.isoformat() if r.executed_at else None,
            "details": r.details,
        })
    
    telemetry_sample = None
    tel_result = await db.execute(
        select(Telemetry).where(Telemetry.device_id == alert.agent_id).order_by(Telemetry.timestamp.desc()).limit(1)
    )
    tel = tel_result.scalars().first()
    if tel:
        telemetry_sample = {
            "cpu_usage": tel.cpu_usage,
            "ram_usage": tel.ram_usage,
            "processes": tel.processes,
            "users": tel.users,
            "network_flows": tel.network_flows,
        }
    
    safe_evidence = _safe_alert_evidence(alert)
    evidence = safe_evidence if isinstance(safe_evidence, dict) else {}
    rules = evidence.get("rules") if isinstance(evidence.get("rules"), list) else []
    first_rule = rules[0] if rules and isinstance(rules[0], dict) else {}
    disposition = await alert_lifecycle.latest_disposition(db, alert.id)
    explanation = evidence.get("explanation") if isinstance(evidence.get("explanation"), dict) else {}
    explanation_confidence = (
        explanation.get("confidence", {}).get("level")
        if isinstance(explanation.get("confidence"), dict) else None
    )
    confidence = first_rule.get("confidence") or evidence.get("confidence") or explanation_confidence
    return {
        "id": alert.id,
        "agent_id": str(alert.agent_id),
        "agent_hostname": agent.hostname if agent else None,
        "timestamp": alert.timestamp.isoformat() if alert.timestamp else None,
        "severity": alert.severity,
        "pid": alert.pid,
        "parent_pid": alert.parent_pid,
        "parent_process_name": alert.parent_process_name,
        "process_name": alert.process_name,
        "process_path": alert.process_path,
        "event_type": alert.event_type,
        "description": alert.description,
        "evidence": safe_evidence,
        "dedup_key": alert.dedup_key,
        "seen_count": alert.seen_count or 1,
        "first_seen": alert.first_seen.isoformat() if alert.first_seen else None,
        "last_seen": alert.last_seen.isoformat() if alert.last_seen else None,
        "mitre_tactic_id": alert.mitre_tactic_id,
        "mitre_technique_id": alert.mitre_technique_id,
        "mitre_tactic_name": alert.mitre_tactic_name,
        "mitre_technique_name": alert.mitre_technique_name,
        "rule_id": first_rule.get("id") or evidence.get("rule_id"),
        "confidence": confidence,
        "is_resolved": alert.is_resolved,
        "disposition": disposition,
        "telemetry": telemetry_sample,
        "threat_reports": threat_reports,
        "remediations": remediations,
    }

@router.post("/alerts/resolve-all")
async def resolve_all_alerts(
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user),
    request: Request = None,
):
    if (_user.role or "user").lower() not in ("admin", "analyst"):
        raise HTTPException(status_code=403, detail="Bulk resolve requires admin/analyst role")
    stmt = select(Alert).where(
        or_(Alert.is_resolved == False, Alert.is_resolved == None)
    ).with_for_update()
    result = await db.execute(stmt)
    alerts = result.scalars().all()
    records = await alert_lifecycle.remediation_evidence(db, [a.id for a in alerts])
    by_alert: dict[int, list[dict]] = {}
    for record in records:
        by_alert.setdefault(record["alert_id"], []).append(record)

    count = 0
    skipped: list[dict] = []
    decided_at = datetime.now(timezone.utc).isoformat()
    diagnoses = await alert_resolution.diagnose_pool(db, alerts)
    by_id = {item["alert_id"]: item for item in diagnoses}
    resolved_sample: list[dict] = []
    for alert in alerts:
        blockers = alert_lifecycle.remediation_blockers(by_alert.get(alert.id, []))
        if blockers:
            skipped.append({
                "alert_id": alert.id,
                "remediation": blockers,
                "recommendation": by_id.get(alert.id, {}).get("recommendation"),
                "reasons": by_id.get(alert.id, {}).get("reasons") or [],
            })
            continue
        alert.is_resolved = True
        count += 1
        if len(resolved_sample) < 25:
            resolved_sample.append({
                "alert_id": alert.id,
                "recommendation": by_id.get(alert.id, {}).get("recommendation"),
                "reasons": by_id.get(alert.id, {}).get("reasons") or [],
                "age_hours": by_id.get(alert.id, {}).get("age_hours"),
            })
    await db.commit()
    await log_audit(
        db, action="resolve_all_alerts", resource="alert",
        details={
            "count": count,
            "triage_muted": 0,
            "skipped_unverified_remediation": len(skipped),
            "skipped_sample": skipped[:25],
            "resolved_sample": resolved_sample,
            "resolution_mode": "legacy_bulk_with_diagnosis",
            "decided_at": decided_at,
        },
        user_id=_user.id, username=_user.username,
        ip_address=request.client.host if request else None,
    )
    await db.commit()
    return {
        "resolved": count,
        "triage_muted": 0,
        "detail": (
            f"Resolved {count} alerts; skipped {len(skipped)} with unverified "
            "remediation; no automatic triage muting; diagnosis evidence recorded"
        ),
    }


@router.post("/alerts/resolve-workflow")
async def resolve_workflow(
    body: ResolveWorkflowRequest,
    db: AsyncSession = Depends(get_db),
    _user = Depends(require_perm("triage")),
    request: Request = None,
):
    """Evidence-based batch resolution with preview and explicit apply.

    `dry_run=true` is the default: it returns what would be closed and why,
    without changing alert state. Only alerts classified `close_safe` by the
    read-only diagnosis are eligible for the selected scope. Active risks,
    unverified remediation and recent manual-review alerts stay open.
    """
    stmt = (
        select(Alert)
        .where(or_(Alert.is_resolved == False, Alert.is_resolved == None))  # noqa: E711
        .order_by(Alert.timestamp.desc(), Alert.id.desc())
        .limit(body.limit)
    )
    if not body.dry_run:
        stmt = stmt.with_for_update()
    alerts = list((await db.execute(stmt)).scalars().all())
    # Diagnose against the evaluation set (bounded by `limit`) so duplicate and
    # canonical decisions are consistent inside the response sample.
    now = datetime.now(timezone.utc)
    diagnoses = await alert_resolution.diagnose_pool(
        db, alerts, now=now,
        stale_after_hours=body.older_than_hours,
        duplicate_window_hours=body.duplicate_window_hours,
    )
    eligible: list[tuple[Alert, dict]] = []
    skipped: list[dict] = []
    for alert, diagnosis in zip(alerts, diagnoses):
        if alert_resolution.eligible_for_scope(diagnosis, body.scope):
            eligible.append((alert, diagnosis))
        else:
            if len(skipped) < 50:
                skipped.append({
                    "alert_id": alert.id,
                    "recommendation": diagnosis.get("recommendation"),
                    "reasons": diagnosis.get("reasons") or [],
                    "blockers": len(diagnosis.get("remediation_blockers") or []),
                })

    decided_at = now.isoformat()
    ip_address = request.client.host if request else None
    audit_details = {
        "dry_run": bool(body.dry_run),
        "scope": body.scope,
        "older_than_hours": body.older_than_hours,
        "evaluated": len(alerts),
        "eligible": len(eligible),
        "resolved": 0,
        "skipped": len(alerts) - len(eligible),
        "skipped_sample": skipped,
        "eligible_sample": [
            {
                "alert_id": alert.id,
                "recommendation": diagnosis["recommendation"],
                "reasons": diagnosis["reasons"],
                "age_hours": diagnosis["age_hours"],
            }
            for alert, diagnosis in eligible[:50]
        ],
        "triage_muted": 0,
        "auto_remediation_attempted": False,
        "operator_reason": body.reason.strip() or None,
        "decided_at": decided_at,
    }

    if not body.dry_run:
        for alert, diagnosis in eligible:
            alert.is_resolved = True
            await log_audit(
                db, action="resolve_alert", resource="alert",
                resource_id=str(alert.id),
                details={
                    "resolved": True,
                    "previous_resolved": False,
                    "agent_id": str(alert.agent_id),
                    "outcome": "resolved_workflow",
                    "reason": body.reason.strip() or "evidence-based resolve workflow",
                    "remediation_evidence": diagnosis.get("remediation_evidence") or [],
                    "resolution_evidence": alert_resolution.compact_evidence(
                        diagnosis, reason=body.reason,
                    ),
                    "process_killed": False,
                    "triage_muted_seconds": 0,
                    "auto_remediation_attempted": False,
                    "decided_at": decided_at,
                },
                user_id=_user.id, username=_user.username,
                ip_address=ip_address,
            )
        audit_details["resolved"] = len(eligible)
        await db.commit()

    await log_audit(
        db, action="resolve_workflow", resource="alert",
        details=audit_details,
        user_id=_user.id, username=_user.username,
        ip_address=ip_address,
    )
    await db.commit()
    return {
        "dry_run": bool(body.dry_run),
        "scope": body.scope,
        "evaluated": len(alerts),
        "eligible": len(eligible),
        "resolved": 0 if body.dry_run else len(eligible),
        "skipped": len(alerts) - len(eligible),
        "eligible_sample": audit_details["eligible_sample"],
        "skipped_sample": skipped,
        "triage_muted": 0,
        "auto_remediation_attempted": False,
        "detail": (
            f"Preview: {len(eligible)} of {len(alerts)} alerts are eligible ({body.scope}); "
            "no state changed."
            if body.dry_run
            else f"Resolved {len(eligible)} of {len(alerts)} eligible alerts ({body.scope}) with audit evidence."
        ),
    }

@router.delete("/alerts")
async def delete_all_alerts(
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user),
    request: Request = None,
):
    if (_user.role or "user").lower() != "admin":
        raise HTTPException(status_code=403, detail="Bulk delete requires admin role")
    stmt = select(Alert)
    result = await db.execute(stmt)
    alerts = result.scalars().all()
    count = len(alerts)
    for alert in alerts:
        await db.delete(alert)
    await db.commit()
    await log_audit(
        db, action="delete_all_alerts", resource="alert",
        details={"count": count}, user_id=_user.id, username=_user.username,
        ip_address=request.client.host if request else None,
    )
    await db.commit()
    return {"deleted": count, "detail": f"Deleted {count} alerts"}

@router.get("/alerts/{alert_id}/disposition")
async def get_alert_disposition(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user),
):
    alert = await db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    latest = await alert_lifecycle.latest_disposition(db, alert_id)
    return latest or {
        "alert_id": alert_id, "disposition": None, "previous_disposition": None,
        "revision": 0, "reason": None, "evidence": None, "actor": None,
        "decided_at": None, "correction": False,
    }


@router.patch("/alerts/{alert_id}/disposition")
async def set_alert_disposition(
    alert_id: int, body: DispositionRequest,
    db: AsyncSession = Depends(get_db),
    _user = Depends(require_perm("triage")),
    request: Request = None,
):
    """Classifica il singolo alert (TP/FP/inconclusive) con audit, senza suppressioni."""
    alert = (await db.execute(
        select(Alert).where(Alert.id == alert_id).with_for_update()
    )).scalars().first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    try:
        record = await alert_lifecycle.record_disposition(
            db, alert, body.disposition, body.reason, _user,
            evidence=body.evidence, expected_revision=body.expected_revision,
            ip_address=request.client.host if request else None,
        )
    except alert_lifecycle.DispositionValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except alert_lifecycle.DispositionConflict as exc:
        raise HTTPException(status_code=409, detail={
            "message": "disposition revision conflict: reload alert and retry",
            "current_revision": exc.current_revision,
        })
    await db.commit()
    return record


@router.patch("/alerts/{alert_id}/resolve", response_model=ResolveAlertResponse)
async def resolve_alert(
    alert_id: int, body: ResolveRequest,
    db: AsyncSession = Depends(get_db),
    # Il triage chiude/riapre; le azioni di contenimento non partono piu'
    # implicitamente da qui (richiedono policy, autorizzazione e verifica
    # indipendente dell'esito).
    _user = Depends(require_perm("triage")),
    request: Request = None,
):
    result = await db.execute(
        select(Alert).where(Alert.id == alert_id).with_for_update()
    )
    alert = result.scalars().first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    was_resolved = bool(alert.is_resolved)
    decided_at = datetime.now(timezone.utc).isoformat()
    ip_address = request.client.host if request else None
    remediation_records: list[dict] = []
    diagnosis = await alert_resolution.diagnose_alert(db, alert)
    operator_evidence = None
    if body.evidence is not None:
        if not isinstance(body.evidence, dict):
            raise HTTPException(status_code=422, detail="evidence must be an object")
        operator_evidence = sanitize_event(body.evidence)
        import json as _json
        if len(_json.dumps(operator_evidence, ensure_ascii=False, default=str).encode("utf-8")) > 8192:
            raise HTTPException(status_code=422, detail="evidence too large (max 8192 bytes)")

    if body.resolved and not was_resolved:
        remediation_records = diagnosis.get("remediation_evidence") or await alert_lifecycle.remediation_evidence(db, [alert.id])
        blockers = alert_lifecycle.remediation_blockers(remediation_records)
        if blockers:
            detail = (
                "Cannot resolve alert with unverified remediation: "
                + alert_lifecycle.remediation_blocker_summary(blockers)
            )
            await log_audit(
                db, action="resolve_alert", resource="alert", resource_id=str(alert.id),
                details={
                    "resolved": True,
                    "previous_resolved": was_resolved,
                    "agent_id": str(alert.agent_id),
                    "outcome": "refused_unverified_remediation",
                    "reason": detail,
                    "remediation_evidence": remediation_records[:20],
                    "resolution_evidence": alert_resolution.compact_evidence(
                        diagnosis, reason=body.reason, operator_evidence=operator_evidence,
                    ),
                    "process_killed": False,
                    "triage_muted_seconds": 0,
                    "decided_at": decided_at,
                },
                user_id=_user.id, username=_user.username,
                ip_address=ip_address,
            )
            await db.commit()
            raise HTTPException(status_code=409, detail=detail)
        if diagnosis.get("requires_confirmation") and not body.confirm_risk:
            detail = (
                "Cannot resolve alert with active risk: "
                + ", ".join(str(item) for item in diagnosis.get("active_signals") or [])
                + ". Investigate the evidence or resubmit with confirm_risk=true and a reason."
            )
            await log_audit(
                db, action="resolve_alert", resource="alert", resource_id=str(alert.id),
                details={
                    "resolved": False,
                    "previous_resolved": was_resolved,
                    "agent_id": str(alert.agent_id),
                    "outcome": "refused_active_risk",
                    "reason": detail,
                    "active_signals": diagnosis.get("active_signals") or [],
                    "resolution_evidence": alert_resolution.compact_evidence(
                        diagnosis, reason=body.reason, operator_evidence=operator_evidence,
                    ),
                    "process_killed": False,
                    "triage_muted_seconds": 0,
                    "decided_at": decided_at,
                },
                user_id=_user.id, username=_user.username,
                ip_address=ip_address,
            )
            await db.commit()
            raise HTTPException(status_code=409, detail=detail)
        if diagnosis.get("requires_confirmation") and not body.reason.strip():
            raise HTTPException(
                status_code=422,
                detail="reason is required when confirming resolution of an active-risk alert",
            )
        alert.is_resolved = True
        outcome = "resolved"
    elif not body.resolved and was_resolved:
        # Re-open: rimuovi il cooldown anti-storm dell'ingest per rendere di
        # nuovo visibile la detection. Nessun muting di triage viene creato.
        try:
            await telemetry_service.redis_client.delete(
                f"sup:alert:{alert.agent_id}:static:{alert.severity}:{alert.process_name}"
            )
        except Exception:
            pass
        alert.is_resolved = False
        outcome = "reopened"
    else:
        outcome = "idempotent"

    await db.commit()
    # Notifica di chiusura/riapertura: soltanto sulla TRANSIZIONE (risolvere due
    # volte non rimanda il messaggio) e con la stessa soglia di severita' delle
    # notifiche di apertura. Fail-soft: la triage non dipende da Telegram.
    if was_resolved != bool(body.resolved):
        try:
            from app.services.telegram_notifier import notify_alert_resolved
            await notify_alert_resolved(db, alert, reopened=not body.resolved)
        except Exception:
            pass

    resolution_payload = {
        "outcome": outcome,
        "reason": body.reason.strip() or None,
        "operator_evidence_present": operator_evidence is not None,
        "diagnosis": diagnosis,
    }
    await log_audit(
        db, action="resolve_alert", resource="alert", resource_id=str(alert.id),
        details={
            "resolved": bool(body.resolved),
            "previous_resolved": was_resolved,
            "agent_id": str(alert.agent_id),
            "outcome": outcome,
            "reason": body.reason.strip() or None,
            "remediation_evidence": remediation_records[:20],
            "resolution_evidence": alert_resolution.compact_evidence(
                diagnosis, reason=body.reason, operator_evidence=operator_evidence,
            ),
            "operator_reason": body.reason.strip() or None,
            "operator_evidence": operator_evidence,
            "process_killed": False,
            "triage_muted_seconds": 0,
            "auto_remediation_attempted": False,
            "decided_at": decided_at,
        },
        user_id=_user.id, username=_user.username,
        ip_address=ip_address,
    )
    await db.commit()
    await db.refresh(alert)
    base = ResolveAlertResponse.model_validate(_alert_model_data(alert))
    # Campi legacy mantenuti per compatibilita' C1: il resolve non muta piu'
    # detection simili e non dichiara kill che non sono stati verificati.
    return base.model_copy(update={
        "triage_muted_seconds": 0,
        "process_killed": False,
        "resolution": resolution_payload,
    })


@router.get("/alerts/{alert_id}/resolution-plan")
async def get_alert_resolution_plan(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user),
):
    """Read-only diagnosis and proposed actions for one alert (no mutation)."""
    alert = await db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    plan = await alert_resolution.diagnose_alert(db, alert)
    plan["is_resolved"] = bool(alert.is_resolved)
    return plan


_CONTAINMENT_ACTIONS = frozenset({
    "collect_ioc", "quarantine_binary", "kill_process_tree",
    "remove_persistence", "isolate_host",
})
_PID_CONTAINMENT_ACTIONS = frozenset({
    "collect_ioc", "quarantine_binary", "kill_process_tree",
})


@router.post("/alerts/{alert_id}/containment-request")
async def request_alert_containment(
    alert_id: int,
    payload: ContainmentRequest,
    db: AsyncSession = Depends(get_db),
    _user = Depends(require_perm("triage")),
    request: Request = None,
):
    """Create approval-gated containment remediations for malware/persistence.

    Nothing is executed or queued here: each remediation starts as
    ``pending_approval`` and needs an analyst/admin decision on the existing
    approval endpoint. Verified OS processes are refused before any row is made.
    """
    result = await db.execute(
        select(Alert).where(Alert.id == alert_id).with_for_update()
    )
    alert = result.scalars().first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    diagnosis = await alert_resolution.diagnose_alert(db, alert)
    protection = diagnosis.get("system_process") or {}
    containment = diagnosis.get("containment") or {}
    ip_address = request.client.host if request else None

    async def refuse(status_code: int, detail: str, reason_code: str) -> None:
        await log_audit(
            db, action="containment_request_refused", resource="alert",
            resource_id=str(alert.id),
            details={
                "alert_id": alert.id, "reason": detail,
                "reason_code": reason_code,
                "system_process": protection,
                "no_command_sent": True, "triage_muted_seconds": 0,
            },
            user_id=getattr(_user, "id", None),
            username=getattr(_user, "username", "unknown"),
            ip_address=ip_address,
        )
        await db.commit()
        raise HTTPException(status_code=status_code, detail=detail)

    if protection.get("protected"):
        await refuse(
            409,
            "Containment refused: protected system process "
            f"({protection.get('name')}: {protection.get('reason')}); "
            "destructive actions are blocked",
            "protected_system_process",
        )
    if not payload.confirm:
        await refuse(
            409,
            "Containment requires explicit confirm=true and a reason; no command sent",
            "confirmation_required",
        )
    if not containment.get("eligible"):
        await refuse(
            409,
            "No approval-gated malware containment plan for this alert: "
            f"{containment.get('blocked_reason') or 'not_eligible'}",
            "containment_not_eligible",
        )
    plan_actions = [
        str(item.get("action")) for item in (containment.get("actions") or [])
        if isinstance(item, dict) and item.get("action")
    ]
    requested = [str(action).strip().lower() for action in (payload.actions or plan_actions)]
    requested = list(dict.fromkeys(action for action in requested if action))
    if not requested:
        await refuse(409, "No containment actions requested", "no_actions")
    invalid = [action for action in requested if action not in _CONTAINMENT_ACTIONS]
    if invalid:
        raise HTTPException(status_code=422, detail=f"Unsupported containment actions: {invalid}")
    if not getattr(alert, "pid", None):
        blocked_pid = [action for action in requested if action in _PID_CONTAINMENT_ACTIONS]
        if blocked_pid:
            await refuse(
                409,
                f"PID required for containment actions: {blocked_pid}",
                "pid_required",
            )

    existing = list((await db.execute(
        select(RemediationAction).where(
            RemediationAction.alert_id == alert.id,
            RemediationAction.status == "pending_approval",
        )
    )).scalars().all())
    existing_by_action = {
        (row.action or "").strip().lower(): row for row in existing
    }
    request_id = uuid.uuid4().hex
    created: List[RemediationAction] = []
    reused: List[int] = []
    for action in requested:
        if action in existing_by_action:
            reused.append(existing_by_action[action].id)
            continue
        if action == "isolate_host":
            target = str(alert.agent_id)
        else:
            target = str(alert.process_name or alert.process_path or alert.agent_id)
        remediation = RemediationAction(
            alert_id=alert.id,
            agent_id=alert.agent_id,
            action=action[:50],
            target=target[:255],
            status="pending_approval",
            details=(
                f"containment_request={request_id}; confirm=true; "
                f"reason={payload.reason.strip()[:500]}; no command sent"
            ),
        )
        db.add(remediation)
        created.append(remediation)
    await db.flush()
    remediation_ids = reused + [row.id for row in created]
    audit = await log_audit(
        db, action="containment_request", resource="alert",
        resource_id=str(alert.id),
        details={
            "alert_id": alert.id,
            "request_id": request_id,
            "agent_id": str(alert.agent_id),
            "actions": requested,
            "remediation_ids": remediation_ids,
            "reused_remediation_ids": reused,
            "confirm": True,
            "reason": payload.reason.strip()[:500],
            "system_process": protection,
            "malware": diagnosis.get("malware") or {},
            "containment": containment,
            "no_command_sent": True,
            "auto_remediation_attempted": False,
            "triage_muted_seconds": 0,
        },
        user_id=getattr(_user, "id", None),
        username=getattr(_user, "username", "unknown"),
        ip_address=ip_address,
    )
    await db.commit()
    return {
        "alert_id": alert.id,
        "request_id": request_id,
        "status": "pending_approval",
        "actions": requested,
        "remediation_ids": remediation_ids,
        "reused_remediation_ids": reused,
        "system_process": protection,
        "malware": diagnosis.get("malware") or {},
        "no_command_sent": True,
        "approval_required": True,
        "audit_id": getattr(audit, "id", None),
    }

@router.get("/agents", response_model=List[AgentResponse])
async def get_agents(
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user),
    active_only: bool = False,
    include_demo: bool = Query(False, description="Include demo agents"),
    site: Optional[str] = Query(None, description="Filtra per sito (da meta)"),
    limit: int = Query(100, ge=1, le=1000)
):
    from app.services.fleet import get_site, agent_status
    from app.services.agent_activity import get_agent_last_events
    from app.services.detection_profile import effective_profile_state
    stmt = select(Agent)
    if active_only:
        threshold = datetime.now(timezone.utc) - timedelta(minutes=15)
        stmt = stmt.where(Agent.last_seen >= threshold)
    if not include_demo:
        stmt = stmt.where(Agent.is_demo == False)

    # The site lives in the Agent.meta JSON and is normalised in Python by
    # get_site. Applying limit before the site filter dropped older matching
    # agents (e.g. limit=1&site=lab returned [] when a default-site agent was
    # newer). Filter first, then take the requested window.
    stmt = stmt.order_by(Agent.last_seen.desc())
    result = await db.execute(stmt)
    agents = list(result.scalars().all())
    if site:
        wanted_site = site.strip().lower()
        agents = [a for a in agents if get_site(a) == wanted_site]
    agents = agents[:limit]
    last_events = await get_agent_last_events(
        [a.agent_id for a in agents], db=db
    )
    revoked = await _revoked_agent_ids(db)
    out = []
    for a in agents:
        is_revoked = str(a.agent_id) in revoked
        last_event_at, last_event_type = last_events.get(
            str(a.agent_id), (None, None)
        )
        out.append(AgentResponse(
            agent_id=a.agent_id, hostname=a.hostname, ip_address=a.ip_address,
            os_type=a.os_type, agent_type=a.agent_type, agent_version=a.agent_version,
            isolated=bool(a.isolated), is_demo=bool(a.is_demo), last_seen=a.last_seen,
            last_event_at=last_event_at, last_event_type=last_event_type,
            site=get_site(a),
            status="revoked" if is_revoked else agent_status(a.last_seen),
            revoked=is_revoked,
            capabilities=a.capabilities,
            detection_profile=effective_profile_state(a),
        ))
    return out

@router.get("/recent")
async def get_recent_telemetry(
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user),
    agent_id: Optional[str] = None,
    # Tetto alto apposta: la dashboard disegna una serie temporale (~10s per
    # campione), quindi 200 punti coprono pochi minuti e il grafico non può
    # tornare indietro. 2000 è la finestra massima che vale la pena disegnare.
    limit: int = Query(50, ge=1, le=2000),
    # Modalità leggera per chi disegna serie e liste: senza i due blob JSON
    # pesanti. Una riga completa pesa ~8 KB (network_flows ~2,6 KB + processes
    # ~2 KB): 600 righe erano 4,9 MB e 1,1 s di CPU per una richiesta, e in
    # parallelo affamavano l'unico worker. Il grafico usa quattro campi.
    slim: bool = Query(False, description="Omit heavy JSON blobs (network flows, process list)"),
):
    stmt = (
        select(Telemetry, Agent)
        .join(Agent, Telemetry.device_id == Agent.agent_id)
        .filter(Agent.agent_type.in_(["unified"]))  # one host, one agent record
    )
    if agent_id:
        stmt = stmt.where(Telemetry.device_id == agent_id)
    stmt = stmt.order_by(Telemetry.timestamp.desc()).limit(limit)
    result = await db.execute(stmt)
    rows = []
    for telemetry, agent in result.all():
        row = {
            "id": telemetry.id,
            "agent_id": str(telemetry.device_id),
            "hostname": agent.hostname,
            "agent_type": agent.agent_type,
            "timestamp": telemetry.timestamp,
            "cpu_usage": telemetry.cpu_usage,
            "ram_usage": telemetry.ram_usage,
            "disk_free": telemetry.disk_free,
            "disk_total": telemetry.disk_total,
        }
        if not slim:
            row.update({
                "network_sent": telemetry.network_sent,
                "network_received": telemetry.network_received,
                "processes": telemetry.processes,
                "ip_local": telemetry.ip_local,
                "ip_public": telemetry.ip_public,
                "users": telemetry.users,
                "network_flows": telemetry.network_flows,
            })
        rows.append(row)
    return rows

@router.get("/activity")
async def get_activity(
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user),
    limit: int = Query(30, ge=1, le=100)
):
    telemetry_result = await db.execute(
        select(Telemetry, Agent)
        .join(Agent, Telemetry.device_id == Agent.agent_id)
        .order_by(Telemetry.timestamp.desc())
        .limit(limit)
    )
    alert_result = await db.execute(
        select(Alert, Agent)
        .join(Agent, Alert.agent_id == Agent.agent_id)
        .order_by(Alert.timestamp.desc())
        .limit(limit)
    )

    activity = []
    for telemetry, agent in telemetry_result.all():
        cpu_s = f"{telemetry.cpu_usage:.1f}%" if telemetry.cpu_usage is not None else "n/a"
        ram_s = f"{telemetry.ram_usage:.1f}%" if telemetry.ram_usage is not None else "n/a"
        activity.append({
            "type": "telemetry",
            "timestamp": telemetry.timestamp,
            "agent_id": str(telemetry.device_id),
            "hostname": agent.hostname,
            "summary": f"Telemetry OK: CPU {cpu_s} / RAM {ram_s}"
        })
    for alert, agent in alert_result.all():
        activity.append({
            "type": "alert",
            "timestamp": alert.timestamp,
            "agent_id": str(alert.agent_id),
            "hostname": agent.hostname,
            "severity": alert.severity,
            "summary": alert.description
        })

    return sorted(activity, key=lambda item: item["timestamp"], reverse=True)[:limit]

@router.get("/stats", response_model=StatsResponse)
async def get_stats(
    db: AsyncSession = Depends(get_db), 
    _user = Depends(get_current_user),
    include_demo: bool = Query(False, description="Include demo agents in stats")
):
    total_alerts = (await db.execute(select(func.count(Alert.id)))).scalar() or 0
    not_resolved = or_(Alert.is_resolved == False, Alert.is_resolved == None)
    unresolved = (await db.execute(select(func.count(Alert.id)).where(not_resolved))).scalar() or 0
    current_critical = (await db.execute(select(func.count(Alert.id)).where(not_resolved, func.upper(Alert.severity) == SEV_CRITICAL))).scalar() or 0
    current_high = (await db.execute(select(func.count(Alert.id)).where(not_resolved, func.upper(Alert.severity) == SEV_HIGH))).scalar() or 0
    current_medium = (await db.execute(select(func.count(Alert.id)).where(not_resolved, func.upper(Alert.severity) == SEV_MEDIUM))).scalar() or 0
    current_low = (await db.execute(select(func.count(Alert.id)).where(not_resolved, func.upper(Alert.severity) == SEV_LOW))).scalar() or 0
    
    threshold = datetime.now(timezone.utc) - timedelta(minutes=15)
    # I revocati sono fuori dalla flotta: non contano come online/stale/offline.
    revoked_uuids = []
    for rid in await _revoked_agent_ids(db):
        try:
            revoked_uuids.append(uuid.UUID(rid))
        except ValueError:
            continue
    agent_query = select(func.count(Agent.agent_id)).where(Agent.last_seen >= threshold)
    if revoked_uuids:
        agent_query = agent_query.where(Agent.agent_id.notin_(revoked_uuids))
    if not include_demo:
        agent_query = agent_query.where(Agent.is_demo == False)
    active_agents = (await db.execute(agent_query)).scalar() or 0
    
    # Also count demo agents separately
    demo_agent_query = select(func.count(Agent.agent_id)).where(Agent.is_demo == True, Agent.last_seen >= threshold)
    demo_agents = (await db.execute(demo_agent_query)).scalar() or 0

    # M7 Fase 8: salute flotta — isolati, stale (15m-24h), offline (>24h).
    isolated_agents = (await db.execute(
        select(func.count(Agent.agent_id)).where(Agent.isolated == True))).scalar() or 0
    stale_cut = datetime.now(timezone.utc) - timedelta(hours=24)
    stale_query = select(func.count(Agent.agent_id)).where(
        Agent.last_seen < threshold, Agent.last_seen >= stale_cut)
    offline_query = select(func.count(Agent.agent_id)).where(Agent.last_seen < stale_cut)
    if revoked_uuids:
        stale_query = stale_query.where(Agent.agent_id.notin_(revoked_uuids))
        offline_query = offline_query.where(Agent.agent_id.notin_(revoked_uuids))
    stale_agents = (await db.execute(stale_query)).scalar() or 0
    offline_agents = (await db.execute(offline_query)).scalar() or 0

    return StatsResponse(
        total_alerts=total_alerts,
        unresolved_alerts=unresolved,
        active_agents=active_agents,
        current_critical_alerts=current_critical,
        current_high_alerts=current_high,
        current_medium_alerts=current_medium,
        current_low_alerts=current_low,
        demo_agents=demo_agents,
        events_duplicated=event_dedup.DEDUP.duplicates,
        events_seq_gaps=event_dedup.SEQ.gaps,
        events_seq_gap_events=event_dedup.SEQ.gap_events,
        isolated_agents=isolated_agents,
        stale_agents=stale_agents,
        offline_agents=offline_agents,
    )

@router.post("/report")
async def agent_report(request: Request, payload: EventSchema, db: AsyncSession = Depends(get_db), agent: Agent = Depends(get_current_agent)):
    import time as _time
    _t0 = _time.perf_counter()
    inc("aegis_events_received_total", 1, f'agent="{agent.agent_id}",type="{payload.event_type}"')
    if not await ingest_rate_guard.allow_async(str(agent.agent_id)):
        inc("aegis_events_dropped_total", 1, f'reason="rate_limited",agent="{agent.agent_id}"')
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="rate exceeded", headers={"Retry-After": "5"})
    if str(agent.agent_id) != payload.agent_id:
        inc("aegis_agent_errors_total", 1, f'agent="{agent.agent_id}",error="agent_id_mismatch"')
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Agent ID mismatch")
    # Keep the agent address usable for containment proposals (H4): fill a
    # missing address from the authenticated request source, never overwrite an
    # address already recorded (tests and multi-homed hosts keep theirs).
    if request.client and request.client.host and not agent.ip_address:
        try:
            from ipaddress import ip_address
            ip_address(request.client.host)
            agent.ip_address = request.client.host
        except ValueError:
            pass
    data = sanitize_event(payload.model_dump())
    # Fase 5: valida Age header se presente (rifiuta negativi/enormi/non numerici/incoerenti)
    from app.core.age_validation import validate_age_header
    validate_age_header(request, payload.timestamp)
    # M1/M4: dedup persistita (Redis + memoria) sopravvive a reboot/worker.
    event_dedup.SEQ.observe(payload.agent_id, payload.boot_id, payload.seq)
    # Gli eventi Guard (heartbeat, METRICS_REPORT) non portano event_id e
    # l'outbox li rigioca identici quando la rete cade: senza una chiave
    # stabile ogni replay era un evento nuovo, salvato con l'ora
    # dell'inserimento invece di quella del campione.
    event_key = payload.event_id or event_dedup.fingerprint(payload.model_dump())
    if await event_dedup.is_duplicate(payload.agent_id, event_key):
        inc("aegis_events_duplicate_total", 1, f'agent="{agent.agent_id}"')
        return {"status": "duplicate"}
    try:
        await telemetry_service.process_telemetry(db, agent.agent_id, data, agent=agent)
    except Exception:
        await event_dedup.release(payload.agent_id, event_key)
        inc("aegis_agent_errors_total", 1, f'agent="{agent.agent_id}",error="process_telemetry"')
        raise
    observe_hist("aegis_ingestion_latency_seconds", _time.perf_counter() - _t0)
    return {"status": "ok"}


@router.post("/report/batch")
async def agent_report_batch(
    request: Request,
    payload: List[Any], db: AsyncSession = Depends(get_db),
    agent: Agent = Depends(get_current_agent),
):
    """Ingestion batch: N eventi in un round-trip (storm di exec senza intasare).

    Stesse regole del singolo report, un commit per evento ma senza
    enrichment sincrono (è async fuori request path). Max 100/batch.

    La validazione è **per evento**, non per batch: il body arriva come lista
    grezza e ogni elemento è convalidato da solo. Con `List[EventSchema]`
    FastAPI convalidava la lista in blocco e UN elemento fuori schema faceva
    rispondere 422 all'intera richiesta, prima ancora di entrare qui — quindi
    24 eventi sani venivano persi per colpa di 1. Peggio: l'outbox
    dell'agente rigioca il batch respinto, quindi restava bloccato per sempre.
    Ora l'evento fuori schema è contato in `rejected` e gli altri passano.
    """
    if len(payload) > 100:
        raise HTTPException(status_code=413, detail="Max 100 events per batch")
    accepted, rejected, duplicates = 0, 0, 0
    # L'id si legge UNA volta, prima del loop, e da qui in poi si usa solo la
    # stringa. Motivo, verificato dal vivo: un commit fallito scade gli oggetti
    # ORM della sessione, quindi `agent.agent_id` dopo un errore diventa un
    # lazy-load su una sessione in corso di rollback. Nel ramo `except` quel
    # lazy-load sollevava PendingRollbackError — cioè l'error path diventava
    # esso stesso l'errore, e la richiesta rispondeva 500 invece di dichiarare
    # l'evento come `rejected`. Un evento con un NUL nel nome processo bastava,
    # e l'outbox dell'agente lo rigioca per sempre.
    agent_id = agent.agent_id
    agent_ref = str(agent_id)
    from app.core.age_validation import validate_age_header
    inc("aegis_events_received_total", len(payload), f'agent="{agent_ref}",type="batch"')
    if ingest_rate_guard.batch_exceeds_budget(len(payload)):
        inc("aegis_events_dropped_total", len(payload), f'reason="batch_too_large",agent="{agent_ref}"')
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=(f"batch too large: {len(payload)} events, max "
                    f"{ingest_rate_guard.events_per_min} per report"))
    if not await ingest_rate_guard.allow_async(agent_ref, len(payload)):
        inc("aegis_events_dropped_total", len(payload), f'reason="rate_limited",agent="{agent_ref}"')
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="rate exceeded", headers={"Retry-After": "5"})
    from app.core.age_validation import TEMPORAL_HEADERS
    # Controllo header temporale una volta per richiesta: senza header la
    # validazione per-evento e' un no-op (prima ricostruiva la dict headers N volte).
    has_temporal_header = any(
        request.headers.get(name) is not None for name in TEMPORAL_HEADERS
    )
    validated: List[Any] = []
    for raw in payload:
        try:
            item = EventSchema.model_validate(raw)
        except ValidationError as exc:
            rejected += 1
            inc("aegis_events_dropped_total", 1, f'reason="schema",agent="{agent_ref}"')
            logger.warning("Evento fuori schema scartato nel batch (agent=%s): %s",
                           agent_ref, exc.errors()[:2])
            continue
        if agent_ref != item.agent_id:
            rejected += 1
            continue
        # Audit L7: la validazione di `Age` è per-evento e non può abortire
        # l'intero batch (prima un solo evento stale scartava i 99 sani dopo).
        if has_temporal_header:
            try:
                validate_age_header(request, item.timestamp)
            except HTTPException:
                rejected += 1
                inc("aegis_events_dropped_total", 1, f'reason="stale_event",agent="{agent_ref}"')
                continue
        event_dedup.SEQ.observe(item.agent_id, item.boot_id, item.seq)
        # Un solo model_dump per evento (prima due): exclude_none non cambia
        # il significato per process_telemetry e alleggerisce sanitize_event.
        dumped = item.model_dump(exclude_none=True)
        event_key = item.event_id or event_dedup.fingerprint(dumped)
        validated.append((event_key, dumped))

    # Dedup in una pipeline Redis per l'intero batch (un round-trip, non N).
    duplicate_flags = await event_dedup.is_duplicate_many(
        agent_ref, [event_key for event_key, _ in validated]
    )
    pending_fast: List[dict] = []
    pending_fast_keys: List[str] = []

    async def flush_fast_metrics() -> None:
        nonlocal accepted, rejected, agent
        if not pending_fast:
            return
        batch_events = list(pending_fast)
        batch_keys = list(pending_fast_keys)
        pending_fast.clear()
        pending_fast_keys.clear()
        try:
            await telemetry_service.process_system_metrics_batch(
                db, agent_id, batch_events, agent=agent
            )
            accepted += len(batch_events)
        except Exception as exc:
            rejected += len(batch_events)
            for key in batch_keys:
                await event_dedup.release(agent_ref, key)
            try:
                await db.rollback()
            except Exception:
                logger.exception("Rollback fallito durante l'ingestion batch")
            inc("aegis_agent_errors_total", len(batch_events),
                f'agent="{agent_ref}",error="process_telemetry"')
            logger.warning("Batch metriche scartato (agent=%s, n=%d): %s",
                           agent_ref, len(batch_events), exc)
            try:
                agent = await db.get(Agent, agent_id)
            except Exception:
                pass

    for (event_key, dumped), is_dup in zip(validated, duplicate_flags):
        if is_dup:
            duplicates += 1
            inc("aegis_events_duplicate_total", 1, f'agent="{agent_ref}"')
            continue
        clean = sanitize_event(dumped)
        if telemetry_service.is_fast_metrics_event(clean):
            pending_fast.append(clean)
            pending_fast_keys.append(event_key)
            continue
        await flush_fast_metrics()
        try:
            await telemetry_service.process_telemetry(db, agent_id, clean, agent=agent)
            accepted += 1
        except Exception as exc:
            rejected += 1
            await event_dedup.release(agent_ref, event_key)
            # Audit L2: senza rollback la sessione resta pending-rollback e
            # TUTTI gli eventi successivi del batch fallivano: un solo evento
            # rotto ne scartava fino a 99 sani.
            # Ordine deliberato: rollback PRIMA di metrica e log. Il commit
            # fallito ha già scaduto gli oggetti ORM; qualunque accesso a
            # `agent.*` prima del rollback è un accesso al database che
            # fallisce a sua volta.
            try:
                await db.rollback()
            except Exception:
                logger.exception("Rollback fallito durante l'ingestion batch")
            inc("aegis_agent_errors_total", 1, f'agent="{agent_ref}",error="process_telemetry"')
            logger.warning("Evento scartato nel batch (agent=%s): %s", agent_ref, exc)
            try:
                agent = await db.get(Agent, agent_id)
            except Exception:
                pass
    await flush_fast_metrics()
    # T1/W0: qui non c'e' una profondita' di coda, e' il numero di eventi
    # accettati da QUESTO batch. Prima finiva in aegis_queue_depth con
    # stage="ingest": una "profondita'" che non lo era, e che sommata fra
    # worker non significava niente. Ora e' un contatore.
    inc("aegis_events_accepted_total", accepted, fmt_labels(agent=agent_ref))
    return {"status": "ok", "accepted": accepted, "rejected": rejected, "duplicates": duplicates}

@router.post("/heartbeat")
async def agent_heartbeat(data: dict, db: AsyncSession = Depends(get_db), agent: Agent = Depends(get_current_agent)):
    agent.last_seen = datetime.now(timezone.utc)
    # Fleet management (OTA): agents report version/capabilities on heartbeat.
    try:
        if isinstance(data, dict):
            if data.get("agent_version"):
                agent.agent_version = str(data.get("agent_version"))[:50]
            from app.services.agent_activity import normalize_capabilities
            raw_caps = data.get("capabilities")
            raw_mode = data.get("sensor_mode")
            caps = normalize_capabilities(raw_caps, sensor_mode=raw_mode)
            if caps is None and isinstance(raw_mode, str) and raw_mode.strip():
                caps = normalize_capabilities({}, sensor_mode=raw_mode)
            if caps is not None:
                agent.capabilities = caps
    except Exception:
        pass
    # M1 Discovery v2: auto-sync DiscoveredHost on every heartbeat so the
    # Discovery UI no longer needs the manual "Sync Agents" button.
    try:
        if agent.ip_address:
            from app.database.models import DiscoveredHost
            r = await db.execute(select(DiscoveredHost).where(DiscoveredHost.ip_address == agent.ip_address))
            host = r.scalars().first()
            if host:
                host.last_seen = datetime.now(timezone.utc)
                host.status = "reachable"
    except Exception:
        pass  # never break heartbeat on sync errors
    # T1/W0: unico scrittore di aegis_sensor_state. Emette solo lo stato "1"
    # (heartbeat ricevuto): il valore 0 richiede un valutatore di staleness,
    # che appartiene a WS-S e non si improvvisa qui.
    set_gauge("aegis_sensor_state", 1, fmt_labels(agent=agent.agent_id))
    await db.commit()
    return {"status": "ok"}

async def _pop_commands_with_reconciliation(rc, db, agent_ref: str, limit: int):
    from app.services.command_queue import (
        list_pending_reconciliation_ids,
        pop_commands_detail,
        push_reconciliation_ids,
        remove_pending_reconciliation_ids,
    )

    detail = await pop_commands_detail(rc, agent_ref, limit)
    await push_reconciliation_ids(rc, agent_ref, detail.get("delivery_ids") or [])
    pending = await list_pending_reconciliation_ids(rc, agent_ref)
    if pending:
        from app.services.playbook_engine import reconcile_dead_lettered_remediations
        try:
            outcome = await reconcile_dead_lettered_remediations(
                db, rc, agent_ref, pending
            )
            await remove_pending_reconciliation_ids(
                rc, agent_ref, outcome.get("processed_ids") or []
            )
        except Exception:
            try:
                await db.rollback()
            except Exception:
                pass
            logger.exception(
                "Dead-letter remediation reconciliation failed for agent %s", agent_ref
            )
    return list(detail.get("commands") or [])


@router.get("/commands")
async def get_agent_commands(
    agent: Agent = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db)
):
    import redis.asyncio as redis
    from app.core.redis_utils import get_redis_url
    rc = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        commands = await _pop_commands_with_reconciliation(
            rc, db, str(agent.agent_id), 1
        )
        return commands[0] if commands else None
    finally:
        await rc.aclose()


@router.get("/commands/batch")
async def get_agent_commands_batch(
    agent: Agent = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
    n: int = Query(50, ge=1, le=100),
):
    """Claim fino a N comandi; restano in processing finché l'agente non fa ack."""
    import redis.asyncio as redis
    from app.core.redis_utils import get_redis_url
    rc = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        return await _pop_commands_with_reconciliation(
            rc, db, str(agent.agent_id), n
        )
    except Exception:
        return []
    finally:
        await rc.aclose()


class CommandAck(BaseModel):
    command: str
    status: str = "ok"
    details: Optional[str] = None
    alert_id: Optional[int] = None
    delivery_id: Optional[str] = None


_ACK_COMMAND_ACTIONS = {
    "KILL_PROCESS": ("kill_process",),
    "KILL_PROCESS_TREE": ("kill_process_tree",),
    "BLOCK_IP": ("block_ip",),
    "BLOCK_IP_TEMPORAL": ("block_ip_temporal",),
    "ISOLATE_HOST": ("isolate_host",),
    "DEISOLATE_HOST": ("deisolate_host", "release_host"),
    "QUARANTINE_BINARY": ("quarantine_binary",),
    "REMOVE_PERSISTENCE": ("remove_persistence",),
    "DNS_SINKHOLE": ("dns_sinkhole",),
    "COLLECT_IOC": ("collect_ioc",),
    "VERIFY": ("verify",),
    "UPDATE_AGENT": ("update_agent",),
}


_ACK_NON_EXECUTABLE_STATUSES = frozenset({
    "pending_approval", "rejected", "unsupported", "blocked", "verified",
    "operator_attested", "failed", "rolled_back",
})


def _pick_remediation_for_ack(rows, command):
    """Sceglie la remediation giusta per l'ACK, senza toccare altri alert.

    Un ACK puo' correlare solo una remediation per cui un comando e' stato
    realmente accodato: mai una richiesta in attesa di approvazione, rifiutata
    o non supportata. Il comando deve inoltre corrispondere all'azione della
    riga; niente fallback su azioni diverse.
    """
    eligible = [
        r for r in rows
        if (r.status or "").strip().lower() not in _ACK_NON_EXECUTABLE_STATUSES
    ]
    if not eligible:
        return None
    cmd = (command or "").strip().upper()
    actions = _ACK_COMMAND_ACTIONS.get(cmd, ())
    if not actions:
        return None
    matching = [r for r in eligible if (r.action or "").strip().lower() in actions]
    if not matching:
        return None
    pending = [
        r for r in matching
        if not alert_lifecycle.is_resolution_satisfied_status(r.status)
    ]
    return (pending or matching)[0]


@router.post("/commands/ack")
async def ack_agent_command(
    payload: CommandAck,
    db: AsyncSession = Depends(get_db),
    agent: Agent = Depends(get_current_agent),
):
    """EDR command acknowledgement (CrowdStrike-style action confirmation).

    Agents POST here after executing a queued command so the SOC sees the
    execution result instead of fire-and-forget. A positive ACK is stored as
    `ack_ok` and does not verify the outcome; an independent verification via
    `/remediations/{id}/verify` is required before the alert can be resolved.
    """
    agent_uuid = agent.agent_id
    agent_ref = str(agent_uuid)
    # Ack the processing entry before touching DB fields: a retry is harmless
    # and the command must not be replayed just because the DB update failed.
    try:
        import redis.asyncio as redis
        from app.core.redis_utils import get_redis_url
        from app.services.command_queue import ack_command
        rc = redis.from_url(get_redis_url(), decode_responses=True)
        try:
            await ack_command(
                rc, str(agent.agent_id),
                delivery_id=payload.delivery_id,
                command_name=payload.command,
            )
        finally:
            await rc.aclose()
    except Exception:
        pass
    # WS-N: policy command replies update rule/device state (C11 ack).
    try:
        if (payload.command or "").upper().startswith("POLICY_"):
            from app.services.policy.service import handle_agent_ack
            await handle_agent_ack(db, agent.agent_id, payload.command, payload.status, payload.details)
    except Exception:
        pass
    # WS-R: failed CAPTURE_* replies mark the capture session failed.
    try:
        if (payload.command or "").upper().startswith("CAPTURE_"):
            from app.services.policy.service import handle_capture_ack
            await handle_capture_ack(db, agent.agent_id, payload.command, payload.status, payload.details)
    except Exception:
        pass
    # WS-H: DECOY_* command replies reconcile registry/inventory (H1/H3).
    try:
        if (payload.command or "").upper().startswith("DECOY_"):
            from app.services.honeytoken.service import handle_agent_ack as handle_decoy_ack
            await handle_decoy_ack(db, agent.agent_id, payload.command, payload.status, payload.details)
    except Exception:
        pass
    rec = None
    matched_by = None
    mapping_conflict = False
    delivery_mapped = False
    if payload.delivery_id:
        # Correlazione esatta: il delivery_id e' stato associato dal Brain
        # alla riga di remediation quando il comando e' stato accodato.
        # Evita che ACK di comandi diversi sullo stesso alert si sovrascrivano.
        mapped = None
        try:
            import redis.asyncio as redis
            from app.core.redis_utils import get_redis_url
            from app.services.command_queue import lookup_delivery_remediation
            rc_map = redis.from_url(get_redis_url(), decode_responses=True)
            try:
                mapped = await lookup_delivery_remediation(rc_map, payload.delivery_id)
            finally:
                await rc_map.aclose()
        except Exception:
            mapped = None
        if mapped is not None:
            # La presenza della mappa vale come correlazione esplicita: se il
            # proprietario/alert non coincidono o la riga mappata manca, non
            # si deve ricadere sull'euristica per alert (aggiornerebbe righe
            # diverse da quella indicata dal Brain).
            delivery_mapped = True
            mapped_agent = str(mapped.get("agent_id") or "")
            mapped_alert = mapped.get("alert_id")
            mapped_remediation_raw = mapped.get("remediation_id")
            if not mapped_agent or mapped_agent != agent_ref:
                mapping_conflict = True
                logger.warning(
                    "ACK delivery_id %s di agente %s non corrisponde al proprietario %s",
                    payload.delivery_id, agent_ref, mapped_agent or "mancante",
                )
            else:
                try:
                    alerts_conflict = (
                        payload.alert_id is not None and mapped_alert is not None
                        and int(payload.alert_id) != int(mapped_alert)
                    )
                except (TypeError, ValueError):
                    alerts_conflict = True
                if alerts_conflict:
                    mapping_conflict = True
                    logger.warning(
                        "ACK delivery_id %s: alert %s diverso dalla mappa %s",
                        payload.delivery_id, payload.alert_id, mapped_alert,
                    )
                else:
                    try:
                        mapped_remediation_id = int(mapped_remediation_raw or 0)
                    except (TypeError, ValueError):
                        mapped_remediation_id = 0
                    r = await db.execute(
                        select(RemediationAction)
                        .where(
                            RemediationAction.id == mapped_remediation_id,
                            RemediationAction.agent_id == agent_uuid,
                        )
                        .with_for_update()
                    )
                    rec = r.scalars().first()
                    if rec:
                        matched_by = "delivery_id"
                    else:
                        logger.warning(
                            "ACK delivery_id %s: remediation mappata %s non trovata per agente %s",
                            payload.delivery_id, mapped_remediation_raw, agent_ref,
                        )

    if rec is None and payload.alert_id and not mapping_conflict and not delivery_mapped:
        # Fallback (compatibilita' agenti/ACK senza delivery_id noto):
        # Bug storico: si cercava RemediationAction.id == alert_id. Il campo
        # inviato dall'agente e' l'alert id; l'aggiornamento deve restare
        # confinato all'agente autenticato e alla remediation di quell'alert.
        r = await db.execute(
            select(RemediationAction)
            .where(
                RemediationAction.alert_id == payload.alert_id,
                RemediationAction.agent_id == agent_uuid,
            )
            .order_by(RemediationAction.id.desc())
            .with_for_update()
        )
        rec = _pick_remediation_for_ack(r.scalars().all(), payload.command)
        if rec:
            matched_by = "alert_agent_heuristic"

    if rec and (rec.status or "").strip().lower() in _ACK_NON_EXECUTABLE_STATUSES:
        # Difesa ulteriore per la mappa delivery_id: mai sovrascrivere uno
        # stato che non ha inviato alcun comando.
        rec = None
    if rec:
        previous_status = rec.status
        ack_status = (payload.status or "unknown").strip().lower()[:40] or "unknown"
        rec.status = alert_lifecycle.ack_remediation_status(payload.status)
        if payload.details:
            rec.details = (payload.details or "")[:2000]
        await db.commit()
        await log_audit(
            db, action="remediation_ack", resource="alert",
            resource_id=str(rec.alert_id),
            details={
                "agent_id": agent_ref,
                "remediation_id": rec.id,
                "command": payload.command,
                "status": rec.status,
                "ack_status": ack_status,
                "previous_status": previous_status,
                "delivery_id": payload.delivery_id,
                "matched_by": matched_by,
                "outcome_verified": False,
            },
            username=f"agent:{agent_ref}",
        )
        await db.commit()
    # Signed re-point workflow: reconcile the Brain request with the agent ack.
    try:
        if (payload.command or "").upper() == "REPOINT_BRAIN":
            from app.database.models import AgentRepointRequest
            row = (await db.execute(
                select(AgentRepointRequest).where(
                    AgentRepointRequest.agent_id == str(agent.agent_id),
                    AgentRepointRequest.status == "queued",
                ).order_by(AgentRepointRequest.id.desc()).limit(1).with_for_update()
            )).scalars().first()
            if row:
                row.status = "staged" if (payload.status or "").lower() == "ok" else "failed"
                row.acked_at = datetime.now(timezone.utc)
                row.ack_details = ((payload.details or payload.status or "")[:500])
                meta = dict(agent.meta) if isinstance(agent.meta, dict) else {}
                meta["repoint"] = {
                    "request_id": row.id,
                    "status": row.status,
                    "new_brain_url": row.new_brain_url,
                    "at": row.acked_at.isoformat(),
                }
                agent.meta = meta
                await log_audit(
                    db, action="agent_repoint_ack", resource="agent_repoint",
                    resource_id=str(row.id),
                    details={"agent_id": str(agent.agent_id), "status": row.status,
                             "details": row.ack_details},
                    username=agent.hostname,
                )
                await db.commit()
    except Exception:
        pass
    # Contain/release tracking: SOC sees at a glance which hosts are isolated.
    try:
        cmd = (payload.command or "").upper()
        if cmd == "ISOLATE_HOST" and payload.status == "ok":
            agent.isolated = True
            await db.commit()
        elif cmd in ("DEISOLATE_HOST", "DEISOLATE") and payload.status == "ok":
            agent.isolated = False
            await db.commit()
    except Exception:
        pass
    return {"status": "acked", "command": payload.command, "agent_id": str(agent.agent_id)}

def _remediation_out(a) -> Dict[str, Any]:
    return {
        "id": a.id, "alert_id": a.alert_id, "action": a.action, "target": a.target,
        "status": a.status,
        "verified": alert_lifecycle.is_verified_remediation_status(a.status),
        "attested": alert_lifecycle.is_attested_remediation_status(a.status),
        "resolution_satisfied": alert_lifecycle.is_resolution_satisfied_status(a.status),
        "verification_basis": alert_lifecycle.remediation_verification_basis(a.status),
        "executed_at": a.executed_at.isoformat() if a.executed_at else None,
        "details": a.details,
    }


class RemediationApprovalRequest(BaseModel):
    decision: str
    reason: Optional[str] = Field(default=None, max_length=500)


class RemediationVerificationRequest(BaseModel):
    # `verified` resta accettato come alias legacy, ma il server registra
    # sempre `operator_attested` (attestazione umana, non verifica tecnica).
    outcome: Literal["attested", "operator_attested", "verified", "failed"] = "attested"
    reason: str = Field(..., min_length=3, max_length=500)
    evidence: Optional[Dict[str, Any]] = None


@router.get("/remediations")
async def get_remediation_actions(limit: int = 20, db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    from app.database.models import RemediationAction
    result = await db.execute(select(RemediationAction).order_by(RemediationAction.executed_at.desc()).limit(limit))
    actions = result.scalars().all()
    return [_remediation_out(a) for a in actions]


@router.post("/remediations/{remediation_id}/approval")
async def decide_remediation_approval(
    remediation_id: int,
    payload: RemediationApprovalRequest,
    db: AsyncSession = Depends(get_db),
    _user = Depends(get_current_user),
):
    """Approva o rifiuta una remediation in attesa di approvazione (analyst/admin).

    Solo l'approvazione accoda il comando; `queued` non e' un esito verificato.
    La decisione e' registrata nell'audit `auto_remediation_approval`.
    """
    if (_user.role or "user").lower() not in ("admin", "analyst"):
        raise HTTPException(status_code=403, detail="Remediation approval requires analyst or admin role")
    from app.services.playbook_engine import (
        decide_rule_auto_remediation, PlaybookApprovalPermissionError,
        PlaybookApprovalStateError,
    )
    try:
        remediation = await decide_rule_auto_remediation(
            db, remediation_id, payload.decision,
            actor_id=_user.id, actor_username=_user.username,
            actor_role=_user.role or "user", reason=payload.reason,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PlaybookApprovalPermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except PlaybookApprovalStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return _remediation_out(remediation)


@router.post("/remediations/{remediation_id}/verify")
async def verify_remediation_outcome(
    remediation_id: int,
    payload: RemediationVerificationRequest,
    db: AsyncSession = Depends(get_db),
    _user = Depends(require_perm("triage")),
    request: Request = None,
):
    """Registra l'attestazione umana dell'esito di una remediation.

    L'ACK dell'agente (stato `ack_ok`) dimostra solo l'esecuzione, non il
    successo. Un attore con permesso triage puo' attestare l'esito con
    motivazione ed evidenza obbligatoria target-bound/fresca: lo stato diventa
    `operator_attested` (non `verified`, riservato a una verifica tecnica
    indipendente del dispositivo). Il resolve resta un'azione separata.
    """
    result = await db.execute(
        select(RemediationAction)
        .where(RemediationAction.id == remediation_id)
        .with_for_update()
    )
    remediation = result.scalars().first()
    if remediation is None:
        raise HTTPException(status_code=404, detail="Remediation not found")
    try:
        outcome = await alert_lifecycle.record_remediation_outcome(
            db, remediation, payload.outcome, payload.reason, _user,
            evidence=payload.evidence,
            ip_address=request.client.host if request else None,
        )
    except alert_lifecycle.RemediationVerificationError as exc:
        await db.commit()
        raise HTTPException(status_code=400, detail=str(exc))
    except alert_lifecycle.RemediationOutcomeStateError as exc:
        await db.commit()
        raise HTTPException(status_code=409, detail=str(exc))
    await db.commit()
    await db.refresh(remediation)
    return {**_remediation_out(remediation), "verification": outcome, "idempotent": outcome.get("idempotent", False)}

@router.get("/threat-reports")
async def get_threat_reports(limit: int = 50, db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    from app.database.models import ThreatReport
    result = await db.execute(select(ThreatReport).order_by(ThreatReport.created_at.desc()).limit(limit))
    reports = result.scalars().all()
    return [{"id": r.id, "alert_id": r.alert_id, "summary": r.summary, "confidence": r.confidence, "recommended_actions": r.recommended_actions, "osint_data": r.osint_data, "is_auto_generated": r.is_auto_generated, "created_at": r.created_at.isoformat() if r.created_at else None} for r in reports]


@router.get("/alerts/{alert_id}/process-tree")
async def alert_process_tree(
    alert_id: int, db: AsyncSession = Depends(get_db), _user = Depends(get_current_user),
    limit: int = Query(200, ge=10, le=1000),
):
    """Albero forense pid->parent per l'alert: risale la catena e scende ai figli."""
    alert = await db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    result = await db.execute(
        select(Alert).where(Alert.agent_id == alert.agent_id)
        .order_by(Alert.timestamp.desc()).limit(limit))
    siblings = result.scalars().all()
    by_pid: dict = {}
    for a in siblings:
        if a.pid:
            by_pid.setdefault(a.pid, a)
    children: dict = {}
    for a in siblings:
        if a.parent_pid:
            children.setdefault(a.parent_pid, []).append(a.pid)

    def node(a):
        return {"alert_id": a.id, "pid": a.pid, "parent_pid": a.parent_pid,
                "process_name": a.process_name, "process_path": a.process_path,
                "severity": a.severity, "event_type": a.event_type,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                "is_target": a.id == alert_id}

    chain, seen, cur = [], set(), alert
    while cur and cur.pid and cur.pid not in seen:
        seen.add(cur.pid)
        chain.append(node(cur))
        parent = None
        if cur.parent_pid and cur.parent_pid in by_pid:
            parent = by_pid[cur.parent_pid]
        cur = parent
    chain = list(reversed(chain))
    target_pids = seen or ({alert.pid} if alert.pid else set())
    descendants = []
    stack = [p for pids in [children.get(p, []) for p in target_pids] for p in pids if p not in seen]
    while stack:
        p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        if p in by_pid:
            descendants.append(node(by_pid[p]))
            stack.extend(c for c in children.get(p, []) if c not in seen)
    return {"alert_id": alert.id, "agent_id": str(alert.agent_id),
            "ancestor_chain": chain, "descendants": descendants}


class IsolateRequest(BaseModel):
    reason: Optional[str] = Field(None, max_length=500)


def _require_soc(user):
    # M7 Fase 8: responder incluso nelle contain actions (estensione, mai
    # restrizione dei ruoli esistenti).
    if (user.role or "user").lower() not in ("admin", "analyst", "responder"):
        raise HTTPException(status_code=403, detail="Contain actions require responder/analyst/admin role")


def _containment_state(agent, queued: bool, releasing: bool = False) -> dict:
    """Stato containment da restituire subito dopo l'enqueue.

    Il DB cambia solo all'ack dell'agente. Se il comando e' stato accodato,
    l'API deve dire che l'isolamento/release e' PENDING, non restituire lo
    stato vecchio contraddicendo l'operazione appena richiesta.
    """
    if not queued:
        return {"isolated": bool(agent.isolated), "pending": None}
    if releasing:
        return {"isolated": False, "pending": "DEISOLATE_HOST"}
    return {"isolated": True, "pending": "ISOLATE_HOST"}


@router.post("/agents/{agent_id}/isolate")
async def isolate_agent(
    agent_id: str, payload: IsolateRequest, request: Request,
    db: AsyncSession = Depends(get_db), _user = Depends(get_current_user),
):
    import uuid as _uuid
    _require_soc(_user)
    try:
        agent_uuid = _uuid.UUID(agent_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid agent_id format")
    agent = await db.get(Agent, agent_uuid)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    try:
        await telemetry_service.send_command_to_agent(agent.agent_id, {
            "command": "ISOLATE_HOST", "reason": payload.reason or "SOC contain"})
        queued = True
    except Exception:
        queued = False
    await log_audit(
        db, action="agent_isolate", resource="agent", resource_id=str(agent.agent_id),
        details={"reason": payload.reason, "queued": queued},
        user_id=_user.id, username=_user.username,
        ip_address=request.client.host if request else None)
    await db.commit()
    # Lo stato persistito cambia solo all'ack dell'agente; qui si espone lo
    # stato RICHIESTO e il comando pendente, senza contraddire il comando
    # appena accodato con un `isolated=false` letto prima dell'esecuzione.
    return {"status": "queued" if queued else "queue_unavailable",
            "agent_id": str(agent.agent_id), **_containment_state(agent, queued)}


@router.post("/agents/{agent_id}/release")
async def release_agent(
    agent_id: str, request: Request,
    db: AsyncSession = Depends(get_db), _user = Depends(get_current_user),
):
    import uuid as _uuid
    _require_soc(_user)
    try:
        agent_uuid = _uuid.UUID(agent_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid agent_id format")
    agent = await db.get(Agent, agent_uuid)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    try:
        await telemetry_service.send_command_to_agent(agent.agent_id, {"command": "DEISOLATE_HOST"})
        queued = True
    except Exception:
        queued = False
    await log_audit(
        db, action="agent_release", resource="agent", resource_id=str(agent.agent_id),
        details={"queued": queued},
        user_id=_user.id, username=_user.username,
        ip_address=request.client.host if request else None)
    await db.commit()
    return {"status": "queued" if queued else "queue_unavailable",
            "agent_id": str(agent.agent_id),
            **_containment_state(agent, queued, releasing=True)}


class SiteAssign(BaseModel):
    site: str = Field(..., max_length=64)


def _detection_profile_state(agent: Agent) -> Dict[str, Any]:
    from app.services.detection_profile import effective_profile_state
    return {"agent_id": str(agent.agent_id), **effective_profile_state(agent)}


async def _deny_detection_profile_change(
    db: AsyncSession, request: Request, user: Any, agent_id: str, requested: str,
) -> None:
    """Audit and reject a non-admin attempt without touching profile state."""
    await log_audit(
        db, action="detection_profile_change_denied", resource="agent",
        resource_id=str(agent_id)[:64],
        details={"requested": requested, "reason": "insufficient_permissions"},
        user_id=getattr(user, "id", None), username=getattr(user, "username", "unknown"),
        ip_address=request.client.host if request and request.client else None,
    )
    await db.commit()
    raise HTTPException(status_code=403, detail="Insufficient permissions")


async def _authorized_agent_for_profile(
    db: AsyncSession, agent_id: str,
) -> Agent:
    try:
        agent_uuid = uuid.UUID(agent_id)
    except (ValueError, AttributeError):
        raise HTTPException(status_code=400, detail="Invalid agent_id format")
    agent = await db.get(Agent, agent_uuid)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    return agent


@router.put("/agents/{agent_id}/detection-profile")
async def set_detection_profile(
    agent_id: str, payload: DetectionProfileUpdate, request: Request,
    db: AsyncSession = Depends(get_db), user: Any = Depends(get_current_user),
):
    """Authorize the detection profile server-side (admin only, audited).

    A client-sent ``capabilities.detection_profile`` is never trusted; only
    this endpoint writes ``Agent.meta['detection_profile']`` and records the
    transition in AuditLog. No migration or event-schema change is needed.
    """
    if not has_perm(getattr(user, "role", None), "manage"):
        await _deny_detection_profile_change(db, request, user, agent_id, payload.profile)
    agent = await _authorized_agent_for_profile(db, agent_id)
    from app.services.detection_profile import (
        DEV_PROFILE, PROFILE_META_KEY, profile_from_agent,
    )
    from app.services.telemetry_service import _audit_profile_transition
    before = profile_from_agent(agent)
    meta = dict(agent.meta) if isinstance(agent.meta, dict) else {}
    now = datetime.now(timezone.utc)
    if payload.profile == DEV_PROFILE:
        meta[PROFILE_META_KEY] = {
            "profile": DEV_PROFILE,
            "authorized_by": user.username,
            "user_id": user.id,
            "reason": (payload.reason or "").strip()[:500],
            "updated_at": now.isoformat(),
        }
    else:
        meta.pop(PROFILE_META_KEY, None)
    agent.meta = meta
    after = profile_from_agent(agent)
    await _audit_profile_transition(
        db, agent.agent_id, before, after,
        user_id=user.id, username=user.username,
        ip_address=request.client.host if request and request.client else None,
        reason=(payload.reason or "").strip() or None, source="admin_api",
    )
    await db.commit()
    await db.refresh(agent)
    return {**_detection_profile_state(agent), "previous_profile": before}


@router.delete("/agents/{agent_id}/detection-profile")
async def reset_detection_profile(
    agent_id: str, request: Request,
    reason: str = Query(default="", max_length=500),
    db: AsyncSession = Depends(get_db), user: Any = Depends(get_current_user),
):
    """Reset an agent to the default standard profile (admin only, audited)."""
    if not has_perm(getattr(user, "role", None), "manage"):
        await _deny_detection_profile_change(db, request, user, agent_id, "standard")
    agent = await _authorized_agent_for_profile(db, agent_id)
    from app.services.detection_profile import PROFILE_META_KEY, profile_from_agent
    from app.services.telemetry_service import _audit_profile_transition
    before = profile_from_agent(agent)
    meta = dict(agent.meta) if isinstance(agent.meta, dict) else {}
    meta.pop(PROFILE_META_KEY, None)
    agent.meta = meta
    after = profile_from_agent(agent)
    await _audit_profile_transition(
        db, agent.agent_id, before, after,
        user_id=user.id, username=user.username,
        ip_address=request.client.host if request and request.client else None,
        reason=(reason or "").strip() or None, source="admin_api",
    )
    await db.commit()
    await db.refresh(agent)
    return {**_detection_profile_state(agent), "previous_profile": before}


@router.patch("/agents/{agent_id}/site")
async def assign_agent_site(
    agent_id: str, payload: SiteAssign, request: Request,
    db: AsyncSession = Depends(get_db), _user = Depends(get_current_user),
):
    """Assegna un agente a un sito (meta JSON, migration-free). Triage+."""
    from app.services.fleet import get_site, set_site_meta
    if (_user.role or "user").lower() not in ("admin", "analyst"):
        raise HTTPException(status_code=403, detail="Site assignment requires analyst or admin role")
    import uuid as _uuid
    try:
        agent_uuid = _uuid.UUID(agent_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid agent_id format")
    agent = await db.get(Agent, agent_uuid)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    try:
        new_meta = set_site_meta(agent.meta, payload.site)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    old_site = get_site(agent)
    agent.meta = new_meta
    await log_audit(
        db, action="agent_site_assign", resource="agent", resource_id=str(agent.agent_id),
        details={"old_site": old_site, "new_site": new_meta["site"]},
        user_id=_user.id, username=_user.username,
        ip_address=request.client.host if request else None)
    await db.commit()
    return {"agent_id": str(agent.agent_id), "old_site": old_site,
            "site": new_meta["site"]}
