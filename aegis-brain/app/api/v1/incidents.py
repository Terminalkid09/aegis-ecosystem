"""SOC incidents — raggruppa alert, triage status, assignee, timeline."""
from app.core.severity import SEV_MEDIUM
from datetime import datetime, timezone
from typing import List, Optional
import uuid as _uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import log_audit
from app.services import alert_lifecycle
from app.core.deps import get_current_user
from app.database.connection import get_db
from app.database.models import (
    INCIDENT_STATUSES,
    SEVERITY_RANK,
    Agent,
    Alert,
    Incident,
    IncidentAlert,
    User,
)

router = APIRouter(tags=["Incidents"])


def _require_incident_operator(user):
    if (user.role or "user").lower() not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Incident changes require analyst or admin role")


class IncidentCreate(BaseModel):
    title: str = Field(..., max_length=255)
    alert_ids: List[int] = Field(default_factory=list, max_length=500)
    assignee_id: Optional[int] = None


class IncidentPatch(BaseModel):
    title: Optional[str] = Field(None, max_length=255)
    status: Optional[str] = None
    assignee_id: Optional[int] = None
    note: Optional[str] = Field(
        None, max_length=2000,
        description="Nota analyst: registrata in audit trail, mai diagnosi automatica")


ASSIGNEE_ROLES = {"admin", "analyst"}


async def _validate_assignee(db: AsyncSession, assignee_id: int) -> User:
    target = await db.get(User, assignee_id)
    if (
        not target
        or not target.active
        or (target.role or "").strip().lower() not in ASSIGNEE_ROLES
    ):
        raise HTTPException(status_code=400, detail="Assignee not found or inactive")
    return target


def _severity_of(alerts) -> str:
    best, rank = SEV_MEDIUM, -1
    for a in alerts:
        r = SEVERITY_RANK.get((a.severity or "").upper(), 0)
        if r > rank:
            rank, best = r, (a.severity or SEV_MEDIUM).upper()
    return best


def _incident_payload(inc: Incident, alerts, assignee, agent_hostname) -> dict:
    return {
        "id": inc.id, "title": inc.title, "severity": inc.severity,
        "status": inc.status, "assignee_id": inc.assignee_id,
        "assignee": assignee, "agent_id": inc.agent_id,
        "agent_hostname": agent_hostname,
        "alert_count": len(alerts),
        "created_at": inc.created_at.isoformat() if inc.created_at else None,
        "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
        "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
        "timeline": [
            {"id": a.id, "timestamp": a.timestamp.isoformat() if a.timestamp else None,
             "severity": a.severity, "process_name": a.process_name,
             "event_type": a.event_type, "description": a.description[:300],
             "is_resolved": a.is_resolved}
            for a in alerts
        ],
    }


async def _incidents_out(db: AsyncSession, incidents) -> List[dict]:
    """Serialize incidents with one batch query per relation (no N+1)."""
    incident_list = list(incidents)
    if not incident_list:
        return []
    incident_ids = [inc.id for inc in incident_list]
    rows = (await db.execute(
        select(IncidentAlert.incident_id, Alert)
        .join(Alert, Alert.id == IncidentAlert.alert_id)
        .where(IncidentAlert.incident_id.in_(incident_ids))
        .order_by(IncidentAlert.incident_id, Alert.timestamp.asc())
    )).all()
    alerts_by_incident = {incident_id: [] for incident_id in incident_ids}
    for incident_id, alert in rows:
        alerts_by_incident.setdefault(incident_id, []).append(alert)

    user_ids = {inc.assignee_id for inc in incident_list if inc.assignee_id}
    usernames = {}
    if user_ids:
        users = (await db.execute(
            select(User).where(User.id.in_(user_ids))
        )).scalars().all()
        usernames = {u.id: u.username for u in users}

    agent_uuids = set()
    for inc in incident_list:
        if not inc.agent_id:
            continue
        # Gli incidenti Kraken hanno agent_id="kraken" (non UUID): in quel caso
        # non esiste una riga Agent e la UI mostra l'identificativo del sensore.
        try:
            agent_uuids.add(_uuid.UUID(str(inc.agent_id)))
        except (ValueError, TypeError, AttributeError):
            continue
    hostnames = {}
    if agent_uuids:
        agents = (await db.execute(
            select(Agent).where(Agent.agent_id.in_(agent_uuids))
        )).scalars().all()
        hostnames = {ag.agent_id: ag.hostname for ag in agents}

    out = []
    for inc in incident_list:
        hostname = None
        if inc.agent_id:
            try:
                hostname = hostnames.get(_uuid.UUID(str(inc.agent_id)))
            except (ValueError, TypeError, AttributeError):
                hostname = None
        out.append(_incident_payload(
            inc,
            alerts_by_incident.get(inc.id, []),
            usernames.get(inc.assignee_id) if inc.assignee_id else None,
            hostname,
        ))
    return out


async def _incident_out(db: AsyncSession, inc: Incident) -> dict:
    rows = await _incidents_out(db, [inc])
    return rows[0]


@router.get("/incidents")
async def list_incidents(
    db: AsyncSession = Depends(get_db), user=Depends(get_current_user),
    status: Optional[str] = Query(None), limit: int = Query(50, ge=1, le=200),
):
    stmt = select(Incident).order_by(Incident.updated_at.desc()).limit(limit)
    if status:
        if status not in INCIDENT_STATUSES:
            raise HTTPException(status_code=400, detail="Invalid status")
        stmt = stmt.where(Incident.status == status)
    result = await db.execute(stmt)
    return {"items": await _incidents_out(db, result.scalars().all())}


@router.get("/incidents/assignees")
async def list_incident_assignees(
    db: AsyncSession = Depends(get_db), user=Depends(get_current_user),
):
    """Directory per il select assegnatario: solo ruoli che possono fare triage."""
    _require_incident_operator(user)
    res = await db.execute(
        select(User).where(
            User.active.is_(True), User.role.in_(("admin", "analyst"))
        ).order_by(User.username)
    )
    return {
        "users": [
            {"id": u.id, "username": u.username, "role": u.role}
            for u in res.scalars().all()
        ]
    }


@router.post("/incidents")
async def create_incident(
    payload: IncidentCreate, request: Request,
    db: AsyncSession = Depends(get_db), user=Depends(get_current_user),
):
    _require_incident_operator(user)
    alerts = []
    if payload.alert_ids:
        r = await db.execute(select(Alert).where(Alert.id.in_(payload.alert_ids)))
        alerts = r.scalars().all()
        if len(alerts) != len(set(payload.alert_ids)):
            raise HTTPException(status_code=400, detail="Some alert_ids not found")
    if payload.assignee_id is not None:
        await _validate_assignee(db, payload.assignee_id)
    agent_id = str(alerts[0].agent_id) if alerts and len({str(a.agent_id) for a in alerts}) == 1 else None
    inc = Incident(
        title=payload.title, severity=_severity_of(alerts) if alerts else SEV_MEDIUM,
        status="open", assignee_id=payload.assignee_id, agent_id=agent_id,
        created_by=user.id,
    )
    db.add(inc)
    await db.flush()
    for a in alerts:
        db.add(IncidentAlert(incident_id=inc.id, alert_id=a.id))
    await db.commit()
    await db.refresh(inc)
    await log_audit(db, action="incident_create", resource="incident", resource_id=str(inc.id),
                    details={
                        "title": payload.title,
                        "alerts": len(alerts),
                        "assignee_id": inc.assignee_id,
                        "agent_id": inc.agent_id,
                    },
                    user_id=user.id, username=user.username,
                    ip_address=request.client.host if request else None)
    await db.commit()
    return await _incident_out(db, inc)


@router.get("/incidents/{incident_id}")
async def get_incident(incident_id: int, db: AsyncSession = Depends(get_db), user=Depends(get_current_user)):
    inc = await db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return await _incident_out(db, inc)


@router.patch("/incidents/{incident_id}")
async def update_incident(
    incident_id: int, payload: IncidentPatch, request: Request,
    db: AsyncSession = Depends(get_db), user=Depends(get_current_user),
):
    _require_incident_operator(user)
    inc = (await db.execute(
        select(Incident).where(Incident.id == incident_id).with_for_update()
    )).scalars().first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    if payload.status in ("resolved", "closed"):
        # Chiudere un incidente mentre un alert collegato e' aperto o una
        # remediation non e' verificata produce uno stato di successo fittizio.
        linked_ids = (await db.execute(
            select(Alert.id)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident_id)
        )).scalars().all()
        open_count = 0
        if linked_ids:
            open_count = len((await db.execute(
                select(Alert.id).where(
                    Alert.id.in_(linked_ids),
                    or_(Alert.is_resolved == False, Alert.is_resolved == None),
                )
            )).scalars().all())
        records = await alert_lifecycle.remediation_evidence(db, linked_ids)
        blockers = alert_lifecycle.remediation_blockers(records)
        if open_count or blockers:
            parts = []
            if open_count:
                parts.append(f"{open_count} unresolved alert(s)")
            if blockers:
                parts.append(
                    "unverified remediation: "
                    + alert_lifecycle.remediation_blocker_summary(blockers)
                )
            detail = f"Cannot mark incident as {payload.status}: " + "; ".join(parts)
            await log_audit(
                db, action="incident_update", resource="incident",
                resource_id=str(inc.id),
                details={
                    "outcome": "refused_unverified_closure",
                    "requested_status": payload.status,
                    "unresolved_alerts": open_count,
                    "remediation_evidence": records[:20],
                    "reason": detail,
                },
                user_id=user.id, username=user.username,
                ip_address=request.client.host if request else None,
            )
            await db.commit()
            raise HTTPException(status_code=409, detail=detail)
    if payload.title is not None:
        inc.title = payload.title
    if payload.status is not None:
        if payload.status not in INCIDENT_STATUSES:
            raise HTTPException(status_code=400, detail="Invalid status")
        inc.status = payload.status
        if payload.status in ("resolved", "closed"):
            inc.resolved_at = datetime.now(timezone.utc)
        else:
            inc.resolved_at = None
    # `assignee_id: null` esplicito significa "rimuovi assegnatario": con il
    # solo `is not None` il campo veniva ignorato e la UI non poteva annullare
    # l'assegnazione (restava l'utente precedente).
    previous_assignee_id = inc.assignee_id
    assignee_changed = False
    if "assignee_id" in payload.model_fields_set:
        if payload.assignee_id is not None:
            await _validate_assignee(db, payload.assignee_id)
        if inc.assignee_id != payload.assignee_id:
            assignee_changed = True
        inc.assignee_id = payload.assignee_id
    await db.commit()
    await db.refresh(inc)
    details = {
        "status": inc.status,
        "assignee_id": inc.assignee_id,
        "previous_assignee_id": previous_assignee_id,
        "assignee_changed": assignee_changed,
    }
    action = "incident_update"
    if payload.note:
        # Feedback analyst: audit trail dedicato (niente colonna dedicata,
        # la nota resta ricercabile nei log con action=incident_note).
        action = "incident_note"
        details["note"] = payload.note[:2000]
    await log_audit(db, action=action, resource="incident", resource_id=str(inc.id),
                    details=details,
                    user_id=user.id, username=user.username,
                    ip_address=request.client.host if request else None)
    await db.commit()
    return await _incident_out(db, inc)


@router.post("/incidents/{incident_id}/alerts")
async def attach_alerts(
    incident_id: int, alert_ids: List[int], request: Request,
    db: AsyncSession = Depends(get_db), user=Depends(get_current_user),
):
    _require_incident_operator(user)
    inc = await db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    r = await db.execute(select(Alert).where(Alert.id.in_(alert_ids[:500])))
    alerts = r.scalars().all()
    added = 0
    for a in alerts:
        exists = await db.get(IncidentAlert, (incident_id, a.id))
        if not exists:
            db.add(IncidentAlert(incident_id=incident_id, alert_id=a.id))
            added += 1
    # re-rank severity
    full = await db.execute(select(Alert).join(
        IncidentAlert, IncidentAlert.alert_id == Alert.id).where(
        IncidentAlert.incident_id == incident_id))
    inc.severity = _severity_of(full.scalars().all())
    await db.commit()
    await db.refresh(inc)
    await log_audit(db, action="incident_attach", resource="incident", resource_id=str(inc.id),
                    details={"added": added}, user_id=user.id, username=user.username,
                    ip_address=request.client.host if request else None)
    await db.commit()
    return await _incident_out(db, inc)


@router.post("/incidents/auto-group")
async def auto_group(
    request: Request, db: AsyncSession = Depends(get_db), user=Depends(get_current_user),
):
    _require_incident_operator(user)
    """Raggruppa alert simili (stessa tecnica/processo/host/finestra) invece
    di un incidente per agente: meno rumore, più contesto."""
    from app.core.config import settings
    from app.services.incident_grouping import suggest_groups, group_title
    r = await db.execute(
        select(Alert).where(Alert.is_resolved.is_(False)).order_by(Alert.timestamp.asc()).limit(1000))
    ungrouped = []
    for a in r.scalars().all():
        link = await db.execute(select(IncidentAlert).where(IncidentAlert.alert_id == a.id).limit(1))
        if not link.scalars().first():
            ungrouped.append(a)
    groups = suggest_groups(ungrouped, settings.CORR_AUTOGROUP_WINDOW_MIN)
    created = []
    for key, alerts in groups.items():
        ag = await db.get(Agent, alerts[0].agent_id)
        hostname = ag.hostname if ag and ag.hostname else ""
        inc = Incident(
            title=group_title(key, hostname),
            severity=_severity_of(alerts), status="open",
            agent_id=key[0], created_by=user.id,
        )
        db.add(inc)
        await db.flush()
        for a in alerts:
            db.add(IncidentAlert(incident_id=inc.id, alert_id=a.id))
        created.append(inc.id)
    await db.commit()
    await log_audit(db, action="incident_autogroup", resource="incident",
                    details={"created": len(created),
                             "window_min": settings.CORR_AUTOGROUP_WINDOW_MIN},
                    user_id=user.id, username=user.username,
                    ip_address=request.client.host if request else None)
    await db.commit()
    return {"created": len(created), "incident_ids": created}
