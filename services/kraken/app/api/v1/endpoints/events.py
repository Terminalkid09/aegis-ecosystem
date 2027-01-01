from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import case, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional
from app.api.pagination import set_pagination_headers
from app.models.models import AttackCommand, AttackEvent, CredentialAttempt
from app.db.session import get_db
from app.schemas.schemas import AttackEventOut, AttackEventSummary, SensorEventIn, DashboardStats
from app.services.attack_service import (
    ingest_sensor_event, get_events, get_event_by_session, get_dashboard_stats,
    get_session_timeline, attack_context_condition,
)
from app.services.attacker_view import build_attacker_view
from app.api.v1.endpoints.deps import require_permission
from app.core.redaction import redact_command
from app.core.security import verify_internal_api_key
from app.core.limiter import limiter
from app.core.config import settings

router = APIRouter(prefix="/events", tags=["events"])


@router.post("/ingest", response_model=AttackEventOut, status_code=201)
@limiter.limit(settings.RATE_LIMIT_INGEST)
async def ingest(
    request: Request,
    payload: SensorEventIn,
    db: AsyncSession = Depends(get_db),
    _key: str = Depends(verify_internal_api_key),
):
    """Receive telemetry from sensors. Requires X-Internal-API-Key header."""
    from sqlalchemy.exc import IntegrityError
    try:
        return await ingest_sensor_event(db, payload)
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail="Duplicate session_id")


@router.get("/stats", response_model=DashboardStats)
async def stats(
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("ops:read")),
):
    return await get_dashboard_stats(db)


@router.get("/", response_model=List[AttackEventSummary])
async def list_events(
    response: Response,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    sensor_type: Optional[str] = Query(None, max_length=32),
    attacker_ip: Optional[str] = Query(None, max_length=45),
    context: Optional[str] = Query(None, pattern="^(sensor|lab)$"),
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    """List attack events with declared pagination headers.

    The JSON body remains a list (C1 additive only).  ``X-Total-Count``,
    ``X-Page-Size`` (max 200) and ``X-Page`` declare the position in the
    full result set. Additive filter ``context`` accepts ``sensor`` or ``lab``.
    """
    total_query = select(func.count(AttackEvent.id))
    if sensor_type:
        total_query = total_query.where(AttackEvent.sensor_type == sensor_type)
    if attacker_ip:
        total_query = total_query.where(AttackEvent.attacker_ip == attacker_ip)
    condition = attack_context_condition(context)
    if condition is not None:
        total_query = total_query.where(condition)
    total = int((await db.execute(total_query)).scalar() or 0)
    events = await get_events(
        db, skip=skip, limit=limit, sensor_type=sensor_type, attacker_ip=attacker_ip,
        context=context,
    )
    set_pagination_headers(response, total=total, offset=skip, limit=limit)
    return events


def _action_ts(value) -> Optional[str]:
    if value is None:
        return None
    from datetime import timezone
    moment = value if getattr(value, "tzinfo", None) else value.replace(tzinfo=timezone.utc)
    return moment.isoformat()


async def _collect_attacker_actions(db: AsyncSession, limit: int) -> dict:
    command_rows = (await db.execute(
        select(AttackCommand, AttackEvent)
        .join(AttackEvent, AttackCommand.event_id == AttackEvent.id)
        .order_by(AttackCommand.id.desc())
        .limit(limit)
    )).all()
    credential_rows = (await db.execute(
        select(CredentialAttempt, AttackEvent)
        .join(AttackEvent, CredentialAttempt.event_id == AttackEvent.id)
        .order_by(CredentialAttempt.id.desc())
        .limit(limit)
    )).all()
    items = []
    for command, event in command_rows:
        raw = command.command or ""
        safe = redact_command(raw)[:512]
        items.append({
            "kind": "command",
            "timestamp": _action_ts(command.timestamp or event.timestamp_start),
            "session_id": event.session_id,
            "attacker_ip": event.attacker_ip,
            "sensor_type": event.sensor_type,
            "summary": safe,
            "redacted": safe != raw,
        })
    for credential, event in credential_rows:
        username = credential.username or "unknown"
        items.append({
            "kind": "credential",
            "timestamp": _action_ts(credential.timestamp or event.timestamp_start),
            "session_id": event.session_id,
            "attacker_ip": event.attacker_ip,
            "sensor_type": event.sensor_type,
            "username": credential.username,
            "success": bool(credential.success),
            "password_present": bool(credential.password),
            "ntlm_hash_present": bool(credential.ntlm_hash),
            "summary": f"credential attempt for {username}" + (" (accepted decoy)" if credential.success else ""),
        })
    items.sort(key=lambda item: item["timestamp"] or "", reverse=True)
    items = items[:limit]
    by_sensor: dict[str, int] = {}
    by_kind: dict[str, int] = {"command": 0, "credential": 0}
    for item in items:
        by_sensor[item["sensor_type"]] = by_sensor.get(item["sensor_type"], 0) + 1
        by_kind[item["kind"]] = by_kind.get(item["kind"], 0) + 1
    return {
        "items": items,
        "counts": {"by_sensor": by_sensor, "by_kind": by_kind, "total": len(items)},
    }


@router.get("/actions")
async def list_attacker_actions(
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    """Recent attacker actions (commands and credential attempts) for the UI.

    Secrets are never returned: commands pass through redaction and password
    fields expose only presence flags. Ordered newest first.
    """
    return await _collect_attacker_actions(db, limit)


@router.get("/attacker-view")
async def attacker_view(
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    """What the attacker sees and does, explained from redacted telemetry."""
    actions = await _collect_attacker_actions(db, limit)
    return build_attacker_view(actions, limit=limit)


@router.get("/credentials/summary")
async def credential_summary(
    sensor_type: Optional[str] = Query(None, max_length=32),
    username: Optional[str] = Query(None, max_length=128),
    limit: int = Query(10, ge=1, le=50),
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    """Aggregated credential-attempt triage; never returns secrets or hashes."""
    sensor_type = (sensor_type or "").strip() or None
    username = username if username else None
    conditions = []
    if sensor_type:
        conditions.append(AttackEvent.sensor_type == sensor_type)
    if username:
        conditions.append(CredentialAttempt.username == username)
    base = select(
        func.count(CredentialAttempt.id),
        func.count(func.distinct(CredentialAttempt.username)),
        func.coalesce(
            func.sum(case((CredentialAttempt.success.is_(True), 1), else_=0)), 0
        ),
        func.coalesce(
            func.sum(case((CredentialAttempt.password.isnot(None), 1), else_=0)), 0
        ),
        func.coalesce(
            func.sum(case((CredentialAttempt.ntlm_hash.isnot(None), 1), else_=0)), 0
        ),
    ).join(AttackEvent, CredentialAttempt.event_id == AttackEvent.id)
    by_sensor_query = (
        select(
            AttackEvent.sensor_type,
            func.count(CredentialAttempt.id).label("attempts"),
            func.coalesce(
                func.sum(case((CredentialAttempt.success.is_(True), 1), else_=0)), 0
            ).label("accepted_decoy"),
        )
        .join(AttackEvent, CredentialAttempt.event_id == AttackEvent.id)
        .group_by(AttackEvent.sensor_type)
        .order_by(desc("attempts"), AttackEvent.sensor_type)
        .limit(100)
    )
    top_query = (
        select(
            CredentialAttempt.username,
            func.count(CredentialAttempt.id).label("attempts"),
            func.coalesce(
                func.sum(case((CredentialAttempt.success.is_(True), 1), else_=0)), 0
            ).label("accepted_decoy"),
            func.coalesce(
                func.sum(case((CredentialAttempt.password.isnot(None), 1), else_=0)), 0
            ).label("password_present"),
            func.max(CredentialAttempt.timestamp).label("last_seen"),
        )
        .join(AttackEvent, CredentialAttempt.event_id == AttackEvent.id)
        .group_by(CredentialAttempt.username)
        .order_by(desc("attempts"), CredentialAttempt.username)
        .limit(limit)
    )
    recent_query = (
        select(CredentialAttempt, AttackEvent)
        .join(AttackEvent, CredentialAttempt.event_id == AttackEvent.id)
        .order_by(CredentialAttempt.id.desc())
        .limit(limit)
    )
    for condition in conditions:
        base = base.where(condition)
        by_sensor_query = by_sensor_query.where(condition)
        top_query = top_query.where(condition)
        recent_query = recent_query.where(condition)
    totals_row = (await db.execute(base)).one()
    sensor_rows = (await db.execute(by_sensor_query)).all()
    top_rows = (await db.execute(top_query)).all()
    recent_rows = (await db.execute(recent_query)).all()
    return {
        "total_attempts": int(totals_row[0] or 0),
        "unique_usernames": int(totals_row[1] or 0),
        "accepted_decoy_attempts": int(totals_row[2] or 0),
        "password_present_attempts": int(totals_row[3] or 0),
        "ntlm_hash_present_attempts": int(totals_row[4] or 0),
        "by_sensor": [
            {
                "sensor": row.sensor_type,
                "attempts": int(row.attempts or 0),
                "accepted_decoy": int(row.accepted_decoy or 0),
            }
            for row in sensor_rows
        ],
        "top_usernames": [
            {
                "username": row.username,
                "attempts": int(row.attempts or 0),
                "accepted_decoy": int(row.accepted_decoy or 0),
                "password_present": int(row.password_present or 0),
                "last_seen": _action_ts(row.last_seen),
            }
            for row in top_rows
        ],
        "recent": [
            {
                "timestamp": _action_ts(credential.timestamp or event.timestamp_start),
                "session_id": event.session_id,
                "attacker_ip": event.attacker_ip,
                "sensor_type": event.sensor_type,
                "username": credential.username,
                "success": bool(credential.success),
                "password_present": bool(credential.password),
                "ntlm_hash_present": bool(credential.ntlm_hash),
            }
            for credential, event in recent_rows
        ],
        "filters": {"sensor_type": sensor_type, "username": username},
        "limits": {"top_usernames": limit, "recent": limit, "by_sensor": 100},
        "semantics": (
            "success=true / accepted_decoy means the decoy accepted the credential; "
            "it is not a real account compromise. Passwords are stored as keyed "
            "hashes and NTLM material is never returned: only presence flags and "
            "usernames are exposed."
        ),
    }


@router.get("/{session_id}", response_model=AttackEventOut)
async def get_event(
    session_id: str,
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    event = await get_event_by_session(db, session_id)
    if not event:
        raise HTTPException(status_code=404, detail="Session not found.")
    return event


@router.get("/{session_id}/timeline")
async def get_event_timeline(
    session_id: str,
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    """Ordered, redacted session timeline with provenance (K3)."""
    timeline = await get_session_timeline(db, session_id)
    if not timeline:
        raise HTTPException(status_code=404, detail="Session not found.")
    return timeline
