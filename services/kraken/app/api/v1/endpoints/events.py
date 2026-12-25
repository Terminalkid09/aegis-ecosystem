from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional
from app.api.pagination import set_pagination_headers
from app.models.models import AttackEvent
from app.db.session import get_db
from app.schemas.schemas import AttackEventOut, AttackEventSummary, SensorEventIn, DashboardStats
from app.services.attack_service import (
    ingest_sensor_event, get_events, get_event_by_session, get_dashboard_stats,
    get_session_timeline,
)
from app.api.v1.endpoints.deps import require_permission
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
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    """List attack events with declared pagination headers.

    The JSON body remains a list (C1 additive only).  ``X-Total-Count``,
    ``X-Page-Size`` (max 200) and ``X-Page`` declare the position in the
    full result set.
    """
    total_query = select(func.count(AttackEvent.id))
    if sensor_type:
        total_query = total_query.where(AttackEvent.sensor_type == sensor_type)
    if attacker_ip:
        total_query = total_query.where(AttackEvent.attacker_ip == attacker_ip)
    total = int((await db.execute(total_query)).scalar() or 0)
    events = await get_events(
        db, skip=skip, limit=limit, sensor_type=sensor_type, attacker_ip=attacker_ip
    )
    set_pagination_headers(response, total=total, offset=skip, limit=limit)
    return events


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
