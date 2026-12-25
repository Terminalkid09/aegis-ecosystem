"""Internal sensor-runner telemetry endpoint (K3).

Only the honeypot runner calls this route with ``X-Internal-API-Key``.  The
internal key is never logged or echoed.  Each report replaces the snapshot of
one node and updates the Prometheus gauges with closed-set sensor labels.
"""
from __future__ import annotations

import hmac
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import metrics
from app.core.config import settings
from app.db.session import get_db
from app.models.models import SensorTelemetry
from app.schemas.schemas import SensorTelemetryIn

router = APIRouter(prefix="/sensors", tags=["Sensors"])

_MAX_COUNTER = 1_000_000_000
_MAX_EPOCH = 4_102_444_800  # 2100-01-01, rejects absurd client timestamps


def _epoch(value: Optional[float]) -> Optional[datetime]:
    if value is None:
        return None
    try:
        number = float(value)
        if number <= 0 or number > _MAX_EPOCH:
            return None
        return datetime.fromtimestamp(number, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _valid_internal_key(request: Request) -> bool:
    api_key = request.headers.get("X-Internal-API-Key", "")
    if not api_key or not settings.INTERNAL_API_KEY:
        return False
    return hmac.compare_digest(
        api_key.encode("utf-8"), settings.INTERNAL_API_KEY.encode("utf-8")
    )


@router.post("/telemetry")
async def report_sensor_telemetry(
    payload: SensorTelemetryIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    if not _valid_internal_key(request):
        raise HTTPException(status_code=401, detail="Invalid internal API key")

    node_id = (payload.node_id or "local").strip() or "local"
    now = datetime.now(timezone.utc)
    existing = (
        await db.execute(
            select(SensorTelemetry).where(SensorTelemetry.node_id == node_id)
        )
    ).scalars().all()
    by_sensor = {row.sensor: row for row in existing}
    enabled = set(payload.enabled)
    seen: set[str] = set()

    for item in payload.sensors:
        seen.add(item.sensor)
        row = by_sensor.get(item.sensor)
        if row is None:
            row = SensorTelemetry(node_id=node_id, sensor=item.sensor)
            db.add(row)
        row.profile = payload.profile[:64]
        row.version = payload.version[:32]
        row.enabled = item.sensor in enabled
        row.listener_up = bool(item.listener_up)
        row.listener_reason = item.listener_reason
        row.connections = min(int(item.connections), _MAX_COUNTER)
        row.events_ingested = min(int(item.events_ingested), _MAX_COUNTER)
        row.events_dropped = min(int(item.events_dropped), _MAX_COUNTER)
        row.last_event_at = _epoch(item.last_event_at)
        row.last_ingest_at = _epoch(item.last_ingest_at)
        row.last_error = item.last_error
        row.ingest_latency_seconds = float(item.ingest_latency_seconds)
        row.max_ingest_latency_seconds = float(item.max_ingest_latency_seconds)
        row.reported_at = now
        metrics.set_sensor_telemetry(
            item.sensor,
            listener_up=item.listener_up,
            ingested=item.events_ingested,
            dropped=item.events_dropped,
            last_event_at=item.last_event_at,
            max_ingest_latency_seconds=item.max_ingest_latency_seconds,
        )

    removed = [row.id for sensor, row in by_sensor.items() if sensor not in seen]
    if removed:
        await db.execute(delete(SensorTelemetry).where(SensorTelemetry.id.in_(removed)))
    await db.commit()
    metrics.set_sensor_telemetry_report(now.timestamp())
    return {"status": "ok", "node_id": node_id, "sensors": len(seen)}
