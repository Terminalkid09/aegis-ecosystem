"""Internal sensor-runner telemetry endpoint (K3).

Only the honeypot runner calls this route with ``X-Internal-API-Key``.  The
internal key is never logged or echoed.  Each report replaces the snapshot of
one node and updates the Prometheus gauges with closed-set sensor labels.

An enabled sensor that is missing from the report is kept down with an explicit
reason instead of being deleted and later labelled "not in profile".  Rows for
a disabled/empty profile have no current activity data and reset their counters.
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
from app.schemas.schemas import SensorTelemetryIn, _SENSOR_TELEMETRY_NAMES

router = APIRouter(prefix="/sensors", tags=["Sensors"])

_MAX_COUNTER = 1_000_000_000
_MAX_EPOCH = 4_102_444_800  # 2100-01-01, rejects absurd client timestamps
_MISSING_REASON = "enabled in profile but not reported by runner"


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


def _reset_activity(row: SensorTelemetry) -> None:
    row.listener_up = False
    row.connections = 0
    row.events_ingested = 0
    row.events_dropped = 0
    row.last_event_at = None
    row.last_ingest_at = None
    row.last_error = None
    row.ingest_latency_seconds = 0.0
    row.max_ingest_latency_seconds = 0.0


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
        active = item.sensor in enabled
        listener_up = bool(item.listener_up) and active
        reason = item.listener_reason
        if not active and not reason:
            reason = "not in profile"
        row.profile = payload.profile[:64]
        row.version = payload.version[:32]
        row.enabled = active
        row.listener_up = listener_up
        row.listener_reason = reason[:200] if reason else None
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
            listener_up=listener_up,
            ingested=item.events_ingested,
            dropped=item.events_dropped,
            last_event_at=item.last_event_at,
            max_ingest_latency_seconds=item.max_ingest_latency_seconds,
        )

    if not seen:
        # A disabled/empty profile is still a node report.  Keep one row per
        # known sensor so the node stays visible in fleet telemetry; any sensor
        # still listed as enabled is down with an explicit missing-report reason.
        for name in _SENSOR_TELEMETRY_NAMES:
            row = by_sensor.get(name)
            if row is None:
                row = SensorTelemetry(node_id=node_id, sensor=name)
                db.add(row)
            active = name in enabled
            row.profile = payload.profile[:64]
            row.version = payload.version[:32]
            row.enabled = active
            _reset_activity(row)
            row.listener_reason = (
                _MISSING_REASON if active else "not in profile"
            )
            row.reported_at = now
            metrics.set_sensor_telemetry(
                name,
                listener_up=False,
                ingested=0,
                dropped=0,
                last_event_at=None,
                max_ingest_latency_seconds=0.0,
            )
        removed = [
            row
            for sensor, row in by_sensor.items()
            if sensor not in _SENSOR_TELEMETRY_NAMES
        ]
        for row in removed:
            metrics.set_sensor_telemetry(
                row.sensor,
                listener_up=False,
                ingested=0,
                dropped=0,
                last_event_at=None,
                max_ingest_latency_seconds=0.0,
            )
        removed_ids = [row.id for row in removed]
        if removed_ids:
            await db.execute(
                delete(SensorTelemetry).where(SensorTelemetry.id.in_(removed_ids))
            )
    else:
        missing_enabled = [
            name for name in sorted(enabled) if name not in seen
        ]
        for name in missing_enabled:
            row = by_sensor.get(name)
            if row is None:
                row = SensorTelemetry(node_id=node_id, sensor=name)
                db.add(row)
            row.profile = payload.profile[:64]
            row.version = payload.version[:32]
            row.enabled = True
            _reset_activity(row)
            row.listener_reason = _MISSING_REASON
            row.reported_at = now
            metrics.set_sensor_telemetry(
                name,
                listener_up=False,
                ingested=0,
                dropped=0,
                last_event_at=None,
                max_ingest_latency_seconds=0.0,
            )
        handled = seen | set(missing_enabled)
        removed = [
            row for sensor, row in by_sensor.items() if sensor not in handled
        ]
        for row in removed:
            metrics.set_sensor_telemetry(
                row.sensor,
                listener_up=False,
                ingested=0,
                dropped=0,
                last_event_at=None,
                max_ingest_latency_seconds=0.0,
            )
        removed_ids = [row.id for row in removed]
        if removed_ids:
            await db.execute(
                delete(SensorTelemetry).where(SensorTelemetry.id.in_(removed_ids))
            )
    await db.commit()
    metrics.set_sensor_telemetry_report(now.timestamp())
    return {"status": "ok", "node_id": node_id, "sensors": len(seen)}
