"""Bounded read-only Time Machine window for Aegis Brain.

Time Machine does not mutate or roll back product state. It reconstructs what
Brain recorded in a closed window ``[at - minutes, at]`` from existing
timestamped tables (no schema migration) and never returns a record
timestamped after ``at``:

* unified timeline items (SIEM, deception, alerts, incidents, telemetry);
* flow metadata from ``flow_records``;
* aggregate totals, severity counts and host list for the window.

Alert/incident records expose only their current row state (for example
``is_resolved``), which may have changed after ``at``; the response says so
explicitly so the UI does not present it as a historical snapshot. This is a
replay of timestamped telemetry, not a point-in-time database backup.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import Alert, FlowRecord, Incident, SiemEvent, Telemetry
from app.services.timeline import (
    SOURCE_NAMES,
    _as_utc,
    _iso,
    _normalise_sources,
    query_timeline,
)

DEFAULT_WINDOW_MINUTES = 30
MAX_WINDOW_MINUTES = 1440
MAX_LIMIT = 500
FLOW_LIMIT = 50
FUTURE_SKEW = timedelta(minutes=5)


def normalize_at(value: Optional[datetime], *, now: Optional[datetime] = None) -> datetime:
    """Return an aware UTC timestamp and reject points in the future."""
    current = _as_utc(now) if now is not None else datetime.now(timezone.utc)
    moment = _as_utc(value) if value is not None else current
    if moment > current + FUTURE_SKEW:
        raise ValueError("at must not be in the future")
    return moment


def normalize_minutes(value: Optional[int]) -> int:
    try:
        minutes = int(value if value is not None else DEFAULT_WINDOW_MINUTES)
    except (TypeError, ValueError):
        return DEFAULT_WINDOW_MINUTES
    return max(1, min(minutes, MAX_WINDOW_MINUTES))


def normalize_limit(value: Optional[int]) -> int:
    try:
        limit = int(value if value is not None else 200)
    except (TypeError, ValueError):
        return 200
    return max(1, min(limit, MAX_LIMIT))


async def _count(db: AsyncSession, stmt) -> int:
    return int(await db.scalar(stmt) or 0)


def _flow_payload(row: FlowRecord) -> Dict[str, Any]:
    return {
        "id": row.id,
        "time": _iso(row.timestamp),
        "agent_id": row.agent_id,
        "src_ip": row.src_ip,
        "src_port": row.src_port,
        "dst_ip": row.dst_ip,
        "dst_port": row.dst_port,
        "protocol": row.flow_proto,
        "direction": row.direction,
        "state": row.flow_state,
        "bytes": row.flow_bytes,
        "packets": row.flow_packets,
        "owner_process": row.owner_process,
        "dns_qname": row.dns_qname,
        "sensor": row.flow_sensor,
    }


def _severity_counts(items: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in items:
        severity = str(item.get("severity") or "INFO").upper()
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def _host_counts(items: Iterable[Dict[str, Any]]) -> list[Dict[str, Any]]:
    counts: Dict[str, int] = {}
    for item in items:
        host = item.get("host")
        if host:
            counts[str(host)] = counts.get(str(host), 0) + 1
    return [
        {"host": host, "events": count}
        for host, count in sorted(counts.items(), key=lambda entry: (-entry[1], entry[0]))[:10]
    ]


async def build_time_machine(
    db: AsyncSession,
    *,
    at: Optional[datetime] = None,
    minutes: Optional[int] = DEFAULT_WINDOW_MINUTES,
    limit: Optional[int] = 200,
    sources: Optional[str | Iterable[str]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    current = _as_utc(now) if now is not None else datetime.now(timezone.utc)
    moment = normalize_at(at, now=current)
    window_minutes = normalize_minutes(minutes)
    bounded_limit = normalize_limit(limit)
    since = moment - timedelta(minutes=window_minutes)

    timeline = await query_timeline(
        db,
        hours=1,
        limit=bounded_limit,
        sources=sources,
        now=moment,
        since=since,
        until=moment,
    )

    flow_rows = (await db.execute(
        select(FlowRecord)
        .where(FlowRecord.timestamp >= since, FlowRecord.timestamp <= moment)
        .order_by(FlowRecord.timestamp.desc())
        .limit(min(FLOW_LIMIT, bounded_limit))
    )).scalars().all()
    flows = [_flow_payload(row) for row in flow_rows]

    totals = {
        "events": await _count(db, select(func.count(SiemEvent.id)).where(
            SiemEvent.time >= since, SiemEvent.time <= moment,
            SiemEvent.source_type != "kraken",
        )),
        "kraken_events": await _count(db, select(func.count(SiemEvent.id)).where(
            SiemEvent.time >= since, SiemEvent.time <= moment,
            SiemEvent.source_type == "kraken",
        )),
        "alerts": await _count(db, select(func.count(Alert.id)).where(
            Alert.timestamp >= since, Alert.timestamp <= moment,
        )),
        "incidents": await _count(db, select(func.count(Incident.id)).where(
            Incident.updated_at >= since, Incident.updated_at <= moment,
        )),
        "telemetry": await _count(db, select(func.count(Telemetry.id)).where(
            Telemetry.timestamp >= since, Telemetry.timestamp <= moment,
        )),
        "flows": await _count(db, select(func.count(FlowRecord.id)).where(
            FlowRecord.timestamp >= since, FlowRecord.timestamp <= moment,
        )),
    }
    totals["total"] = sum(totals.values())

    items = timeline.get("items") or []
    selected_sources = _normalise_sources(sources)
    return {
        "at": _iso(moment),
        "window_start": _iso(since),
        "window_end": _iso(moment),
        "window_minutes": window_minutes,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "note": (
            "Closed replay window ending at 'at'. Records after 'at' are excluded. "
            "Current row fields such as alert.is_resolved reflect the live database row, "
            "not a historical snapshot at 'at'."
        ),
        "sources": list(SOURCE_NAMES),
        "selected_sources": selected_sources,
        "counts": timeline.get("counts") or {},
        "totals": totals,
        "severity_counts": _severity_counts(items),
        "hosts": _host_counts(items),
        "items": items,
        "flows": flows,
        "flow_count": len(flows),
        "limit": bounded_limit,
    }
