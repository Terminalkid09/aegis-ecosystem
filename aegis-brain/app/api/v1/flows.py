"""Read API for NETWORK_FLOW records (WS-R producer + WS-NF collector).

No write path here: flows arrive through telemetry ingest and the
collector sink, both of which persist into flow_records.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.deps import get_current_user
from app.database.connection import get_db
from app.database.models import FlowRecord

router = APIRouter(tags=["Flows"])


def _flow_out(row: FlowRecord) -> dict:
    return {
        "id": row.id,
        "agent_id": row.agent_id,
        "exporter": row.exporter,
        "flow_id": row.flow_id,
        "timestamp": row.timestamp.isoformat() if row.timestamp else None,
        "src_ip": row.src_ip, "src_port": row.src_port,
        "dst_ip": row.dst_ip, "dst_port": row.dst_port,
        "flow_proto": row.flow_proto, "direction": row.direction,
        "flow_state": row.flow_state,
        "flow_bytes": row.flow_bytes, "flow_packets": row.flow_packets,
        "owner_process": row.owner_process, "dns_qname": row.dns_qname,
        "flow_sensor": row.flow_sensor, "flow_truncated": row.flow_truncated,
    }


@router.get("")
async def list_flows(
    hours: int = Query(24, ge=1, le=720),
    limit: int = Query(200, ge=1, le=500),
    src_ip: Optional[str] = Query(None, max_length=45),
    dst_ip: Optional[str] = Query(None, max_length=45),
    exporter: Optional[str] = Query(None, max_length=255),
    flow_sensor: Optional[str] = Query(None, max_length=64),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    # Same clamp discipline as the timeline: a deep query costs at most
    # one bounded window (see docs/OPERATIONS.md retention/limits).
    limit = max(1, min(int(limit), 500))
    since = datetime.now(timezone.utc) - timedelta(hours=max(1, min(int(hours), 720)))
    stmt = select(FlowRecord).where(FlowRecord.timestamp >= since)
    if src_ip:
        stmt = stmt.where(FlowRecord.src_ip == src_ip)
    if dst_ip:
        stmt = stmt.where(FlowRecord.dst_ip == dst_ip)
    if exporter:
        stmt = stmt.where(FlowRecord.exporter == exporter)
    if flow_sensor:
        stmt = stmt.where(FlowRecord.flow_sensor == flow_sensor)
    stmt = stmt.order_by(FlowRecord.timestamp.desc()).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return {"count": len(rows), "flows": [_flow_out(r) for r in rows]}
