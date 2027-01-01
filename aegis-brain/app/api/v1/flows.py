"""Read API for NETWORK_FLOW records (WS-R producer + WS-NF collector).

No write path here: flows arrive through telemetry ingest and the
collector sink, both of which persist into flow_records.
"""
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.deps import get_current_user
from app.database.connection import get_db
from app.database.models import Agent, FlowRecord

router = APIRouter(tags=["Flows"])

# PostgreSQL OFFSET is a BIGINT: larger values abort the asyncpg bind with an
# unhandled overflow instead of a client validation error.
MAX_FLOW_OFFSET = 2**63 - 1
# Filter values are bound SQL parameters: NUL/control bytes make PostgreSQL
# reject the statement (500), so they are refused at the API boundary.
FILTER_PATTERN = r"^[^\x00-\x1f\x7f]*$"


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
    offset: int = Query(0, ge=0, le=MAX_FLOW_OFFSET),
    src_ip: Optional[str] = Query(None, max_length=45, pattern=FILTER_PATTERN),
    dst_ip: Optional[str] = Query(None, max_length=45, pattern=FILTER_PATTERN),
    exporter: Optional[str] = Query(None, max_length=255, pattern=FILTER_PATTERN),
    flow_sensor: Optional[str] = Query(None, max_length=64, pattern=FILTER_PATTERN),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    # Same clamp discipline as the timeline: a deep query costs at most
    # one bounded window (see docs/OPERATIONS.md retention/limits).
    limit = max(1, min(int(limit), 500))
    since = datetime.now(timezone.utc) - timedelta(hours=max(1, min(int(hours), 720)))
    conditions = [FlowRecord.timestamp >= since]
    if src_ip:
        conditions.append(FlowRecord.src_ip == src_ip)
    if dst_ip:
        conditions.append(FlowRecord.dst_ip == dst_ip)
    if exporter:
        conditions.append(FlowRecord.exporter == exporter)
    if flow_sensor:
        conditions.append(FlowRecord.flow_sensor == flow_sensor)
    total = int((await db.execute(
        select(func.count(FlowRecord.id)).where(*conditions)
    )).scalar_one())
    stmt = (
        select(FlowRecord)
        .where(*conditions)
        .order_by(FlowRecord.timestamp.desc(), FlowRecord.id.desc())
        .offset(offset)
        .limit(limit)
    )
    rows = (await db.execute(stmt)).scalars().all()
    # Map agent UUIDs to enrolled hostnames so operators see recognizable endpoints.
    agent_uuids = []
    for row in rows:
        try:
            agent_uuids.append(uuid.UUID(str(row.agent_id)))
        except (ValueError, AttributeError):
            continue
    hostnames: dict = {}
    if agent_uuids:
        res = await db.execute(
            select(Agent.agent_id, Agent.hostname).where(Agent.agent_id.in_(agent_uuids))
        )
        hostnames = {str(aid): hostname for aid, hostname in res.all()}
    flows = []
    for row in rows:
        item = _flow_out(row)
        item["agent_hostname"] = hostnames.get(str(row.agent_id))
        flows.append(item)
    return {"count": len(flows), "total": total, "offset": offset, "limit": limit, "flows": flows}
