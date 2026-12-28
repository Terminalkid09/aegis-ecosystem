"""Agent last-event presence and C5 capability sanitisation.

``last_event_at``/``last_event_type`` are kept per agent in Redis with one
atomic Lua compare-and-set: ingest never locks the Agent row on every event,
and out-of-order or replayed events cannot move the pointer backwards. When
Redis is unavailable, read falls back to the newest persisted Telemetry
sample for that agent (with ``last_event_type`` unknown) instead of failing
the fleet endpoint.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

import redis.asyncio as redis
from sqlalchemy import func, select

from app.core.logging import get_logger
from app.core.redis_utils import get_redis_url
from app.database.models import Telemetry

logger = get_logger(__name__)

# Contract C5: closed set of sensor modes on the agent heartbeat payload.
SENSOR_MODES = frozenset({"ebpf", "fallback", "etw", "none"})
CAPABILITIES_MAX_BYTES = 8192
LAST_EVENT_KEY_PREFIX = "aegis:agent_last_event:"
_TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%f+00:00"

_LAST_EVENT_SET_LUA = """
local current = redis.call('HGET', KEYS[1], 'at')
if (not current) or (ARGV[1] >= current) then
  redis.call('HSET', KEYS[1], 'at', ARGV[1], 'type', ARGV[2])
  return 1
end
return 0
"""

_client: Optional[redis.Redis] = None


def _get_redis_client() -> redis.Redis:
    global _client
    if _client is None:
        # Bounded timeouts: a stalled Redis must not block ingest or /agents
        # reads indefinitely; on failure callers use the DB fallback.
        _client = redis.from_url(
            get_redis_url(), decode_responses=True,
            socket_connect_timeout=2.0, socket_timeout=2.0,
        )
    return _client


def _last_event_key(agent_id: Any) -> str:
    return f"{LAST_EVENT_KEY_PREFIX}{agent_id}"


def _format_ts(value: Any) -> Optional[str]:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    value = value.astimezone(timezone.utc)
    return value.strftime(_TS_FORMAT)


def _parse_ts(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def normalize_capabilities(
    value: Any, *, sensor_mode: Any = None
) -> Optional[Any]:
    """Bound capabilities and enforce the C5 ``sensor_mode`` closed set.

    Invalid sensor modes are dropped, never stored as a healthy mode. A valid
    top-level heartbeat ``sensor_mode`` is used when capabilities do not carry
    one. Oversize payloads become the same truncation marker used by
    telemetry bounding.
    """
    if not isinstance(value, (dict, list)):
        return None
    if isinstance(value, dict):
        caps: Any = dict(value)
        raw_mode = caps.get("sensor_mode")
        if raw_mode is not None:
            normalized = raw_mode.strip().lower() if isinstance(raw_mode, str) else ""
            if normalized in SENSOR_MODES:
                caps["sensor_mode"] = normalized
            else:
                caps.pop("sensor_mode", None)
        if "sensor_mode" not in caps and isinstance(sensor_mode, str):
            normalized = sensor_mode.strip().lower()
            if normalized in SENSOR_MODES:
                caps["sensor_mode"] = normalized
        from app.services.detection_profile import normalize_capability_profile
        caps = normalize_capability_profile(caps)
    else:
        caps = list(value)
    try:
        raw = json.dumps(caps, default=str)
    except Exception:
        return None
    if len(raw.encode("utf-8")) > CAPABILITIES_MAX_BYTES:
        return {"truncated": True, "note": f"oversize>{CAPABILITIES_MAX_BYTES}B"}
    return caps


async def record_agent_last_event(
    agent_id: Any, event_type: Any, timestamp: Any
) -> bool:
    """Advance the per-agent last accepted event pointer (best effort)."""
    at = _format_ts(timestamp)
    etype = str(event_type or "").strip()[:100]
    if not at or not etype or not agent_id:
        return False
    try:
        client = _get_redis_client()
        await client.eval(
            _LAST_EVENT_SET_LUA, 1, _last_event_key(agent_id), at, etype
        )
        return True
    except Exception as exc:
        logger.debug("last_event pointer update skipped for %s: %s", agent_id, exc)
        return False


async def _fallback_last_events(
    db: Any, agent_ids: list[str], out: dict[str, tuple[Optional[datetime], Optional[str]]]
) -> None:
    if db is None:
        return
    import uuid

    wanted: list[tuple[str, uuid.UUID]] = []
    for raw_id in agent_ids:
        if out.get(raw_id, (None, None))[0] is not None:
            continue
        try:
            wanted.append((raw_id, uuid.UUID(str(raw_id))))
        except (ValueError, TypeError, AttributeError):
            continue
    if not wanted:
        return
    try:
        rows = (await db.execute(
            select(Telemetry.device_id, func.max(Telemetry.timestamp))
            .where(Telemetry.device_id.in_([item[1] for item in wanted]))
            .group_by(Telemetry.device_id)
        )).all()
        by_uuid = {str(row[0]): row[1] for row in rows}
    except Exception as exc:
        logger.debug("last_event DB fallback failed: %s", exc)
        return
    for raw_id, uid in wanted:
        ts = _parse_ts(by_uuid.get(str(uid)))
        if ts is not None:
            out[raw_id] = (ts, None)


async def get_agent_last_events(
    agent_ids: Iterable[Any], db: Any = None
) -> dict[str, tuple[Optional[datetime], Optional[str]]]:
    """Return ``{agent_id: (last_event_at, last_event_type)}`` for agents.

    Missing keys and a Redis outage use the persisted Telemetry timestamp as a
    fallback; the event type is then ``None`` because it was not recorded.
    """
    ids = [str(item) for item in agent_ids if item is not None]
    out: dict[str, tuple[Optional[datetime], Optional[str]]] = {
        raw_id: (None, None) for raw_id in ids
    }
    if not ids:
        return out
    try:
        client = _get_redis_client()
        pipe = client.pipeline()
        for raw_id in ids:
            pipe.hgetall(_last_event_key(raw_id))
        rows = await pipe.execute()
        for raw_id, row in zip(ids, rows):
            if not isinstance(row, dict):
                continue
            ts = _parse_ts(row.get("at"))
            if ts is not None:
                out[raw_id] = (ts, row.get("type") or None)
    except Exception as exc:
        logger.debug("last_event Redis read failed: %s", exc)
    await _fallback_last_events(db, ids, out)
    return out
