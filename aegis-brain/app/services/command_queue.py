"""Agente command queue: bounded, atomic enqueue and at-least-once delivery.

The queue stores an envelope (`id`, `command`, `attempts`). A poll atomically
moves the envelope to a per-agent processing list and returns a flattened
command with `delivery_id`. The agent acknowledges that id after execution.
If it crashes before the ack, the processing entry is requeued after the
visibility timeout; after `COMMAND_MAX_DELIVERIES` it goes to a DLQ instead of
looping forever. This is at-least-once, not exactly-once: duplicate execution is
possible and callers must keep actions idempotent where possible.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List

from app.core.config import settings

_ENQUEUE_LUA = """
local limit = tonumber(ARGV[1])
local depth = redis.call('LLEN', KEYS[1])
if depth >= limit then
  return {0, depth}
end
redis.call('RPUSH', KEYS[1], ARGV[2])
return {1, depth + 1}
"""

_REAP_LUA = """
local now = tonumber(ARGV[1])
local visibility = tonumber(ARGV[2])
local max_deliveries = tonumber(ARGV[3])
local items = redis.call('LRANGE', KEYS[1], 0, -1)
local moved = 0
local dead_max = 0
local corrupt = 0
local dead_items = {}
for _, raw in ipairs(items) do
  local ok, item = pcall(cjson.decode, raw)
  if not ok or type(item) ~= 'table' or (item.command == nil and item.id == nil) then
    redis.call('LREM', KEYS[1], 1, raw)
    redis.call('RPUSH', KEYS[3], raw)
    table.insert(dead_items, raw)
    moved = moved + 1
    corrupt = corrupt + 1
  else
    local claimed = tonumber(item.claimed_at or 0)
    if now - claimed > visibility then
      redis.call('LREM', KEYS[1], 1, raw)
      moved = moved + 1
      if (tonumber(item.attempts) or 0) >= max_deliveries then
        redis.call('RPUSH', KEYS[3], raw)
        table.insert(dead_items, raw)
        dead_max = dead_max + 1
      else
        redis.call('RPUSH', KEYS[2], raw)
      end
    end
  end
end
return {#items, moved, dead_max, corrupt, dead_items}
"""

_POP_LUA = """
local limit = tonumber(ARGV[2])
local max_deliveries = tonumber(ARGV[3])
local now = tonumber(ARGV[1])
local out = {}
local dead_max = 0
local corrupt = 0
local dead_items = {}
for i = 1, limit do
  local raw = redis.call('LPOP', KEYS[1])
  if not raw then break end
  local ok, item = pcall(cjson.decode, raw)
  local valid = ok and type(item) == 'table'
  local is_envelope = false
  local is_legacy = false
  if valid then
    local command = item.command
    if type(command) == 'table' and type(command.command) == 'string' and command.command ~= '' then
      is_envelope = true
    elseif type(command) == 'string' and command ~= '' then
      is_legacy = true
    end
  end
  if not valid or (not is_envelope and not is_legacy) then
    redis.call('RPUSH', KEYS[3], raw)
    table.insert(dead_items, raw)
    corrupt = corrupt + 1
  else
    local attempts = (tonumber(item.attempts) or 0) + 1
    if attempts > max_deliveries then
      redis.call('RPUSH', KEYS[3], raw)
      table.insert(dead_items, raw)
      dead_max = dead_max + 1
    else
      item.attempts = attempts
      item.claimed_at = now
      local encoded = cjson.encode(item)
      redis.call('RPUSH', KEYS[2], encoded)
      table.insert(out, encoded)
    end
  end
end
return {out, dead_max, corrupt, dead_items}
"""

_ACK_LUA = """
local delivery_id = ARGV[1]
local command_name = ARGV[2]
for _, raw in ipairs(redis.call('LRANGE', KEYS[1], 0, -1)) do
  local ok, item = pcall(cjson.decode, raw)
  if not ok or type(item) ~= 'table' or (item.command == nil and item.id == nil) then
    redis.call('LREM', KEYS[1], 1, raw)
    redis.call('RPUSH', KEYS[2], raw)
  else
    local matches = false
    local command = item.command
    if delivery_id ~= '' then
      matches = item.id == delivery_id
    elseif command_name ~= '' then
      if type(command) == 'table' then
        matches = command.command == command_name
      elseif type(command) == 'string' then
        matches = command == command_name
      end
    end
    if matches then
      redis.call('LREM', KEYS[1], 1, raw)
      return 1
    end
  end
end
return 0
"""


class CommandQueueFull(RuntimeError):
    """The agent queue is at its cap: no command was silently discarded."""

    def __init__(self, agent_id: Any, command: Dict[str, Any], depth: int, limit: int):
        self.agent_id = str(agent_id)
        self.command_name = str(command.get("command") or "unknown")
        self.depth = int(depth)
        self.limit = int(limit)
        super().__init__(
            f"command queue full for agent {self.agent_id} "
            f"({self.depth}/{self.limit}): {self.command_name}"
        )


def command_queue_name(agent_id: Any) -> str:
    return f"aegis:commands:{agent_id}"


def processing_queue_name(agent_id: Any) -> str:
    return f"aegis:commands:{agent_id}:processing"


def dead_letter_queue_name(agent_id: Any) -> str:
    return f"aegis:commands:{agent_id}:dlq"


def reconciliation_queue_name(agent_id: Any) -> str:
    return f"aegis:commands:{agent_id}:dlq:reconcile"


def _envelope(command: Dict[str, Any], delivery_id: str | None = None) -> str:
    return json.dumps({
        "id": delivery_id or uuid.uuid4().hex,
        "command": command,
        "attempts": 0,
        "created_at": int(time.time()),
    }, separators=(",", ":"))


def _flatten(raw: str) -> Dict[str, Any] | None:
    try:
        item = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if not isinstance(item, dict):
        return None
    command = item.get("command")
    if isinstance(command, dict):
        out = dict(command)
        out["delivery_id"] = item.get("id")
        out["delivery_attempt"] = int(item.get("attempts") or 0)
        return out
    # A legacy payload written before the envelope format.
    if isinstance(item, dict):
        return item
    return None


async def enqueue_command(
    client,
    agent_id: Any,
    command: Dict[str, Any],
    *,
    max_length: int | None = None,
    delivery_id: str | None = None,
) -> Dict[str, Any]:
    """Accoda un comando e ritorna l'esito (forma stabile `{queued, depth, limit}`).

    `delivery_id` permette al chiamante di conoscere in anticipo l'id che
    l'agente ricevera' nel claim e lo usera' nell'ACK, cosi' la remediation
    puo' essere correlata senza ambiguita'. Il valore e' opzionale: i
    chiamanti esistenti non cambiano comportamento.
    """
    limit = max(1, int(max_length or settings.COMMAND_QUEUE_MAX))
    queue = command_queue_name(agent_id)
    result = await client.eval(_ENQUEUE_LUA, 1, queue, limit, _envelope(command, delivery_id))
    queued, depth = int(result[0]), int(result[1])
    if not queued:
        try:
            from app.core.metrics import inc
            inc("aegis_commands_dropped_total", 1, 'reason="queue_full"')
        except Exception:
            pass
        return {"queued": False, "reason": "queue_full", "depth": depth, "limit": limit}
    return {"queued": True, "depth": depth, "limit": limit}


DELIVERY_REMEDIATION_TTL_S = 7 * 24 * 3600


def delivery_remediation_key(delivery_id: Any) -> str:
    return f"aegis:commands:delivery:{delivery_id}"


async def bind_delivery_remediation(
    client,
    delivery_id: Any,
    *,
    remediation_id: Any,
    alert_id: Any = None,
    agent_id: Any = None,
    ttl: int | None = None,
) -> bool:
    """Associa un delivery_id alla remediation che lo ha generato.

    La mappa vive in Redis con TTL (nessuna migrazione DB): l'ACK agente con
    `delivery_id` trova la riga esatta anche con piu' comandi sullo stesso
    alert (es. catena eradicate). Su errore si ritorna False e l'ACK ricade
    sulla ricerca per alert+agente.
    """
    if not delivery_id or remediation_id is None:
        return False
    payload = json.dumps({
        "remediation_id": int(remediation_id),
        "alert_id": int(alert_id) if alert_id is not None else None,
        "agent_id": str(agent_id) if agent_id is not None else None,
    }, separators=(",", ":"))
    try:
        await client.set(
            delivery_remediation_key(delivery_id), payload,
            ex=int(ttl or DELIVERY_REMEDIATION_TTL_S),
        )
        return True
    except Exception:
        return False


async def lookup_delivery_remediation(client, delivery_id: Any) -> Dict[str, Any] | None:
    if not delivery_id:
        return None
    try:
        raw = await client.get(delivery_remediation_key(delivery_id))
        if not raw:
            return None
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _delivery_id_from_raw(raw: Any) -> str | None:
    """Extract the delivery id from a queue envelope; corrupt/legacy rows have none."""
    try:
        item = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if not isinstance(item, dict):
        return None
    value = item.get("id")
    if isinstance(value, str) and value:
        return value
    return None


def _inc_dlq_metric(reason: str, amount: int = 1) -> None:
    if amount <= 0:
        return
    try:
        from app.core.metrics import inc
        inc("aegis_commands_dlq_total", amount, f'reason="{reason}"')
    except Exception:
        pass


def _summarize_dead(items: List[Any], *, dead_max: int, corrupt: int) -> Dict[str, Any]:
    dead_items = [str(raw) for raw in (items or []) if raw is not None]
    delivery_ids: List[str] = []
    for raw in dead_items:
        delivery_id = _delivery_id_from_raw(raw)
        if delivery_id and delivery_id not in delivery_ids:
            delivery_ids.append(delivery_id)
    _inc_dlq_metric("max_deliveries", dead_max)
    _inc_dlq_metric("corrupt", corrupt)
    return {
        "dead_lettered": dead_max + corrupt,
        "dead_max_deliveries": dead_max,
        "corrupt": corrupt,
        "dead_items": dead_items,
        "delivery_ids": delivery_ids,
    }


async def push_reconciliation_ids(client, agent_id: Any, delivery_ids: List[str]) -> None:
    ids = [str(value) for value in (delivery_ids or []) if value]
    if not ids:
        return
    try:
        await client.rpush(reconciliation_queue_name(agent_id), *ids)
        await client.ltrim(reconciliation_queue_name(agent_id), -1000, -1)
    except Exception:
        pass


async def list_pending_reconciliation_ids(client, agent_id: Any) -> List[str]:
    try:
        raw = await client.lrange(reconciliation_queue_name(agent_id), 0, -1)
    except Exception:
        return []
    out: List[str] = []
    for value in raw or []:
        value = str(value)
        if value and value not in out:
            out.append(value)
    return out


async def remove_pending_reconciliation_ids(
    client, agent_id: Any, delivery_ids: List[str]
) -> None:
    try:
        for delivery_id in delivery_ids or []:
            if delivery_id:
                await client.lrem(reconciliation_queue_name(agent_id), 0, str(delivery_id))
    except Exception:
        pass


async def reap_expired_commands_detail(
    client,
    agent_id: Any,
    *,
    visibility: int | None = None,
    max_deliveries: int | None = None,
) -> Dict[str, Any]:
    """Move expired processing entries back to the queue/DLQ and quarantine corrupt rows."""
    visibility = max(1, int(visibility or settings.COMMAND_VISIBILITY_TIMEOUT_S))
    max_deliveries = max(1, int(max_deliveries or settings.COMMAND_MAX_DELIVERIES))
    try:
        result = await client.eval(
            _REAP_LUA, 3,
            processing_queue_name(agent_id),
            command_queue_name(agent_id),
            dead_letter_queue_name(agent_id),
            int(time.time()), visibility, max_deliveries,
        )
    except Exception:
        return {
            "scanned": 0, "moved": 0, "dead_lettered": 0,
            "dead_max_deliveries": 0, "corrupt": 0,
            "dead_items": [], "delivery_ids": [],
        }
    result = list(result or [])
    scanned = int(result[0] or 0) if len(result) > 0 else 0
    moved = int(result[1] or 0) if len(result) > 1 else 0
    dead_max = int(result[2] or 0) if len(result) > 2 else 0
    corrupt = int(result[3] or 0) if len(result) > 3 else 0
    dead_items = result[4] if len(result) > 4 else []
    summary = _summarize_dead(
        dead_items if isinstance(dead_items, list) else [],
        dead_max=dead_max, corrupt=corrupt,
    )
    return {"scanned": scanned, "moved": moved, **summary}


async def reap_expired_commands(
    client,
    agent_id: Any,
    *,
    visibility: int | None = None,
    max_deliveries: int | None = None,
) -> int:
    """Move processing entries older than the lease back to the queue/DLQ."""
    detail = await reap_expired_commands_detail(
        client, agent_id, visibility=visibility, max_deliveries=max_deliveries,
    )
    return int(detail.get("moved") or 0)


async def pop_commands_detail(
    client,
    agent_id: Any,
    limit: int = 50,
    *,
    visibility: int | None = None,
    max_deliveries: int | None = None,
) -> Dict[str, Any]:
    """Claim commands and report corrupt/dead-lettered entries for reconciliation."""
    reap = await reap_expired_commands_detail(
        client, agent_id, visibility=visibility, max_deliveries=max_deliveries
    )
    visibility = max(1, int(visibility or settings.COMMAND_VISIBILITY_TIMEOUT_S))
    max_deliveries = max(1, int(max_deliveries or settings.COMMAND_MAX_DELIVERIES))
    raw = await client.eval(
        _POP_LUA, 3,
        command_queue_name(agent_id),
        processing_queue_name(agent_id),
        dead_letter_queue_name(agent_id),
        int(time.time()), max(1, int(limit)), max_deliveries,
    )
    result = list(raw or [])
    encoded_items = result[0] if len(result) > 0 and isinstance(result[0], list) else []
    dead_max = int(result[1] or 0) if len(result) > 1 else 0
    corrupt = int(result[2] or 0) if len(result) > 2 else 0
    dead_items = result[3] if len(result) > 3 and isinstance(result[3], list) else []
    summary = _summarize_dead(dead_items, dead_max=dead_max, corrupt=corrupt)
    out: List[Dict[str, Any]] = []
    for item in encoded_items or []:
        command = _flatten(item)
        if command:
            out.append(command)
    delivery_ids = list(reap.get("delivery_ids") or [])
    for delivery_id in summary["delivery_ids"]:
        if delivery_id not in delivery_ids:
            delivery_ids.append(delivery_id)
    return {
        "commands": out,
        "reaped": int(reap.get("moved") or 0),
        "dead_lettered": int(reap.get("dead_lettered") or 0) + summary["dead_lettered"],
        "dead_max_deliveries": (
            int(reap.get("dead_max_deliveries") or 0) + summary["dead_max_deliveries"]
        ),
        "corrupt": int(reap.get("corrupt") or 0) + summary["corrupt"],
        "dead_items": list(reap.get("dead_items") or []) + summary["dead_items"],
        "delivery_ids": delivery_ids,
    }


async def pop_commands(
    client,
    agent_id: Any,
    limit: int = 50,
    *,
    visibility: int | None = None,
    max_deliveries: int | None = None,
) -> List[Dict[str, Any]]:
    """Atomically claim up to `limit` commands for an agent."""
    detail = await pop_commands_detail(
        client, agent_id, limit,
        visibility=visibility, max_deliveries=max_deliveries,
    )
    return list(detail.get("commands") or [])

async def ack_command(
    client,
    agent_id: Any,
    *,
    delivery_id: str | None = None,
    command_name: str | None = None,
) -> bool:
    """Remove a delivered command from processing. Idempotent on retries."""
    if not delivery_id and not command_name:
        return False
    try:
        result = await client.eval(
            _ACK_LUA, 2,
            processing_queue_name(agent_id),
            dead_letter_queue_name(agent_id),
            delivery_id or "", command_name or "",
        )
        return int(result or 0) > 0
    except Exception:
        return False
