"""Audit trail for Kraken actions and privilege changes (K1).

Every sensitive mutation writes one ``AuditLog`` row in the same transaction
as the change.  Detail dictionaries are redacted and size-bounded so a token,
password or captured secret never reaches the audit table or the log.
"""
from __future__ import annotations

from typing import Any

from loguru import logger
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import AuditLog

_SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "token",
    "secret",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "sensor_key",
    "private_key",
    "ntlm",
)

_MAX_TEXT = 512
_MAX_ITEMS = 50
_MAX_DEPTH = 4


def _is_sensitive(key: Any) -> bool:
    lowered = str(key).lower()
    return any(part in lowered for part in _SENSITIVE_KEY_PARTS)


def redact_detail(value: Any, depth: int = 0) -> Any:
    """Return a JSON-safe, redacted, size-bounded copy of ``value``."""
    if depth > _MAX_DEPTH:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:_MAX_TEXT]
    if isinstance(value, dict):
        result = {}
        for key, item in list(value.items())[:_MAX_ITEMS]:
            name = str(key)[:64]
            result[name] = "[redacted]" if _is_sensitive(key) else redact_detail(item, depth + 1)
        return result
    if isinstance(value, (list, tuple, set)):
        return [redact_detail(item, depth + 1) for item in list(value)[:_MAX_ITEMS]]
    return str(value)[:_MAX_TEXT]


async def record_audit(
    db: AsyncSession,
    *,
    actor: str,
    actor_role: str,
    action: str,
    target_type: str = "",
    target_id: str = "",
    outcome: str = "success",
    detail: dict | None = None,
) -> AuditLog:
    """Add an audit row to ``db``; the caller commits it with its change."""
    entry = AuditLog(
        actor=(actor or "system")[:64],
        actor_role=(actor_role or "system")[:16],
        action=action[:64],
        target_type=(target_type or "")[:32],
        target_id=(target_id or "")[:128],
        outcome=(outcome or "success")[:16],
        detail=redact_detail(detail or {}),
    )
    db.add(entry)
    logger.info(
        "audit action={} actor={} target={} outcome={}",
        entry.action,
        entry.actor,
        entry.target_id,
        entry.outcome,
    )
    return entry
