"""Persist native lab sessions as Kraken attack events and outbox rows.

The native runtime keeps captured actions in memory (bounded).  When an admin
stops a run, each TCP session is converted into one ``AttackEvent`` with
``context=lab``: the UI can inspect it, the retention worker prunes it, and the
transactional outbox delivers it to Aegis marked as lab evidence.  Passwords
are never stored by the runtime and therefore never reach this bridge.
"""
from __future__ import annotations

import ipaddress
from collections import OrderedDict
from typing import Any, Iterable

from loguru import logger
from sqlalchemy.ext.asyncio import AsyncSession

from app.schemas.schemas import SensorEventIn
from app.services.attack_service import ingest_sensor_event

_ALLOWED_SENSORS = {"ssh", "http", "telnet", "ftp"}


def _safe_ip(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        return "127.0.0.1"


def _safe_port(value: Any, default: int = 1) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return default
    return port if 1 <= port <= 65535 else default


def _commands(events: Iterable[dict[str, Any]]) -> list[str]:
    commands: list[str] = []
    for event in events:
        action = str(event.get("action") or "")
        if action in ("service_connect", "login_attempt"):
            continue
        detail = str(event.get("detail") or "").strip()
        if not detail:
            continue
        commands.append(f"{action}: {detail}"[:512])
        if len(commands) >= 200:
            break
    return commands


async def persist_lab_events(
    db: AsyncSession,
    events: Iterable[dict[str, Any]],
    *,
    run_id: str | None,
    topology_name: str | None,
) -> dict[str, int]:
    """Ingest each captured lab session; return bounded counters."""
    grouped: "OrderedDict[str, list[dict[str, Any]]]" = OrderedDict()
    for event in events:
        session_id = str(event.get("session_id") or "").strip()
        if not session_id:
            session_id = f"lab-seq-{int(event.get('seq') or 0):08d}"
        session_id = session_id[:64]
        if len(session_id) < 8:
            session_id = f"lab-{session_id}"
        grouped.setdefault(session_id, []).append(event)

    persisted = 0
    skipped = 0
    for session_id, group in grouped.items():
        first = group[0]
        service = str(first.get("service") or "").lower()
        if service not in _ALLOWED_SENSORS:
            skipped += 1
            continue
        username = None
        for item in group:
            if item.get("username"):
                username = str(item["username"])[:128]
        try:
            payload = SensorEventIn(
                sensor_type=service,
                attacker_ip=_safe_ip(first.get("peer_ip")),
                attacker_port=_safe_port(first.get("peer_port"), 1),
                sensor_port=_safe_port(first.get("port"), 1),
                session_id=session_id,
                username=username,
                commands=_commands(group),
                context="lab",
                run_id=(str(run_id)[:64] if run_id else None),
                scenario_id=(str(topology_name)[:64] if topology_name else None),
            )
            await ingest_sensor_event(db, payload)
            persisted += 1
        except Exception as exc:
            try:
                await db.rollback()
            except Exception:
                pass
            skipped += 1
            logger.warning(
                "Lab session {} could not be persisted: {}",
                session_id, type(exc).__name__,
            )
    return {"sessions": len(grouped), "persisted": persisted, "skipped": skipped}
