"""Log-source health, per-source SLO evaluation and snapshot history for SOC.

The health report combines the ``LogSource`` registry with recent ``SiemEvent``
counts. It never mutates sources or events and never creates alerts. SLO
configuration and explicit snapshots are separate audited mutations.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import (
    LogSource,
    SiemEvent,
    SocIngestHealthSnapshot,
    SocIngestSlo,
)

DEFAULT_STALE_AFTER_SECONDS = 3600
MIN_STALE_AFTER_SECONDS = 60
MAX_STALE_AFTER_SECONDS = 7 * 24 * 3600
DEFAULT_LOOKBACK_SECONDS = 24 * 3600
MIN_LOOKBACK_SECONDS = 60
MAX_LOOKBACK_SECONDS = 7 * 24 * 3600
MAX_SOURCES = 500
MIN_SLO_MIN_RECENT_EVENTS = 0
MAX_SLO_MIN_RECENT_EVENTS = 1_000_000
MAX_HISTORY_HOURS = 168
MAX_HISTORY_LIMIT = 1000
DROPPED_SEMANTICS = "rejected_invalid_lines_not_stored"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    return _as_utc(value).isoformat()


def _validate_bounds(stale_after_seconds: int, lookback_seconds: int) -> None:
    if not MIN_STALE_AFTER_SECONDS <= stale_after_seconds <= MAX_STALE_AFTER_SECONDS:
        raise ValueError(
            f"stale_after_seconds must be between {MIN_STALE_AFTER_SECONDS} "
            f"and {MAX_STALE_AFTER_SECONDS}"
        )
    if not MIN_LOOKBACK_SECONDS <= lookback_seconds <= MAX_LOOKBACK_SECONDS:
        raise ValueError(
            f"lookback_seconds must be between {MIN_LOOKBACK_SECONDS} "
            f"and {MAX_LOOKBACK_SECONDS}"
        )


def _source_state(
    source: LogSource, *, age_seconds: Optional[int], stale_after_seconds: int,
) -> str:
    if not source.enabled:
        return "disabled"
    if source.last_error:
        return "degraded"
    if source.last_event_at is None:
        return "no_data"
    if age_seconds is not None and age_seconds > stale_after_seconds:
        return "stale"
    return "healthy"


def validate_slo_payload(
    *, enabled: Any, stale_after_seconds: Any, min_recent_events: Any,
    max_invalid_ratio: Any,
) -> Dict[str, Any]:
    if not isinstance(enabled, bool):
        raise ValueError("enabled must be a boolean")
    stale: Optional[int] = None
    if stale_after_seconds is not None:
        if isinstance(stale_after_seconds, bool):
            raise ValueError("stale_after_seconds must be an integer")
        try:
            stale = int(stale_after_seconds)
        except (TypeError, ValueError) as exc:
            raise ValueError("stale_after_seconds must be an integer") from exc
        if not MIN_STALE_AFTER_SECONDS <= stale <= MAX_STALE_AFTER_SECONDS:
            raise ValueError(
                f"stale_after_seconds must be between {MIN_STALE_AFTER_SECONDS} "
                f"and {MAX_STALE_AFTER_SECONDS}")
    if isinstance(min_recent_events, bool):
        raise ValueError("min_recent_events must be an integer")
    try:
        minimum = int(min_recent_events)
    except (TypeError, ValueError) as exc:
        raise ValueError("min_recent_events must be an integer") from exc
    if not MIN_SLO_MIN_RECENT_EVENTS <= minimum <= MAX_SLO_MIN_RECENT_EVENTS:
        raise ValueError(
            f"min_recent_events must be between {MIN_SLO_MIN_RECENT_EVENTS} "
            f"and {MAX_SLO_MIN_RECENT_EVENTS}")
    ratio: Optional[float] = None
    if max_invalid_ratio is not None:
        if isinstance(max_invalid_ratio, bool) or not isinstance(max_invalid_ratio, (int, float)):
            raise ValueError("max_invalid_ratio must be a number")
        ratio = float(max_invalid_ratio)
        if not 0.0 <= ratio <= 1.0:
            raise ValueError("max_invalid_ratio must be between 0 and 1")
    if stale is None and minimum == 0 and ratio is None:
        raise ValueError("at least one SLO threshold must be configured")
    return {
        "enabled": enabled,
        "stale_after_seconds": stale,
        "min_recent_events": minimum,
        "max_invalid_ratio": ratio,
    }


def _evaluate_slo(
    slo: Optional[SocIngestSlo], *, source_enabled: bool,
    age_seconds: Optional[int], recent_events: int, invalid_ratio: float,
) -> tuple[str, Optional[bool], List[str]]:
    if slo is None:
        return "not_configured", None, []
    if not slo.enabled or not source_enabled:
        return "disabled", None, []
    breaches: List[str] = []
    if slo.stale_after_seconds is not None:
        if age_seconds is None:
            breaches.append("no_data")
        elif age_seconds > slo.stale_after_seconds:
            breaches.append("stale")
    if (slo.min_recent_events or 0) > 0 and recent_events < slo.min_recent_events:
        breaches.append("min_recent_events")
    if slo.max_invalid_ratio is not None and invalid_ratio > slo.max_invalid_ratio:
        breaches.append("invalid_ratio")
    return ("breach" if breaches else "ok"), (not breaches), breaches


def serialize_slo(slo: SocIngestSlo, source_name: Optional[str] = None) -> Dict[str, Any]:
    return {
        "id": slo.id,
        "source_id": slo.source_id,
        "source_name": source_name or slo.source_name,
        "enabled": bool(slo.enabled),
        "stale_after_seconds": slo.stale_after_seconds,
        "min_recent_events": slo.min_recent_events,
        "max_invalid_ratio": slo.max_invalid_ratio,
        "updated_by": slo.updated_by,
        "created_at": _iso(slo.created_at),
        "updated_at": _iso(slo.updated_at),
    }


def serialize_snapshot(item: SocIngestHealthSnapshot) -> Dict[str, Any]:
    return {
        "id": item.id,
        "source_id": item.source_id,
        "source_name": item.source_name,
        "captured_at": _iso(item.captured_at),
        "state": item.state,
        "age_seconds": item.age_seconds,
        "lag_seconds": item.lag_seconds,
        "recent_events": item.recent_events,
        "events_total": item.events_total,
        "events_invalid": item.events_invalid,
        "events_dropped": item.events_dropped,
        "invalid_ratio": item.invalid_ratio,
        "slo_status": item.slo_status,
        "compliant": item.compliant,
        "breaches": item.breaches or [],
        "slo_config": item.slo_config,
        "created_at": _iso(item.created_at),
    }


async def get_ingest_health(
    db: AsyncSession, *,
    stale_after_seconds: int = DEFAULT_STALE_AFTER_SECONDS,
    lookback_seconds: int = DEFAULT_LOOKBACK_SECONDS,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Return per-source freshness, errors, volume, lag/drop and SLO status."""
    _validate_bounds(int(stale_after_seconds), int(lookback_seconds))
    current = _as_utc(now) if now is not None else _now()
    cutoff = current - timedelta(seconds=int(lookback_seconds))

    recent_rows = (await db.execute(
        select(
            SiemEvent.source,
            func.count(SiemEvent.id),
            func.max(SiemEvent.time),
        )
        .where(SiemEvent.time >= cutoff)
        .group_by(SiemEvent.source)
    )).all()
    recent: Dict[str, Dict[str, Any]] = {
        str(row[0]): {"count": int(row[1] or 0), "last_seen_at": row[2]}
        for row in recent_rows
    }

    sources = list((await db.execute(
        select(LogSource).order_by(LogSource.name).limit(MAX_SOURCES)
    )).scalars().all())
    registered_names = {source.name for source in sources}
    slo_rows = list((await db.execute(select(SocIngestSlo))).scalars().all())
    slo_by_source = {row.source_id: row for row in slo_rows}

    items: List[Dict[str, Any]] = []
    by_state: Dict[str, int] = {}
    slo_summary: Dict[str, int] = {
        "configured": 0, "ok": 0, "breach": 0, "disabled": 0, "not_configured": 0,
    }
    for source in sources:
        last_event_at = source.last_event_at
        age_seconds: Optional[int] = None
        if last_event_at is not None:
            age_seconds = max(0, int((current - _as_utc(last_event_at)).total_seconds()))
        state = _source_state(
            source, age_seconds=age_seconds, stale_after_seconds=int(stale_after_seconds))
        by_state[state] = by_state.get(state, 0) + 1
        recent_info = recent.get(source.name, {})
        accepted = int(source.events_total or 0)
        invalid = int(source.events_invalid or 0)
        attempts = accepted + invalid
        invalid_ratio = round(invalid / attempts, 4) if attempts else 0.0
        recent_events = int(recent_info.get("count", 0))
        slo_row = slo_by_source.get(source.id)
        slo_status, compliant, breaches = _evaluate_slo(
            slo_row, source_enabled=bool(source.enabled),
            age_seconds=age_seconds, recent_events=recent_events,
            invalid_ratio=invalid_ratio,
        )
        slo_summary[slo_status] = slo_summary.get(slo_status, 0) + 1
        if slo_row is not None:
            slo_summary["configured"] += 1
        items.append({
            "id": source.id,
            "name": source.name,
            "source_type": source.source_type,
            "parser": source.parser,
            "description": source.description,
            "enabled": bool(source.enabled),
            "state": state,
            "last_event_at": _iso(last_event_at),
            "age_seconds": age_seconds,
            "lag_seconds": age_seconds,
            "recent_events": recent_events,
            "recent_last_event_at": _iso(recent_info.get("last_seen_at")),
            "events_total": accepted,
            "events_invalid": invalid,
            "events_dropped": invalid,
            "dropped_semantics": DROPPED_SEMANTICS,
            "invalid_ratio": invalid_ratio,
            "last_error": source.last_error,
            "slo": serialize_slo(slo_row, source.name) if slo_row is not None else None,
            "slo_status": slo_status,
            "slo_compliant": compliant,
            "slo_breaches": breaches,
        })

    unregistered: List[Dict[str, Any]] = [
        {
            "name": name,
            "recent_events": int(info["count"]),
            "recent_last_event_at": _iso(info.get("last_seen_at")),
        }
        for name, info in sorted(recent.items())
        if name not in registered_names
    ]

    enabled_items = [item for item in items if item["enabled"]]
    if not enabled_items:
        overall = "unknown"
    elif any(item["state"] in {"stale", "degraded", "no_data"} for item in enabled_items):
        overall = "degraded"
    else:
        overall = "ok"

    return {
        "generated_at": current.isoformat(),
        "overall": overall,
        "stale_after_seconds": int(stale_after_seconds),
        "lookback_seconds": int(lookback_seconds),
        "summary": {
            "registered": len(items),
            "enabled": len(enabled_items),
            "by_state": by_state,
            "unregistered_recent": len(unregistered),
            "slo": slo_summary,
        },
        "items": items,
        "unregistered_recent": unregistered,
        "dropped_semantics": DROPPED_SEMANTICS,
    }


async def get_source_by_name(db: AsyncSession, source_name: str) -> Optional[LogSource]:
    name = (source_name or "").strip()
    if not name:
        return None
    return (await db.execute(
        select(LogSource).where(LogSource.name == name).limit(1)
    )).scalar_one_or_none()


async def list_slo_configs(db: AsyncSession) -> List[SocIngestSlo]:
    rows = (await db.execute(
        select(SocIngestSlo).order_by(SocIngestSlo.source_name.asc()).limit(MAX_SOURCES)
    )).scalars().all()
    return list(rows)


async def upsert_slo(
    db: AsyncSession, *, source: LogSource, enabled: bool = True,
    stale_after_seconds: Optional[int] = None, min_recent_events: int = 0,
    max_invalid_ratio: Optional[float] = None, user_id: Optional[int] = None,
    now: Optional[datetime] = None,
) -> SocIngestSlo:
    clean = validate_slo_payload(
        enabled=enabled, stale_after_seconds=stale_after_seconds,
        min_recent_events=min_recent_events, max_invalid_ratio=max_invalid_ratio,
    )
    current = _as_utc(now) if now is not None else _now()
    slo = (await db.execute(
        select(SocIngestSlo).where(SocIngestSlo.source_id == source.id).limit(1)
    )).scalar_one_or_none()
    if slo is None:
        slo = SocIngestSlo(source_id=source.id, source_name=source.name)
        db.add(slo)
    slo.source_name = source.name
    slo.enabled = bool(clean["enabled"])
    slo.stale_after_seconds = clean["stale_after_seconds"]
    slo.min_recent_events = clean["min_recent_events"]
    slo.max_invalid_ratio = clean["max_invalid_ratio"]
    slo.updated_by = user_id
    slo.updated_at = current
    await db.flush()
    await db.refresh(slo)
    return slo


async def get_slo_for_source(
    db: AsyncSession, source_id: int,
) -> Optional[SocIngestSlo]:
    return (await db.execute(
        select(SocIngestSlo).where(SocIngestSlo.source_id == source_id).limit(1)
    )).scalar_one_or_none()


async def delete_slo(db: AsyncSession, slo: SocIngestSlo) -> None:
    await db.delete(slo)
    await db.flush()


async def capture_health_snapshot(
    db: AsyncSession, *,
    stale_after_seconds: int = DEFAULT_STALE_AFTER_SECONDS,
    lookback_seconds: int = DEFAULT_LOOKBACK_SECONDS,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    current = _as_utc(now) if now is not None else _now()
    health = await get_ingest_health(
        db, stale_after_seconds=stale_after_seconds,
        lookback_seconds=lookback_seconds, now=current,
    )
    rows: List[SocIngestHealthSnapshot] = []
    for item in health["items"]:
        slo = item.get("slo")
        slo_config = None
        if slo is not None:
            slo_config = {
                "enabled": slo["enabled"],
                "stale_after_seconds": slo["stale_after_seconds"],
                "min_recent_events": slo["min_recent_events"],
                "max_invalid_ratio": slo["max_invalid_ratio"],
            }
        row = SocIngestHealthSnapshot(
            source_id=item["id"],
            source_name=item["name"],
            captured_at=current,
            state=item["state"],
            age_seconds=item["age_seconds"],
            lag_seconds=item["lag_seconds"],
            recent_events=item["recent_events"],
            events_total=item["events_total"],
            events_invalid=item["events_invalid"],
            events_dropped=item["events_dropped"],
            invalid_ratio=item["invalid_ratio"],
            slo_status=item["slo_status"],
            compliant=item["slo_compliant"],
            breaches=item["slo_breaches"],
            slo_config=slo_config,
            created_at=current,
        )
        db.add(row)
        rows.append(row)
    await db.flush()
    return {
        "captured_at": current.isoformat(),
        "overall": health["overall"],
        "snapshot_count": len(rows),
        "stale_after_seconds": int(stale_after_seconds),
        "lookback_seconds": int(lookback_seconds),
        "items": [serialize_snapshot(row) for row in rows],
        "summary": health["summary"],
        "dropped_semantics": DROPPED_SEMANTICS,
        "note": "Explicit snapshot only; LogSource counters and SiemEvent rows are unchanged.",
    }


async def list_health_history(
    db: AsyncSession, *, source_name: Optional[str] = None,
    hours: int = 24, limit: int = 100, now: Optional[datetime] = None,
) -> List[SocIngestHealthSnapshot]:
    if isinstance(hours, bool) or not 1 <= int(hours) <= MAX_HISTORY_HOURS:
        raise ValueError(f"hours must be between 1 and {MAX_HISTORY_HOURS}")
    if isinstance(limit, bool) or not 1 <= int(limit) <= MAX_HISTORY_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_HISTORY_LIMIT}")
    current = _as_utc(now) if now is not None else _now()
    cutoff = current - timedelta(hours=int(hours))
    stmt = select(SocIngestHealthSnapshot).where(
        SocIngestHealthSnapshot.captured_at >= cutoff,
        SocIngestHealthSnapshot.captured_at <= current,
    )
    if source_name:
        stmt = stmt.where(SocIngestHealthSnapshot.source_name == source_name.strip())
    stmt = stmt.order_by(
        SocIngestHealthSnapshot.captured_at.desc(),
        SocIngestHealthSnapshot.id.desc(),
    ).limit(int(limit))
    rows = (await db.execute(stmt)).scalars().all()
    return list(rows)
