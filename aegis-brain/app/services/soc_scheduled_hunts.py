"""Opt-in scheduled hunting over saved queries with hash/count change notes.

Each run reuses the bounded hunting query executor and stores a comparable
hunting run. A first run or a result hash change adds a case note (evidence)
with run ID, result hash and counts. No alert is created, nothing is
suppressed and no response action is attempted.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import (
    SocHuntSchedule,
    SocHuntScheduleRun,
    SocHuntingCase,
    SocHuntingEvidence,
    SocHuntingRun,
    SocSavedQuery,
)
from app.services import soc_entities, soc_hunting

MIN_INTERVAL_SECONDS = 60
MAX_INTERVAL_SECONDS = 7 * 24 * 3600
DEFAULT_INTERVAL_SECONDS = 3600
MAX_DUE_LIMIT = 100
MAX_RUNS_LIMIT = 100


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return soc_entities.iso(value)


def _validate_interval(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("interval_seconds must be an integer")
    try:
        interval = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("interval_seconds must be an integer") from exc
    if not MIN_INTERVAL_SECONDS <= interval <= MAX_INTERVAL_SECONDS:
        raise ValueError(
            f"interval_seconds must be between {MIN_INTERVAL_SECONDS} and {MAX_INTERVAL_SECONDS}")
    return interval


def _validate_name(value: Any) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("name must be a string")
    text = value.strip()
    if len(text) > 128:
        raise ValueError("name too long (max 128 characters)")
    return text or None


def serialize_schedule(schedule: SocHuntSchedule) -> Dict[str, Any]:
    return {
        "id": schedule.id,
        "case_id": schedule.case_id,
        "saved_query_id": schedule.saved_query_id,
        "name": schedule.name,
        "interval_seconds": schedule.interval_seconds,
        "enabled": bool(schedule.enabled),
        "next_run_at": _iso(schedule.next_run_at),
        "last_run_at": _iso(schedule.last_run_at),
        "last_result_hash": schedule.last_result_hash,
        "last_result_count": schedule.last_result_count,
        "created_by": schedule.created_by,
        "created_at": _iso(schedule.created_at),
        "updated_at": _iso(schedule.updated_at),
    }


def serialize_schedule_run(item: SocHuntScheduleRun) -> Dict[str, Any]:
    return {
        "id": item.id,
        "schedule_id": item.schedule_id,
        "run_id": item.run_id,
        "saved_query_id": item.saved_query_id,
        "result_hash": item.result_hash,
        "result_count": item.result_count,
        "previous_hash": item.previous_hash,
        "previous_count": item.previous_count,
        "outcome": item.outcome,
        "change_detected": bool(item.change_detected),
        "evidence_id": item.evidence_id,
        "error": item.error,
        "created_at": _iso(item.created_at),
    }


async def get_schedule(db: AsyncSession, schedule_id: int) -> Optional[SocHuntSchedule]:
    return await db.get(SocHuntSchedule, schedule_id)


async def list_schedules(db: AsyncSession, case_id: int) -> List[SocHuntSchedule]:
    rows = (await db.execute(
        select(SocHuntSchedule).where(SocHuntSchedule.case_id == case_id)
        .order_by(SocHuntSchedule.id.desc()).limit(100)
    )).scalars().all()
    return list(rows)


async def create_schedule(
    db: AsyncSession, *, case: SocHuntingCase, saved_query: SocSavedQuery,
    user_id: int, name: Optional[str] = None,
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS, enabled: bool = False,
    now: Optional[datetime] = None,
) -> SocHuntSchedule:
    clean_name = _validate_name(name)
    interval = _validate_interval(interval_seconds)
    if not saved_query.is_shared and saved_query.user_id != user_id:
        raise PermissionError("saved query is private")
    current = soc_entities.as_utc(now) if now is not None else _now()
    schedule = SocHuntSchedule(
        case_id=case.id,
        saved_query_id=saved_query.id,
        name=clean_name,
        interval_seconds=interval,
        enabled=bool(enabled),
        next_run_at=(current + timedelta(seconds=interval)) if enabled else None,
        created_by=user_id,
        updated_at=current,
    )
    db.add(schedule)
    await db.flush()
    await db.refresh(schedule)
    return schedule


async def update_schedule(
    db: AsyncSession, schedule: SocHuntSchedule, *, changes: Dict[str, Any],
    now: Optional[datetime] = None,
) -> SocHuntSchedule:
    current = soc_entities.as_utc(now) if now is not None else _now()
    if "name" in changes:
        schedule.name = _validate_name(changes["name"])
    if "interval_seconds" in changes and changes["interval_seconds"] is not None:
        schedule.interval_seconds = _validate_interval(changes["interval_seconds"])
    if "enabled" in changes and changes["enabled"] is not None:
        schedule.enabled = bool(changes["enabled"])
        if schedule.enabled and schedule.next_run_at is None:
            schedule.next_run_at = current + timedelta(seconds=schedule.interval_seconds)
        elif not schedule.enabled:
            schedule.next_run_at = None
    schedule.updated_at = current
    await db.flush()
    await db.refresh(schedule)
    return schedule


async def run_schedule(
    db: AsyncSession, *, schedule: SocHuntSchedule, now: Optional[datetime] = None,
    user_id: Optional[int] = None,
) -> Tuple[SocHuntingRun, SocHuntScheduleRun, Optional[SocHuntingEvidence]]:
    current = soc_entities.as_utc(now) if now is not None else _now()
    case = await db.get(SocHuntingCase, schedule.case_id)
    if case is None:
        raise ValueError("hunting case not found")
    saved = await db.get(SocSavedQuery, schedule.saved_query_id)
    if saved is None:
        raise ValueError("saved query not found")
    owner_id = schedule.created_by if schedule.created_by is not None else user_id
    if not saved.is_shared and owner_id is not None and saved.user_id != owner_id:
        raise PermissionError("saved query is private")
    run = await soc_hunting.create_run(
        db, case=case, saved_query_id=saved.id, created_by=owner_id,
        user_id=owner_id, now=current,
    )
    previous_hash = schedule.last_result_hash
    previous_count = schedule.last_result_count
    change_detected = previous_hash is not None and previous_hash != run.result_hash
    if previous_hash is None:
        outcome = "first_run"
    elif change_detected:
        outcome = "changed"
    else:
        outcome = "unchanged"
    evidence: Optional[SocHuntingEvidence] = None
    if previous_hash is None or change_detected:
        label = "scheduled_hunt_baseline" if previous_hash is None else "scheduled_hunt_change"
        note = (
            f"Scheduled hunt {schedule.id} ({schedule.name or 'unnamed'}) saved query "
            f"{saved.id} case {case.id}: run_id={run.id}, result_hash={run.result_hash}, "
            f"previous_hash={previous_hash or 'none'}, result_count={run.result_count}, "
            f"previous_count={previous_count if previous_count is not None else 'none'}, "
            f"outcome={outcome}. Draft case note only; no suppression or automatic response."
        )[:4000]
        evidence = SocHuntingEvidence(
            case_id=case.id,
            run_id=run.id,
            store="manual",
            label=label,
            note=note,
            created_by=owner_id,
        )
        db.add(evidence)
        await db.flush()
        await db.refresh(evidence)
    schedule.last_run_at = current
    schedule.last_result_hash = run.result_hash
    schedule.last_result_count = run.result_count
    schedule.next_run_at = (
        current + timedelta(seconds=schedule.interval_seconds)
        if schedule.enabled else None
    )
    schedule.updated_at = current
    schedule_run = SocHuntScheduleRun(
        schedule_id=schedule.id,
        run_id=run.id,
        saved_query_id=saved.id,
        result_hash=run.result_hash,
        result_count=run.result_count,
        previous_hash=previous_hash,
        previous_count=previous_count,
        outcome=outcome,
        change_detected=change_detected,
        evidence_id=evidence.id if evidence is not None else None,
        error=None,
    )
    db.add(schedule_run)
    await db.flush()
    await db.refresh(schedule_run)
    return run, schedule_run, evidence


async def run_due_schedules(
    db: AsyncSession, *, now: Optional[datetime] = None, limit: int = 20,
) -> Dict[str, Any]:
    if isinstance(limit, bool) or not 1 <= int(limit) <= MAX_DUE_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_DUE_LIMIT}")
    current = soc_entities.as_utc(now) if now is not None else _now()
    schedules = list((await db.execute(
        select(SocHuntSchedule).where(
            SocHuntSchedule.enabled.is_(True),
            SocHuntSchedule.next_run_at.is_not(None),
            SocHuntSchedule.next_run_at <= current,
        )
        .order_by(SocHuntSchedule.next_run_at.asc(), SocHuntSchedule.id.asc())
        .limit(int(limit))
    )).scalars().all())
    results: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    for schedule in schedules:
        try:
            run, schedule_run, evidence = await run_schedule(
                db, schedule=schedule, now=current)
        except (ValueError, PermissionError) as exc:
            message = str(exc)[:255]
            error_run = SocHuntScheduleRun(
                schedule_id=schedule.id,
                saved_query_id=schedule.saved_query_id,
                outcome="error",
                change_detected=False,
                error=message,
            )
            db.add(error_run)
            schedule.last_run_at = current
            schedule.next_run_at = current + timedelta(seconds=schedule.interval_seconds)
            schedule.updated_at = current
            await db.flush()
            await db.refresh(error_run)
            errors.append({
                "schedule_id": schedule.id,
                "schedule_run_id": error_run.id,
                "outcome": "error",
                "error": message,
            })
            results.append({
                "schedule_id": schedule.id,
                "schedule_run": serialize_schedule_run(error_run),
                "schedule": serialize_schedule(schedule),
                "evidence": None,
                "run": None,
            })
            continue
        results.append({
            "schedule_id": schedule.id,
            "schedule_run": serialize_schedule_run(schedule_run),
            "schedule": serialize_schedule(schedule),
            "evidence_id": evidence.id if evidence is not None else None,
            "run_id": run.id,
            "evidence": soc_hunting.serialize_evidence(evidence) if evidence is not None else None,
        })
    return {
        "generated_at": current.isoformat(),
        "due": len(schedules),
        "ran": len(results),
        "changed": sum(1 for item in results
                       if item["schedule_run"]["change_detected"]),
        "error_count": len(errors),
        "results": results,
        "errors": errors,
        "automatic_suppression": False,
        "automatic_actions": False,
        "note": (
            "Change detection writes draft case notes only; no alert is created, "
            "nothing is suppressed and no response action runs."
        ),
    }


async def list_schedule_runs(
    db: AsyncSession, schedule_id: int, *, limit: int = 50,
) -> List[SocHuntScheduleRun]:
    rows = (await db.execute(
        select(SocHuntScheduleRun)
        .where(SocHuntScheduleRun.schedule_id == schedule_id)
        .order_by(SocHuntScheduleRun.id.desc())
        .limit(max(1, min(int(limit), MAX_RUNS_LIMIT)))
    )).scalars().all()
    return list(rows)
