from __future__ import annotations

import asyncio
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from loguru import logger

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession


def _secure_unlink(path: Path) -> None:
    """Best-effort overwrite before unlink; SSD/CoW storage may retain copies."""
    try:
        size = path.stat().st_size
        with path.open("r+b") as fh:
            remaining = size
            while remaining > 0:
                chunk = min(remaining, 1024 * 1024)
                fh.write(b"\0" * chunk)
                remaining -= chunk
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as e:
        logger.warning(f"Could not overwrite sample before deletion: {path.name}: {e}")
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def prune_malware(
    directory: str,
    retention_days: int,
    max_total_bytes: int,
    now: Optional[float] = None,
) -> list[dict]:
    """Apply age and quota retention to captured samples, returning an audit trail."""
    root = Path(directory)
    if not root.is_dir():
        return []
    current = time.time() if now is None else now
    cutoff = current - retention_days * 86400
    deleted: list[dict] = []
    files: list[tuple[float, int, Path]] = []
    for entry in os.scandir(root):
        if not entry.is_file(follow_symlinks=False):
            continue
        stat = entry.stat(follow_symlinks=False)
        files.append((stat.st_mtime, stat.st_size, Path(entry.path)))

    for mtime, size, path in sorted(files):
        if mtime >= cutoff:
            continue
        _secure_unlink(path)
        deleted.append({"path": str(path), "size": size, "reason": "retention"})
        logger.info(f"Malware retention deleted {path.name} ({size} bytes, age policy)")

    remaining = [item for item in sorted(files) if item[2].exists()]
    total = sum(size for _, size, _ in remaining)
    for _, size, path in remaining:
        if total <= max_total_bytes:
            break
        _secure_unlink(path)
        total -= size
        deleted.append({"path": str(path), "size": size, "reason": "quota"})
        logger.info(f"Malware quota deleted {path.name} ({size} bytes)")
    return deleted


def _extract_evidence_refs(value: Any, ids: set[int], sessions: set[str]) -> None:
    """Collect event ids/session ids referenced anywhere in lab evidence JSON."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"event_id", "event_ids"}:
                items = item if isinstance(item, (list, tuple, set)) else [item]
                for candidate in items:
                    if isinstance(candidate, bool):
                        continue
                    if isinstance(candidate, int):
                        ids.add(candidate)
                    elif isinstance(candidate, str) and candidate.isdigit():
                        ids.add(int(candidate))
            elif key in {"session_id", "session_ids"}:
                items = item if isinstance(item, (list, tuple, set)) else [item]
                for candidate in items:
                    if isinstance(candidate, str) and candidate:
                        sessions.add(candidate)
            _extract_evidence_refs(item, ids, sessions)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _extract_evidence_refs(item, ids, sessions)


async def enforce_event_retention(
    db: AsyncSession,
    *,
    retention_days: int,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """Delete attack rows older than the declared window, preserving evidence.

    Rows still referenced by a shadow lab run's ``evidence`` JSON (event ids or
    session ids) are never deleted: a scenario assertion may still need them.
    Lab runs themselves are also never touched by this job.
    """
    if retention_days < 1:
        raise ValueError("retention_days must be >= 1")
    # Lazy imports keep prune_malware importable by the sandbox broker, whose
    # requirements-broker.txt intentionally has no SQLAlchemy or app settings.
    from sqlalchemy import delete, select

    from app.models.models import (
        AttackCommand,
        AttackEvent,
        CredentialAttempt,
        LabRun,
        MalwareSample,
    )

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    cutoff = current - timedelta(days=retention_days)

    protected_ids: set[int] = set()
    protected_sessions: set[str] = set()
    lab_runs = (await db.execute(select(LabRun.evidence))).scalars().all()
    for evidence in lab_runs:
        _extract_evidence_refs(evidence or {}, protected_ids, protected_sessions)

    rows = (
        await db.execute(
            select(AttackEvent.id, AttackEvent.session_id).where(
                AttackEvent.timestamp_start < cutoff
            )
        )
    ).all()
    delete_ids: list[int] = []
    kept_ids: list[int] = []
    for event_id, session_id in rows:
        if event_id in protected_ids or session_id in protected_sessions:
            kept_ids.append(int(event_id))
        else:
            delete_ids.append(int(event_id))

    deleted_children = {"commands": 0, "credentials": 0, "malware_samples": 0}
    if delete_ids:
        for name, model in (
            ("commands", AttackCommand),
            ("credentials", CredentialAttempt),
            ("malware_samples", MalwareSample),
        ):
            result = await db.execute(
                delete(model).where(model.event_id.in_(delete_ids))
            )
            deleted_children[name] = int(result.rowcount or 0)
        result = await db.execute(
            delete(AttackEvent).where(AttackEvent.id.in_(delete_ids))
        )
        deleted_events = int(result.rowcount or 0)
    else:
        deleted_events = 0

    for event_id in delete_ids:
        logger.info(
            "[retention] deleted attack_event id={} reason=age window_days={}",
            event_id,
            retention_days,
        )
    logger.info(
        "[retention] event retention complete: deleted={} protected={} cutoff={}",
        deleted_events,
        len(kept_ids),
        cutoff.isoformat(),
    )
    return {
        "retention_days": retention_days,
        "cutoff": cutoff.isoformat(),
        "deleted_event_ids": sorted(delete_ids),
        "deleted_events": deleted_events,
        "protected_old_event_ids": sorted(kept_ids),
        "deleted_children": deleted_children,
    }


async def run_retention_cycle(
    *,
    now: Optional[datetime] = None,
    session_factory=None,
) -> dict[str, Any]:
    """Run one scheduled cycle: DB event retention + sample age/disk quota."""
    from app.core.config import settings

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    if session_factory is None:
        from app.db.session import AsyncSessionLocal

        session_factory = AsyncSessionLocal

    async with session_factory() as db:
        event_report = await enforce_event_retention(
            db, retention_days=settings.EVENT_RETENTION_DAYS, now=current
        )
        await db.commit()
    file_report = prune_malware(
        settings.MALWARE_DIR,
        settings.MALWARE_RETENTION_DAYS,
        settings.MALWARE_MAX_TOTAL_BYTES,
        now=current.timestamp(),
    )
    report = {
        "run_at": current.isoformat(),
        "events": event_report,
        "malware_files": file_report,
    }
    logger.info(
        "[retention] cycle complete: events_deleted={} files_deleted={}",
        event_report["deleted_events"],
        len(file_report),
    )
    return report


async def retention_worker_loop(
    stop_event: asyncio.Event,
    *,
    interval_s: Optional[float] = None,
    session_factory=None,
) -> None:
    """Run retention at startup and then every RETENTION_INTERVAL_S."""
    from app.core.config import settings

    interval = float(interval_s if interval_s is not None else settings.RETENTION_INTERVAL_S)
    while not stop_event.is_set():
        try:
            await run_retention_cycle(session_factory=session_factory)
        except Exception as exc:  # pragma: no cover - defensive worker guard
            logger.error("[retention] cycle failed: {}", exc)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(0.01, interval))
        except asyncio.TimeoutError:
            pass
