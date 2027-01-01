from __future__ import annotations

import asyncio
import json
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


_LAST_CYCLE: Optional[dict[str, Any]] = None


def get_last_cycle() -> Optional[dict[str, Any]]:
    """Last completed retention cycle report (in-process, for status/UI)."""
    return _LAST_CYCLE


def _as_utc(value: Optional[datetime]) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _parse_iso(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        return _as_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


def _safe_report_id(value: str) -> bool:
    return bool(value) and len(value) <= 64 and all(ch.isalnum() or ch in "-_" for ch in value)


def _count_reasons(items: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        reason = str(item.get("reason") or "other")
        counts[reason] = counts.get(reason, 0) + 1
    return counts


def _dir_usage(directory: str) -> tuple[int, int, list[str]]:
    root = Path(directory)
    if not root.is_dir():
        return 0, 0, []
    used = 0
    files = 0
    errors: list[str] = []
    try:
        entries = list(os.scandir(root))
    except OSError as exc:
        return 0, 0, [f"scan_failed: {type(exc).__name__}"]
    for entry in entries:
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
            used += entry.stat(follow_symlinks=False).st_size
            files += 1
        except OSError as exc:
            errors.append(f"stat_failed: {entry.name}: {type(exc).__name__}")
    return used, files, errors


def prune_reports(
    directory: str,
    retention_days: int,
    now: Optional[float] = None,
) -> dict[str, Any]:
    """Delete report files older than retention and prune the index.

    A missing directory is safe.  An unreadable index is reported and nothing
    is deleted, so a corrupt index can never wipe every report.  Files not
    referenced by the index are pruned by mtime (orphans).
    """
    root = Path(directory)
    if not root.is_dir():
        return {"deleted": [], "errors": [], "kept": 0}
    current = time.time() if now is None else now
    cutoff = current - retention_days * 86400
    index_path = root / "index.json"
    errors: list[dict[str, Any]] = []
    deleted: list[dict[str, Any]] = []
    kept: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    if index_path.exists():
        try:
            data = json.loads(index_path.read_text(encoding="utf-8"))
            if not isinstance(data, list):
                raise ValueError("index is not a list")
            entries = [e for e in data if isinstance(e, dict) and e.get("id")]
        except (OSError, ValueError) as exc:
            return {
                "deleted": [],
                "errors": [{"id": "index.json", "reason": "index_unreadable", "detail": type(exc).__name__}],
                "kept": 0,
            }
    referenced: set[str] = set()
    for entry in entries:
        rid = str(entry.get("id"))
        referenced.add(rid)
        if not _safe_report_id(rid):
            errors.append({"id": rid, "reason": "invalid_report_id"})
            kept.append(entry)
            continue
        path = root / f"{rid}.json"
        created = _parse_iso(entry.get("created_at"))
        if created is not None:
            basis = created.timestamp()
        elif path.exists():
            basis = path.stat().st_mtime
        else:
            basis = current
        if basis >= cutoff:
            kept.append(entry)
            continue
        try:
            size = path.stat().st_size if path.exists() else 0
            if path.exists():
                path.unlink()
        except OSError as exc:
            errors.append({"id": rid, "reason": f"delete_failed: {type(exc).__name__}"})
            kept.append(entry)
            continue
        deleted.append({"id": rid, "path": str(path), "size": size, "reason": "retention"})
    for path in sorted(root.glob("*.json")):
        if path.name == "index.json":
            continue
        rid = path.stem
        if rid in referenced:
            continue
        try:
            if path.stat().st_mtime >= cutoff:
                continue
            size = path.stat().st_size
            path.unlink()
        except OSError as exc:
            errors.append({"id": rid, "reason": f"delete_failed: {type(exc).__name__}"})
            continue
        deleted.append({"id": rid, "path": str(path), "size": size, "reason": "orphan"})
    if index_path.exists() or entries:
        try:
            tmp = root / "index.json.tmp"
            tmp.write_text(json.dumps(kept, indent=2, default=str), encoding="utf-8")
            os.replace(tmp, index_path)
        except OSError as exc:
            errors.append({"id": "index.json", "reason": f"index_write_failed: {type(exc).__name__}"})
    return {"deleted": deleted, "errors": errors, "kept": len(kept)}


def prune_partial_uploads(
    directory: str,
    max_age_hours: int,
    now: Optional[float] = None,
) -> dict[str, Any]:
    """Remove stale ``upload-*`` temp files left by interrupted uploads."""
    root = Path(directory)
    if not root.is_dir():
        return {"deleted": [], "errors": []}
    current = time.time() if now is None else now
    cutoff = current - max_age_hours * 3600
    deleted: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    try:
        entries = list(os.scandir(root))
    except OSError as exc:
        return {"deleted": [], "errors": [{"reason": f"scan_failed: {type(exc).__name__}"}]}
    for entry in entries:
        if not entry.name.startswith("upload-"):
            continue
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
            stat = entry.stat(follow_symlinks=False)
            if stat.st_mtime >= cutoff:
                continue
        except OSError as exc:
            errors.append({"name": entry.name, "reason": f"stat_failed: {type(exc).__name__}"})
            continue
        path = Path(entry.path)
        _secure_unlink(path)
        if path.exists():
            errors.append({"name": entry.name, "reason": "delete_unverified"})
            continue
        deleted.append({"name": entry.name, "size": stat.st_size, "reason": "retention"})
    return {"deleted": deleted, "errors": errors}


async def enforce_analysis_retention(
    db: AsyncSession,
    *,
    retention_days: int,
    max_total_bytes: int,
    now: Optional[datetime] = None,
    orphan_grace_hours: Optional[int] = None,
) -> dict[str, Any]:
    """Retention and quota for AnalysisJob rows and their stored objects.

    - Age: jobs older than ``retention_days`` are deleted after a verified
      object delete.  A stale in-flight job is included (the lease is minutes).
    - Orphans: stored objects with the API key shape that no AnalysisJob
      references and that are older than ``orphan_grace_hours`` are deleted
      with verification.  Fresh objects are skipped so an upload cannot lose
      its object before the DB row commits.
    - Quota: when object usage exceeds ``max_total_bytes`` the oldest jobs are
      deleted until usage fits; a recent queued/running job is skipped so the
      worker can finish it.  If the quota still cannot be met, ``over_quota``
      stays true and the next cycle retries.
    - Missing objects are treated as already deleted (idempotent).  Storage
      errors keep the job row in place, emit an error and an audit row, and are
      retried on the next cycle so nothing silently leaves retention.
    """
    if retention_days < 1:
        raise ValueError("retention_days must be >= 1")
    if max_total_bytes < 1:
        raise ValueError("max_total_bytes must be >= 1")
    from sqlalchemy import select

    from app.core import metrics
    from app.core.config import settings
    from app.models.models import AnalysisJob
    from app.services import object_store
    from app.services.audit import record_audit

    current = _as_utc(now)
    cutoff = current - timedelta(days=retention_days)
    jobs = (
        await db.execute(
            select(AnalysisJob).order_by(AnalysisJob.created_at.asc(), AnalysisJob.id.asc())
        )
    ).scalars().all()

    def _created(job: AnalysisJob) -> datetime:
        return _as_utc(job.created_at) if job.created_at else datetime.min.replace(tzinfo=timezone.utc)

    errors: list[dict[str, Any]] = []
    deleted_ids: set[str] = set()
    deleted_age: list[str] = []
    deleted_quota: list[str] = []
    deleted_objects = 0
    deleted_bytes = 0

    async def _delete_object(ref: Optional[str]) -> tuple[bool, Optional[str]]:
        if not ref:
            return True, None
        try:
            ok = await object_store.delete_stored_sample(ref)
        except Exception as exc:
            return False, f"storage_error: {type(exc).__name__}"
        if not ok:
            return False, "storage_delete_unverified"
        return True, None

    async def _record_failure(job: AnalysisJob, stage: str, reason: str) -> None:
        reason_key = reason.split(":")[0]
        errors.append({"job_id": job.job_id, "reason": reason, "stage": stage})
        metrics.record_retention_error("file_analysis", reason_key)
        logger.warning("[retention] analysis job {} kept ({}): {}", job.job_id, stage, reason)
        await record_audit(
            db, actor="system", actor_role="system", action="retention.error",
            target_type="analysis_job", target_id=job.job_id, outcome="error",
            detail={"stage": stage, "reason": reason},
        )

    async def _remove_job(job: AnalysisJob, stage: str, reason: str) -> None:
        nonlocal deleted_objects, deleted_bytes
        ok, error = await _delete_object(job.storage_path)
        if not ok:
            await _record_failure(job, stage, error or "storage_error")
            return
        had_object = bool(job.storage_path)
        job_id = job.job_id
        sha = job.sha256
        size = int(job.size or 0)
        previous_status = job.status
        await db.delete(job)
        await db.flush()
        deleted_ids.add(job_id)
        if stage == "age":
            deleted_age.append(job_id)
        else:
            deleted_quota.append(job_id)
        if had_object:
            deleted_objects += 1
            deleted_bytes += size
        await record_audit(
            db, actor="system", actor_role="system", action="retention.analysis_job.delete",
            target_type="analysis_job", target_id=job_id,
            detail={"reason": reason, "sha256": sha, "size": size, "status": previous_status},
        )

    for job in jobs:
        if job.created_at is not None and _created(job) < cutoff:
            await _remove_job(job, "age", "age")

    grace_hours = (
        int(orphan_grace_hours)
        if orphan_grace_hours is not None
        else int(settings.FILE_ANALYSIS_UPLOAD_STALE_HOURS)
    )
    grace_cutoff = current - timedelta(hours=max(0, grace_hours))
    orphan_objects_deleted: list[dict[str, Any]] = []
    orphan_bytes_deleted = 0
    try:
        stored_objects = await object_store.list_objects()
    except Exception as exc:
        stored_objects = []
        reason = f"object_list_unavailable: {type(exc).__name__}"
        errors.append({"job_id": "", "reason": reason, "stage": "orphan"})
        metrics.record_retention_error("file_analysis", "other")
        logger.warning("[retention] object listing unavailable: {}", str(exc)[:300])
        await record_audit(
            db, actor="system", actor_role="system", action="retention.error",
            target_type="retention", target_id="file_analysis", outcome="error",
            detail={"stage": "orphan", "reason": reason},
        )
    referenced_paths = set(
        (await db.execute(
            select(AnalysisJob.storage_path).where(AnalysisJob.storage_path.is_not(None))
        )).scalars().all()
    )
    for stored in stored_objects:
        if stored.ref in referenced_paths:
            continue
        if stored.modified_at is None or stored.modified_at >= grace_cutoff:
            continue
        ok, error = await _delete_object(stored.ref)
        if not ok:
            reason = error or "storage_delete_unverified"
            reason_key = reason.split(":")[0]
            errors.append({
                "job_id": "", "reason": reason, "stage": "orphan",
                "object": stored.key,
            })
            metrics.record_retention_error("file_analysis", reason_key)
            logger.warning("[retention] orphan object {} kept: {}", stored.key, reason)
            await record_audit(
                db, actor="system", actor_role="system", action="retention.error",
                target_type="analysis_object", target_id=stored.key, outcome="error",
                detail={"stage": "orphan", "reason": reason},
            )
            continue
        orphan_objects_deleted.append({"key": stored.key, "size": int(stored.size)})
        orphan_bytes_deleted += int(stored.size)
        await record_audit(
            db, actor="system", actor_role="system",
            action="retention.analysis_orphan.delete",
            target_type="analysis_object", target_id=stored.key,
            detail={"key": stored.key, "size": int(stored.size)},
        )

    remaining = [job for job in jobs if job.job_id not in deleted_ids]
    used: Optional[int]
    usage_error: Optional[str] = None
    try:
        used = int(await object_store.usage_bytes())
    except Exception as exc:
        used = None
        usage_error = str(exc)[:300]
        errors.append({"job_id": "", "reason": f"usage_unavailable: {type(exc).__name__}", "stage": "quota"})
        metrics.record_retention_error("file_analysis", "usage_unavailable")
        logger.warning("[retention] storage usage unavailable: {}", usage_error)
        await record_audit(
            db, actor="system", actor_role="system", action="retention.error",
            target_type="retention", target_id="file_analysis", outcome="error",
            detail={"stage": "quota", "reason": f"usage_unavailable: {type(exc).__name__}"},
        )

    quota = {
        "max_total_bytes": max_total_bytes,
        "used_bytes": used,
        "over_quota": bool(used is not None and used > max_total_bytes),
        "usage_error": usage_error,
    }
    protected_running: list[str] = []
    if used is not None and used > max_total_bytes:
        for job in list(remaining):
            if used <= max_total_bytes:
                break
            if job.status in ("queued", "running") and _created(job) >= cutoff:
                protected_running.append(job.job_id)
                continue
            size = int(job.size or 0)
            await _remove_job(job, "quota", "quota")
            if job.job_id in deleted_ids:
                remaining.remove(job)
                try:
                    used = int(await object_store.usage_bytes())
                except Exception:
                    used = max(0, used - size)
        quota["used_bytes"] = used
        quota["over_quota"] = bool(used is not None and used > max_total_bytes)

    return {
        "retention_days": retention_days,
        "cutoff": cutoff.isoformat(),
        "deleted_job_ids": deleted_age + deleted_quota,
        "deleted_jobs_age": deleted_age,
        "deleted_jobs_quota": deleted_quota,
        "deleted_objects": deleted_objects,
        "deleted_bytes": deleted_bytes,
        "orphan_objects_deleted": orphan_objects_deleted,
        "orphan_bytes_deleted": orphan_bytes_deleted,
        "kept_jobs": len(remaining),
        "protected_running": protected_running,
        "errors": errors,
        "quota": quota,
    }


async def storage_status(db: AsyncSession, *, now: Optional[datetime] = None) -> dict[str, Any]:
    """Current storage usage, quota, next expiries and last retention cycle."""
    from sqlalchemy import func, select

    from app.core.config import settings
    from app.models.models import AnalysisJob
    from app.services import object_store
    from app.services.report_pro import REPORTS_DIR

    current = _as_utc(now)
    malware_used, malware_files, malware_errors = _dir_usage(settings.MALWARE_DIR)
    backend = (settings.OBJECT_STORE_BACKEND or "local").strip().lower()
    fa_used: Optional[int]
    fa_error: Optional[str] = None
    try:
        fa_used = int(await object_store.usage_bytes())
    except Exception as exc:
        fa_used = None
        fa_error = str(exc)[:300]
    jobs = int((await db.execute(select(func.count(AnalysisJob.id)))).scalar() or 0)
    oldest = (await db.execute(select(func.min(AnalysisJob.created_at)))).scalar()
    next_expiry = (
        (_as_utc(oldest) + timedelta(days=settings.FILE_ANALYSIS_RETENTION_DAYS)).isoformat()
        if oldest is not None else None
    )
    report_entries: list[dict[str, Any]] = []
    index_path = Path(REPORTS_DIR) / "index.json"
    if index_path.exists():
        try:
            data = json.loads(index_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                report_entries = [e for e in data if isinstance(e, dict) and e.get("id")]
        except (OSError, ValueError):
            report_entries = []
    report_dates = [d for d in (_parse_iso(e.get("created_at")) for e in report_entries) if d is not None]
    oldest_report = min(report_dates) if report_dates else None
    return {
        "checked_at": current.isoformat(),
        "policy": {
            "event_retention_days": settings.EVENT_RETENTION_DAYS,
            "malware_retention_days": settings.MALWARE_RETENTION_DAYS,
            "malware_quota_bytes": settings.MALWARE_MAX_TOTAL_BYTES,
            "file_analysis_retention_days": settings.FILE_ANALYSIS_RETENTION_DAYS,
            "file_analysis_quota_bytes": settings.FILE_ANALYSIS_MAX_TOTAL_BYTES,
            "file_analysis_upload_stale_hours": settings.FILE_ANALYSIS_UPLOAD_STALE_HOURS,
            "file_analysis_orphan_grace_hours": settings.FILE_ANALYSIS_UPLOAD_STALE_HOURS,
            "report_retention_days": settings.REPORT_RETENTION_DAYS,
            "object_store_backend": backend,
            "retention_enabled": settings.RETENTION_ENABLED,
            "retention_interval_s": settings.RETENTION_INTERVAL_S,
        },
        "malware": {
            "directory": settings.MALWARE_DIR,
            "used_bytes": malware_used,
            "quota_bytes": settings.MALWARE_MAX_TOTAL_BYTES,
            "files": malware_files,
            "over_quota": malware_used > settings.MALWARE_MAX_TOTAL_BYTES,
            "errors": malware_errors,
        },
        "file_analysis": {
            "backend": backend,
            "used_bytes": fa_used,
            "quota_bytes": settings.FILE_ANALYSIS_MAX_TOTAL_BYTES,
            "over_quota": (fa_used > settings.FILE_ANALYSIS_MAX_TOTAL_BYTES) if fa_used is not None else None,
            "jobs": jobs,
            "next_expiry": next_expiry,
            "error": fa_error,
        },
        "reports": {
            "directory": str(REPORTS_DIR),
            "count": len(report_entries),
            "next_expiry": (
                (oldest_report + timedelta(days=settings.REPORT_RETENTION_DAYS)).isoformat()
                if oldest_report is not None else None
            ),
        },
        "last_cycle": _LAST_CYCLE,
    }


async def enforce_audit_retention(
    db: "AsyncSession",
    *,
    retention_days: int,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """Delete audit rows older than ``retention_days`` and record the count.

    This bounds audit table growth. It is not tamper-proof storage: a DB owner
    can still rewrite rows, so export to an append-only/WORM sink when the
    deployment requires tamper evidence.
    """
    if retention_days < 1:
        raise ValueError("retention_days must be >= 1")
    from sqlalchemy import delete

    from app.models.models import AuditLog
    from app.services.audit import record_audit

    current = _as_utc(now)
    cutoff = current - timedelta(days=retention_days)
    result = await db.execute(delete(AuditLog).where(AuditLog.occurred_at < cutoff))
    deleted = int(result.rowcount or 0)
    if deleted:
        await record_audit(
            db,
            actor="system",
            actor_role="system",
            action="retention.audit.delete",
            target_type="retention",
            target_id="audit",
            detail={"deleted_count": deleted, "retention_days": retention_days},
        )
    return {
        "deleted_audit_rows": deleted,
        "retention_days": retention_days,
        "cutoff": cutoff.isoformat(),
    }


async def run_retention_cycle(
    *,
    now: Optional[datetime] = None,
    session_factory=None,
) -> dict[str, Any]:
    """Run one scheduled cycle across every retained area.

    Areas: attack events (DB), malware files (age + quota), analysis jobs and
    objects (age + quota), stale partial uploads (local store) and report files.
    One failing area does not stop the others; every error is visible in the
    returned report and in the retention metrics.
    """
    global _LAST_CYCLE
    from app.core import metrics
    from app.core.config import settings
    from app.services import object_store
    from app.services.audit import record_audit
    from app.services.report_pro import REPORTS_DIR

    current = _as_utc(now)
    if session_factory is None:
        from app.db.session import AsyncSessionLocal

        session_factory = AsyncSessionLocal

    errors: list[dict[str, Any]] = []

    try:
        async with session_factory() as db:
            event_report = await enforce_event_retention(
                db, retention_days=settings.EVENT_RETENTION_DAYS, now=current
            )
            await db.commit()
    except Exception as exc:
        logger.exception("[retention] event retention failed")
        event_report = {"error": str(exc)[:200], "deleted_events": 0, "deleted_event_ids": []}
        errors.append({"area": "events", "reason": type(exc).__name__})
        metrics.record_retention_error("events", "exception")

    try:
        file_report = prune_malware(
            settings.MALWARE_DIR,
            settings.MALWARE_RETENTION_DAYS,
            settings.MALWARE_MAX_TOTAL_BYTES,
            now=current.timestamp(),
        )
    except Exception as exc:
        logger.exception("[retention] malware retention failed")
        file_report = []
        errors.append({"area": "malware", "reason": type(exc).__name__})
        metrics.record_retention_error("malware", "exception")

    try:
        async with session_factory() as db:
            analysis_report = await enforce_analysis_retention(
                db,
                retention_days=settings.FILE_ANALYSIS_RETENTION_DAYS,
                max_total_bytes=settings.FILE_ANALYSIS_MAX_TOTAL_BYTES,
                now=current,
                orphan_grace_hours=settings.FILE_ANALYSIS_UPLOAD_STALE_HOURS,
            )
            await db.commit()
    except Exception as exc:
        logger.exception("[retention] analysis retention failed")
        analysis_report = {
            "error": str(exc)[:200], "deleted_job_ids": [], "deleted_jobs_age": [],
            "deleted_jobs_quota": [], "deleted_objects": 0, "deleted_bytes": 0,
            "orphan_objects_deleted": [], "orphan_bytes_deleted": 0,
            "errors": [], "quota": {},
        }
        errors.append({"area": "analysis", "reason": type(exc).__name__})
        metrics.record_retention_error("file_analysis", "exception")

    backend = (settings.OBJECT_STORE_BACKEND or "local").strip().lower()
    if backend == "local":
        try:
            partial_report = prune_partial_uploads(
                object_store.local_root(),
                settings.FILE_ANALYSIS_UPLOAD_STALE_HOURS,
                now=current.timestamp(),
            )
        except Exception as exc:
            partial_report = {"deleted": [], "errors": [{"reason": type(exc).__name__}]}
            errors.append({"area": "partial_uploads", "reason": type(exc).__name__})
    else:
        partial_report = {
            "deleted": [], "errors": [],
            "note": "S3 partial multipart uploads require a bucket lifecycle rule (AbortIncompleteMultipartUpload)",
        }

    try:
        report_prune = prune_reports(
            str(REPORTS_DIR), settings.REPORT_RETENTION_DAYS, now=current.timestamp()
        )
    except Exception as exc:
        report_prune = {"deleted": [], "errors": [{"id": "", "reason": type(exc).__name__}], "kept": 0}
        errors.append({"area": "reports", "reason": type(exc).__name__})

    try:
        async with session_factory() as db:
            audit_report = await enforce_audit_retention(
                db, retention_days=settings.AUDIT_RETENTION_DAYS, now=current
            )
            await db.commit()
    except Exception as exc:
        logger.exception("[retention] audit retention failed")
        audit_report = {
            "deleted_audit_rows": 0, "retention_days": settings.AUDIT_RETENTION_DAYS,
            "error": str(exc)[:200],
        }
        errors.append({"area": "audit_retention", "reason": type(exc).__name__})

    try:
        async with session_factory() as db:
            if file_report:
                await record_audit(
                    db, actor="system", actor_role="system", action="retention.malware.delete",
                    target_type="retention", target_id="malware",
                    detail={
                        "deleted_count": len(file_report),
                        "bytes": sum(int(item.get("size") or 0) for item in file_report),
                        "reasons": _count_reasons(file_report),
                    },
                )
            if partial_report["deleted"]:
                await record_audit(
                    db, actor="system", actor_role="system", action="retention.partial_upload.delete",
                    target_type="retention", target_id="file_analysis",
                    detail={
                        "deleted_count": len(partial_report["deleted"]),
                        "bytes": sum(int(item.get("size") or 0) for item in partial_report["deleted"]),
                        "names": [item["name"] for item in partial_report["deleted"]][:20],
                    },
                )
            if report_prune["deleted"]:
                await record_audit(
                    db, actor="system", actor_role="system", action="retention.report.delete",
                    target_type="retention", target_id="reports",
                    detail={
                        "deleted_count": len(report_prune["deleted"]),
                        "deleted_ids": [item["id"] for item in report_prune["deleted"]][:50],
                        "reasons": _count_reasons(report_prune["deleted"]),
                    },
                )
            for item in partial_report["errors"]:
                await record_audit(
                    db, actor="system", actor_role="system", action="retention.error",
                    target_type="retention", target_id="partial_uploads", outcome="error",
                    detail={"area": "partial_uploads", **item},
                )
            for item in report_prune["errors"]:
                await record_audit(
                    db, actor="system", actor_role="system", action="retention.error",
                    target_type="retention", target_id="reports", outcome="error",
                    detail={"area": "reports", **item},
                )
            await db.commit()
    except Exception as exc:
        logger.exception("[retention] audit write failed")
        errors.append({"area": "audit", "reason": type(exc).__name__})

    # Metrics: usage, quota, deletions and errors (all labels from closed sets).
    malware_used, _files, _errs = _dir_usage(settings.MALWARE_DIR)
    metrics.set_samples_storage("malware", malware_used, settings.MALWARE_MAX_TOTAL_BYTES)
    metrics.set_samples_storage(
        "file_analysis",
        analysis_report.get("quota", {}).get("used_bytes"),
        settings.FILE_ANALYSIS_MAX_TOTAL_BYTES,
    )
    if file_report:
        reasons = _count_reasons(file_report)
        metrics.record_retention_deleted("malware", "retention", reasons.get("retention", 0))
        metrics.record_retention_deleted("malware", "quota", reasons.get("quota", 0))
    metrics.record_retention_deleted("file_analysis", "age", len(analysis_report.get("deleted_jobs_age") or []))
    metrics.record_retention_deleted("file_analysis", "quota", len(analysis_report.get("deleted_jobs_quota") or []))
    metrics.record_retention_deleted(
        "file_analysis", "orphan", len(analysis_report.get("orphan_objects_deleted") or [])
    )
    metrics.record_retention_deleted("reports", "retention", len(report_prune["deleted"]))
    metrics.record_retention_deleted("partial_uploads", "retention", len(partial_report["deleted"]))

    report = {
        "run_at": current.isoformat(),
        "events": event_report,
        "malware_files": file_report,
        "analysis": analysis_report,
        "partial_uploads": partial_report,
        "reports": report_prune,
        "audit": audit_report,
        "errors": errors,
    }
    _LAST_CYCLE = report
    metrics.set_retention_last_run(current.timestamp())
    logger.info(
        "[retention] cycle complete: events_deleted={} malware_files={} analysis_jobs={} "
        "reports={} partial_uploads={} errors={}",
        event_report.get("deleted_events", 0),
        len(file_report),
        len(analysis_report.get("deleted_job_ids") or []),
        len(report_prune["deleted"]),
        len(partial_report["deleted"]),
        len(errors) + len(analysis_report.get("errors") or []) + len(report_prune["errors"]) + len(partial_report["errors"]),
    )
    return report


async def retention_worker_loop(
    stop_event: asyncio.Event,
    *,
    interval_s: Optional[float] = None,
    session_factory=None,
) -> None:
    """Run retention at startup and then every RETENTION_INTERVAL_S."""
    from app.core import metrics
    from app.core.config import settings

    interval = float(interval_s if interval_s is not None else settings.RETENTION_INTERVAL_S)
    while not stop_event.is_set():
        try:
            await run_retention_cycle(session_factory=session_factory)
        except Exception as exc:  # pragma: no cover - defensive worker guard
            logger.error("[retention] cycle failed: {}", exc)
            try:
                metrics.record_retention_error("cycle", "exception")
            except Exception:
                pass
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(0.01, interval))
        except asyncio.TimeoutError:
            pass
