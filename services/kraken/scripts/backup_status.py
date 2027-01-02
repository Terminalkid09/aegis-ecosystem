#!/usr/bin/env python3
"""Backup status tracking and RPO evaluation for Kraken backups.

``scripts/backup.sh`` writes a small JSON status file after every attempt
(atomic replace, no secrets).  The status records the schedule, RPO target,
last attempt, last successful verified backup with per-archive hashes/sizes,
coverage (database, config, local storage, S3) and the last error code/stage.

``evaluate_backup_status`` is shared by the CLI (for cron/alerting wrappers) and
``GET /api/v1/ops/backup-status``.  It fails closed when the status file is
missing or invalid, when a recorded archive or checksum sidecar is missing or
mismatched, when the last attempt failed, or when the age of the last valid
backup exceeds the RPO target.

CLI exit codes for ``check``:
    0  ok
    1  stale (last valid backup older than the RPO target)
    2  never_run (no successful backup recorded)
    3  failed (the last attempt failed; last success may still be within RPO)
    4  invalid (status file, archive or checksum validation failed)

Usage:
    python backup_status.py record-success --status-file ... --archive-dir ...
        --timestamp 20261226_020000 --started-at ... --finished-at ...
        --duration-seconds 12.3 --attempt 1 --rpo-target-seconds 86400
        --schedule "0 2 * * *" --storage-mode archive --s3-mode included
    python backup_status.py record-failure --status-file ...
        --started-at ... --finished-at ... --duration-seconds 1.2 --attempt 1
        --error-stage database_dump --error-code db_dump_failed
    python backup_status.py check --status-file [--rpo-target-seconds N]
        [--archive-dir DIR] [--now ISO] [--verify-content]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

STATUS_FORMAT = "kraken-backup-status-v1"
DEFAULT_RPO_SECONDS = 86400
DEFAULT_SCHEDULE = "0 2 * * *"
ARCHIVE_PREFIXES = {
    "database": ("kraken_backup_", ".sql.gz.gpg"),
    "config": ("kraken_config_", ".tar.gz.gpg"),
    "storage": ("kraken_storage_", ".tar.gz.gpg"),
    "s3": ("kraken_s3_", ".tar.gz.gpg"),
}
STORAGE_MODES = ("not_configured", "in_config", "archive", "archive_and_in_config")
S3_MODES = ("skipped_backend_local", "included")
EXIT_CODES = {"ok": 0, "stale": 1, "never_run": 2, "failed": 3, "invalid": 4}
SAFE_ERROR_MESSAGES = {
    "backup_failed": "backup failed",
    "db_dump_failed": "database dump failed",
    "config_backup_failed": "configuration backup failed",
    "storage_backup_failed": "local storage backup failed",
    "storage_path_missing": "configured storage path is missing",
    "s3_export_failed": "S3 object export failed",
    "archive_verify_failed": "backup archive checksum verification failed",
    "status_write_failed": "backup status could not be recorded",
    "preflight_failed": "backup preflight failed",
    "retention_failed": "backup retention cleanup failed",
}
_SAFE_TOKEN = re.compile(r"^[a-z0-9_.-]{1,64}$")
_HEX64 = set("0123456789abcdef")


class BackupStatusError(RuntimeError):
    """Status recording or evaluation could not be completed safely."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise BackupStatusError("timestamp is missing")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise BackupStatusError("timestamp is invalid") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _format_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _now_dt(now: Any = None) -> datetime:
    if now is None:
        return _utcnow()
    if isinstance(now, datetime):
        return now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc)
    if isinstance(now, (int, float)):
        return datetime.fromtimestamp(float(now), tz=timezone.utc)
    return _parse_time(now)


def _safe_token(value: str, fallback: str) -> str:
    text = str(value or "").strip().lower()
    return text if _SAFE_TOKEN.match(text) else fallback


def archive_name(kind: str, timestamp: str) -> str:
    try:
        prefix, suffix = ARCHIVE_PREFIXES[kind]
    except KeyError as exc:
        raise BackupStatusError(f"unknown archive kind: {kind}") from exc
    return f"{prefix}{timestamp}{suffix}"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def read_checksum_sidecar(archive: Path) -> tuple[str, str]:
    """Return ``(sha256, recorded_name)`` from ``<archive>.sha256``.

    New sidecars store only the archive basename; GNU coreutils may prefix the
    name with ``*`` in binary mode and legacy Windows sidecars may escape a
    path with a leading backslash.
    """
    sidecar = Path(f"{archive}.sha256")
    try:
        info = sidecar.lstat()
    except OSError as exc:
        raise BackupStatusError(f"checksum sidecar missing for {archive.name}") from exc
    if sidecar.is_symlink() or not sidecar.is_file():
        raise BackupStatusError(f"checksum sidecar is not a regular file for {archive.name}")
    del info
    try:
        lines = [line.strip() for line in sidecar.read_text(encoding="utf-8").splitlines() if line.strip()]
    except OSError as exc:
        raise BackupStatusError(f"checksum sidecar is unreadable for {archive.name}") from exc
    if len(lines) != 1:
        raise BackupStatusError(f"checksum sidecar has an unexpected format for {archive.name}")
    parts = lines[0].split()
    if len(parts) != 2:
        raise BackupStatusError(f"checksum sidecar has an unexpected format for {archive.name}")
    recorded_hash = parts[0].lstrip("\\").lower()
    recorded_name = parts[1].lstrip("*\\")
    if len(recorded_hash) != 64 or any(c not in _HEX64 for c in recorded_hash):
        raise BackupStatusError(f"checksum sidecar hash is invalid for {archive.name}")
    return recorded_hash, recorded_name


def verify_archive(archive: Path, *, expected_sha256: Optional[str] = None,
                   expected_size: Optional[int] = None,
                   verify_content: bool = True) -> dict[str, Any]:
    """Validate an archive against its sidecar and optional recorded values."""
    path = Path(archive)
    try:
        info = path.lstat()
    except OSError as exc:
        raise BackupStatusError(f"archive missing: {path.name}") from exc
    if path.is_symlink() or not path.is_file():
        raise BackupStatusError(f"archive is not a regular file: {path.name}")
    size = int(info.st_size)
    if expected_size is not None and size != int(expected_size):
        raise BackupStatusError(f"archive size mismatch: {path.name}")
    sidecar_hash, sidecar_name = read_checksum_sidecar(path)
    if sidecar_name != path.name:
        raise BackupStatusError(f"checksum sidecar is not portable: {path.name}")
    if expected_sha256 is not None and sidecar_hash != expected_sha256:
        raise BackupStatusError(f"checksum sidecar differs from status: {path.name}")
    if verify_content:
        actual = _sha256_file(path)
        if actual != sidecar_hash:
            raise BackupStatusError(f"archive checksum mismatch: {path.name}")
    return {"sha256": sidecar_hash, "size_bytes": size}


def _status_file_permissions() -> tuple[int, Optional[int]]:
    """Return ``(mode, gid)`` for the status file; only 0600/0640 are allowed.

    The packaged stack mounts the status file read-only into the API container
    (different UID) and sets ``BACKUP_STATUS_FILE_MODE=0640`` plus
    ``BACKUP_STATUS_GROUP_GID=1000``. Any other value falls back to 0600 so
    the file never becomes world-readable.
    """
    raw_mode = os.environ.get("BACKUP_STATUS_FILE_MODE", "0600").strip()
    mode = 0o640 if raw_mode == "0640" else 0o600
    raw_gid = os.environ.get("BACKUP_STATUS_GROUP_GID", "").strip()
    gid: Optional[int] = int(raw_gid) if raw_gid.isdigit() else None
    return mode, gid


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode, gid = _status_file_permissions()
    descriptor, temp_name = tempfile.mkstemp(prefix=".backup-status.", suffix=".tmp", dir=str(path.parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_path, mode)
            if gid is not None and hasattr(os, "chown") and getattr(os, "geteuid", lambda: 1)() == 0:
                os.chown(temp_path, -1, gid)
        except OSError:
            pass
        os.replace(temp_path, path)
    except Exception:
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise


def _load_status_file(path: Path) -> Optional[dict[str, Any]]:
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise BackupStatusError("status file is unreadable") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BackupStatusError("status file is not valid JSON") from exc
    if not isinstance(data, dict) or data.get("format") != STATUS_FORMAT:
        raise BackupStatusError("status file has an unsupported format")
    return data


def _rpo_block(target_seconds: int, schedule: str) -> dict[str, Any]:
    if int(target_seconds) <= 0:
        raise BackupStatusError("RPO target must be positive")
    return {
        "target_seconds": int(target_seconds),
        "schedule": str(schedule or DEFAULT_SCHEDULE),
    }


def record_success(*, status_file: str | Path, archive_dir: str | Path, timestamp: str,
                   started_at: str, finished_at: str, duration_seconds: float,
                   attempt: int, rpo_target_seconds: int, schedule: str,
                   storage_mode: str, s3_mode: str) -> dict[str, Any]:
    """Validate the completed archives and atomically record a successful run."""
    status_path = Path(status_file)
    archives_dir = Path(archive_dir)
    if storage_mode not in STORAGE_MODES:
        raise BackupStatusError("invalid storage coverage mode")
    if s3_mode not in S3_MODES:
        raise BackupStatusError("invalid S3 coverage mode")
    if not re.match(r"^[0-9A-Za-z_.-]{1,64}$", str(timestamp or "")):
        raise BackupStatusError("invalid backup timestamp")
    finished_dt = _parse_time(finished_at)
    started_dt = _parse_time(started_at)
    if finished_dt < started_dt:
        raise BackupStatusError("finished_at precedes started_at")
    if float(duration_seconds) < 0:
        raise BackupStatusError("duration_seconds must not be negative")
    rpo = _rpo_block(rpo_target_seconds, schedule)

    required = ["database", "config"]
    if storage_mode in ("archive", "archive_and_in_config"):
        required.append("storage")
    s3_expected = s3_mode == "included"
    if s3_expected:
        required.append("s3")

    archives: list[dict[str, Any]] = []
    coverage: dict[str, Any] = {}
    for kind in required:
        name = archive_name(kind, timestamp)
        verified = verify_archive(archives_dir / name, verify_content=True)
        entry = {
            "kind": kind,
            "file": name,
            "sha256": verified["sha256"],
            "size_bytes": verified["size_bytes"],
        }
        archives.append(entry)
    by_kind = {item["kind"]: item for item in archives}
    coverage["database"] = {"included": True, "file": by_kind["database"]["file"]}
    coverage["config"] = {"included": True, "file": by_kind["config"]["file"]}
    coverage["storage_local"] = {
        "included": True,
        "mode": storage_mode,
        "file": by_kind["storage"]["file"] if "storage" in by_kind else None,
    }
    coverage["s3"] = {
        "expected": s3_expected,
        "included": s3_expected,
        "mode": s3_mode,
        "file": by_kind["s3"]["file"] if "s3" in by_kind else None,
    }
    status = {
        "format": STATUS_FORMAT,
        "updated_at": _format_time(_utcnow()),
        "rpo": rpo,
        "last_attempt": {
            "status": "success",
            "started_at": _format_time(started_dt),
            "finished_at": _format_time(finished_dt),
            "duration_seconds": round(float(duration_seconds), 3),
            "attempt": int(attempt),
            "error_stage": None,
            "error_code": None,
            "error_message": None,
        },
        "last_success": {
            "started_at": _format_time(started_dt),
            "finished_at": _format_time(finished_dt),
            "duration_seconds": round(float(duration_seconds), 3),
            "archives": archives,
            "coverage": coverage,
            "checksums_verified": True,
        },
        "consecutive_failures": 0,
    }
    _atomic_write_json(status_path, status)
    return status


def record_failure(*, status_file: str | Path, started_at: str, finished_at: str,
                   duration_seconds: float, attempt: int, rpo_target_seconds: int,
                   schedule: str, error_stage: str, error_code: str) -> dict[str, Any]:
    """Record a failed attempt without discarding the previous valid backup."""
    status_path = Path(status_file)
    try:
        existing = _load_status_file(status_path)
    except BackupStatusError:
        existing = None
    base: dict[str, Any] = existing if isinstance(existing, dict) else {
        "format": STATUS_FORMAT,
        "rpo": _rpo_block(rpo_target_seconds, schedule),
        "last_attempt": None,
        "last_success": None,
        "consecutive_failures": 0,
    }
    previous = base.get("last_attempt")
    previous_failures = int(base.get("consecutive_failures") or 0)
    consecutive = previous_failures + 1 if isinstance(previous, dict) and previous.get("status") == "failed" else 1
    if existing is None:
        base["rpo"] = _rpo_block(rpo_target_seconds, schedule)
    started_dt = _parse_time(started_at)
    finished_dt = _parse_time(finished_at)
    if finished_dt < started_dt:
        raise BackupStatusError("finished_at precedes started_at")
    if float(duration_seconds) < 0:
        raise BackupStatusError("duration_seconds must not be negative")
    code = _safe_token(error_code, "backup_failed")
    stage = _safe_token(error_stage, "unknown")
    status = {
        **base,
        "format": STATUS_FORMAT,
        "updated_at": _format_time(_utcnow()),
        "last_attempt": {
            "status": "failed",
            "started_at": _format_time(started_dt),
            "finished_at": _format_time(finished_dt),
            "duration_seconds": round(float(duration_seconds), 3),
            "attempt": int(attempt),
            "error_stage": stage,
            "error_code": code,
            "error_message": SAFE_ERROR_MESSAGES.get(code, "backup failed"),
        },
        "consecutive_failures": consecutive,
    }
    _atomic_write_json(status_path, status)
    return status


def _validate_last_success(last_success: Any, archives_dir: Path,
                           verify_checksums: bool) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    details: dict[str, Any] = {
        "mode": "content" if verify_checksums else "sidecar+size",
        "checked": False,
        "errors": errors,
    }
    if not isinstance(last_success, dict):
        errors.append("last_success_invalid")
        return details, errors
    try:
        finished_dt = _parse_time(last_success.get("finished_at"))
        started_dt = _parse_time(last_success.get("started_at"))
        if finished_dt < started_dt:
            raise BackupStatusError("finished_at precedes started_at")
    except BackupStatusError:
        errors.append("last_success_timestamp_invalid")
        return details, errors
    archives = last_success.get("archives")
    if not isinstance(archives, list) or not archives:
        errors.append("archives_missing")
        return details, errors
    coverage = last_success.get("coverage")
    if not isinstance(coverage, dict):
        errors.append("coverage_missing")
        coverage = {}
    seen: dict[str, dict[str, Any]] = {}
    for entry in archives:
        if not isinstance(entry, dict):
            errors.append("archive_entry_invalid")
            continue
        kind = entry.get("kind")
        name = entry.get("file")
        if kind not in ARCHIVE_PREFIXES or not isinstance(name, str) or "/" in name or "\\" in name:
            errors.append("archive_entry_invalid")
            continue
        if kind in seen:
            errors.append(f"archive_duplicate:{kind}")
            continue
        seen[kind] = entry
        size = entry.get("size_bytes")
        sha = entry.get("sha256")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            errors.append(f"archive_size_invalid:{kind}")
            continue
        if not isinstance(sha, str) or len(sha) != 64 or any(c not in _HEX64 for c in sha):
            errors.append(f"archive_hash_invalid:{kind}")
            continue
        try:
            verify_archive(archives_dir / name, expected_sha256=sha,
                           expected_size=size, verify_content=verify_checksums)
        except BackupStatusError as exc:
            message = str(exc)
            if "missing" in message:
                errors.append(f"archive_missing:{kind}")
            elif "size mismatch" in message:
                errors.append(f"archive_size_mismatch:{kind}")
            elif "checksum" in message or "sidecar" in message:
                errors.append(f"archive_checksum_mismatch:{kind}")
            else:
                errors.append(f"archive_invalid:{kind}")
    for required_kind in ("database", "config"):
        if required_kind not in seen:
            errors.append(f"coverage_missing:{required_kind}")
    storage = coverage.get("storage_local") if isinstance(coverage.get("storage_local"), dict) else {}
    if isinstance(storage.get("mode"), str) and storage["mode"] in ("archive", "archive_and_in_config"):
        if "storage" not in seen:
            errors.append("coverage_missing:storage")
    s3 = coverage.get("s3") if isinstance(coverage.get("s3"), dict) else {}
    if s3.get("expected") is True and "s3" not in seen:
        errors.append("coverage_missing:s3")
    if s3.get("expected") is True and s3.get("included") is not True:
        errors.append("coverage_s3_not_included")
    details["checked"] = not errors
    seen_kinds = sorted(seen)
    details["verified_archives"] = seen_kinds
    return details, errors


def evaluate_backup_status(status_file: str | Path, *, rpo_target_seconds: Optional[int] = None,
                           now: Any = None, verify_checksums: bool = False,
                           archive_dir: Optional[str | Path] = None) -> dict[str, Any]:
    """Evaluate backup freshness, last failure and archive/checksum validity."""
    status_path = Path(status_file)
    archive_root = Path(archive_dir) if archive_dir is not None else status_path.parent
    now_dt = _now_dt(now)
    target_override = None
    if rpo_target_seconds is not None:
        try:
            target_override = int(rpo_target_seconds)
        except (TypeError, ValueError):
            target_override = -1
        if target_override <= 0:
            return {
                "checked_at": _format_time(now_dt),
                "state": "invalid",
                "alert": True,
                "alert_reasons": ["invalid_rpo_target"],
                "rpo_target_seconds": None,
                "rpo_exceeded": None,
                "age_seconds": None,
                "last_attempt_failed": False,
                "consecutive_failures": 0,
                "status_file_present": status_path.exists(),
                "validation_errors": ["invalid_rpo_target"],
            }
    try:
        status = _load_status_file(status_path)
    except BackupStatusError as exc:
        return {
            "checked_at": _format_time(now_dt),
            "state": "invalid",
            "alert": True,
            "alert_reasons": ["invalid_status"],
            "rpo_target_seconds": target_override,
            "rpo_exceeded": None,
            "age_seconds": None,
            "last_attempt_failed": False,
            "consecutive_failures": 0,
            "status_file_present": True,
            "validation_errors": ["invalid_status"],
            "message": str(exc),
        }
    if status is None:
        return {
            "checked_at": _format_time(now_dt),
            "state": "never_run",
            "alert": True,
            "alert_reasons": ["status_file_missing"],
            "rpo_target_seconds": target_override if target_override is not None else DEFAULT_RPO_SECONDS,
            "rpo_exceeded": None,
            "age_seconds": None,
            "last_success_at": None,
            "last_success": None,
            "last_attempt": None,
            "last_attempt_failed": False,
            "consecutive_failures": 0,
            "coverage": None,
            "schedule": None,
            "status_file_present": False,
            "validation_errors": [],
            "message": "no backup status file found; no successful backup is recorded",
        }

    stored_rpo = status.get("rpo") if isinstance(status.get("rpo"), dict) else {}
    try:
        stored_target = int(stored_rpo.get("target_seconds") or DEFAULT_RPO_SECONDS)
        if stored_target <= 0:
            raise ValueError
    except (TypeError, ValueError):
        stored_target = DEFAULT_RPO_SECONDS
    target = target_override if target_override is not None else stored_target
    schedule = stored_rpo.get("schedule") or DEFAULT_SCHEDULE
    last_success = status.get("last_success")
    last_attempt = status.get("last_attempt")
    consecutive = status.get("consecutive_failures")
    if not isinstance(consecutive, int) or isinstance(consecutive, bool) or consecutive < 0:
        consecutive = 0
    last_attempt_failed = isinstance(last_attempt, dict) and last_attempt.get("status") == "failed"

    validation_errors: list[str] = []
    checksum_details: dict[str, Any] = {"mode": "content" if verify_checksums else "sidecar+size",
                                        "checked": False, "errors": []}
    age_seconds: Optional[float] = None
    last_success_at: Optional[str] = None
    coverage = None
    if last_success is not None:
        checksum_details, validation_errors = _validate_last_success(
            last_success, archive_root, verify_checksums
        )
        if not validation_errors and isinstance(last_success, dict):
            last_success_at = last_success.get("finished_at")
            try:
                finished_dt = _parse_time(last_success.get("finished_at"))
                age_seconds = round(max(0.0, (now_dt - finished_dt).total_seconds()), 3)
            except BackupStatusError:
                validation_errors.append("last_success_timestamp_invalid")
            coverage = last_success.get("coverage")
    rpo_exceeded = bool(age_seconds is not None and age_seconds > target)
    if validation_errors:
        state = "invalid"
        reasons = ["invalid_backup_state"]
        if rpo_exceeded:
            reasons.append("rpo_target_exceeded")
    elif last_attempt_failed:
        state = "failed"
        reasons = ["last_attempt_failed"]
        if last_success is None:
            reasons.append("never_run")
        if rpo_exceeded:
            reasons.append("rpo_target_exceeded")
    elif last_success is None:
        state = "never_run"
        reasons = ["never_run"]
    elif rpo_exceeded:
        state = "stale"
        reasons = ["rpo_target_exceeded"]
    else:
        state = "ok"
        reasons = []

    return {
        "checked_at": _format_time(now_dt),
        "state": state,
        "alert": state != "ok",
        "alert_reasons": reasons,
        "rpo_target_seconds": target,
        "rpo_exceeded": rpo_exceeded,
        "age_seconds": age_seconds,
        "last_success_at": last_success_at,
        "last_success": last_success,
        "last_attempt": last_attempt,
        "last_attempt_failed": last_attempt_failed,
        "consecutive_failures": consecutive,
        "coverage": coverage,
        "schedule": schedule,
        "status_file_present": True,
        "validation_errors": validation_errors,
        "checksum_validation": checksum_details,
        "rpo": {
            "target_seconds": target,
            "schedule": schedule,
            "age_seconds": age_seconds,
            "exceeded": rpo_exceeded,
        },
    }


def _emit_result(result: dict[str, Any]) -> int:
    print(json.dumps(result, indent=2, sort_keys=True, default=str))
    return EXIT_CODES.get(result.get("state", "invalid"), 4)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Kraken backup status helper")
    sub = parser.add_subparsers(dest="command", required=True)

    success = sub.add_parser("record-success", help="validate archives and record a successful backup")
    success.add_argument("--status-file", required=True)
    success.add_argument("--archive-dir", required=True)
    success.add_argument("--timestamp", required=True)
    success.add_argument("--started-at", required=True)
    success.add_argument("--finished-at", required=True)
    success.add_argument("--duration-seconds", required=True, type=float)
    success.add_argument("--attempt", type=int, default=1)
    success.add_argument("--rpo-target-seconds", type=int, default=DEFAULT_RPO_SECONDS)
    success.add_argument("--schedule", default=DEFAULT_SCHEDULE)
    success.add_argument("--storage-mode", choices=STORAGE_MODES, required=True)
    success.add_argument("--s3-mode", choices=S3_MODES, required=True)

    failure = sub.add_parser("record-failure", help="record a failed backup attempt")
    failure.add_argument("--status-file", required=True)
    failure.add_argument("--started-at", required=True)
    failure.add_argument("--finished-at", required=True)
    failure.add_argument("--duration-seconds", required=True, type=float)
    failure.add_argument("--attempt", type=int, default=1)
    failure.add_argument("--rpo-target-seconds", type=int, default=DEFAULT_RPO_SECONDS)
    failure.add_argument("--schedule", default=DEFAULT_SCHEDULE)
    failure.add_argument("--error-stage", required=True)
    failure.add_argument("--error-code", required=True)

    check = sub.add_parser("check", help="evaluate backup health and RPO age")
    check.add_argument("--status-file", required=True)
    check.add_argument("--archive-dir", default=None)
    check.add_argument("--rpo-target-seconds", type=int, default=None)
    check.add_argument("--now", default=None)
    check.add_argument("--verify-content", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "record-success":
            record_success(
                status_file=args.status_file, archive_dir=args.archive_dir,
                timestamp=args.timestamp, started_at=args.started_at,
                finished_at=args.finished_at, duration_seconds=args.duration_seconds,
                attempt=args.attempt, rpo_target_seconds=args.rpo_target_seconds,
                schedule=args.schedule, storage_mode=args.storage_mode, s3_mode=args.s3_mode,
            )
            return 0
        if args.command == "record-failure":
            record_failure(
                status_file=args.status_file, started_at=args.started_at,
                finished_at=args.finished_at, duration_seconds=args.duration_seconds,
                attempt=args.attempt, rpo_target_seconds=args.rpo_target_seconds,
                schedule=args.schedule, error_stage=args.error_stage,
                error_code=args.error_code,
            )
            return 0
        result = evaluate_backup_status(
            args.status_file, rpo_target_seconds=args.rpo_target_seconds,
            now=args.now, verify_checksums=args.verify_content,
            archive_dir=args.archive_dir,
        )
        return _emit_result(result)
    except BackupStatusError as exc:
        print(f"backup-status: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # defensive: never print environment or secrets
        print(f"backup-status: unexpected error: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
