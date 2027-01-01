"""Backup status tracking, RPO evaluation and backup-status API tests."""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import backup_status as bs  # noqa: E402

SECRET = "super-secret-backup-value-never-in-status"


def _write_archive(directory: Path, name: str, payload: bytes, *, bad_sidecar: bool = False,
                   sidecar_name: str | None = None) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    archive = directory / name
    archive.write_bytes(payload)
    digest = hashlib.sha256(payload if not bad_sidecar else payload + b"x").hexdigest()
    recorded = sidecar_name or name
    Path(f"{archive}.sha256").write_text(f"{digest}  {recorded}\n", encoding="utf-8", newline="\n")
    return archive


def _record_fixture(tmp_path: Path, *, storage_mode: str = "archive",
                    s3_mode: str = "included", finished_at: datetime | None = None,
                    started_at: datetime | None = None):
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = "20261226_020000"
    _write_archive(backup_dir, bs.archive_name("database", ts), b"db-archive")
    _write_archive(backup_dir, bs.archive_name("config", ts), b"config-archive")
    if storage_mode in ("archive", "archive_and_in_config"):
        _write_archive(backup_dir, bs.archive_name("storage", ts), b"storage-archive")
    if s3_mode == "included":
        _write_archive(backup_dir, bs.archive_name("s3", ts), b"s3-archive")
    finished = finished_at or datetime(2026, 12, 26, 2, 0, 10, tzinfo=timezone.utc)
    started = started_at or finished - timedelta(seconds=10)
    status_file = backup_dir / "kraken_backup_status.json"
    bs.record_success(
        status_file=status_file, archive_dir=backup_dir, timestamp=ts,
        started_at=bs._format_time(started), finished_at=bs._format_time(finished),
        duration_seconds=10.0, attempt=1, rpo_target_seconds=86400,
        schedule="0 2 * * *", storage_mode=storage_mode, s3_mode=s3_mode,
    )
    return backup_dir, status_file, finished


def test_evaluate_missing_status_is_never_run_alert(tmp_path):
    result = bs.evaluate_backup_status(tmp_path / "missing.json")
    assert result["state"] == "never_run"
    assert result["alert"] is True
    assert result["alert_reasons"] == ["status_file_missing"]
    assert result["status_file_present"] is False
    assert result["last_success"] is None
    assert bs.EXIT_CODES[result["state"]] == 2


def test_evaluate_invalid_status_file_fails_closed(tmp_path):
    status = tmp_path / "status.json"
    status.write_text("{not-json", encoding="utf-8")
    result = bs.evaluate_backup_status(status)
    assert result["state"] == "invalid"
    assert result["alert"] is True
    assert result["alert_reasons"] == ["invalid_status"]
    assert result["validation_errors"] == ["invalid_status"]
    assert SECRET not in json.dumps(result)


def test_record_success_and_evaluate_ok_with_full_coverage(tmp_path):
    backup_dir, status_file, finished = _record_fixture(tmp_path)
    now = finished + timedelta(seconds=5)
    result = bs.evaluate_backup_status(status_file, now=now, verify_checksums=True)
    assert result["state"] == "ok"
    assert result["alert"] is False
    assert result["alert_reasons"] == []
    assert result["rpo_target_seconds"] == 86400
    assert result["rpo_exceeded"] is False
    assert result["age_seconds"] == 5.0
    assert result["last_attempt_failed"] is False
    assert result["consecutive_failures"] == 0
    assert result["coverage"]["database"]["included"] is True
    assert result["coverage"]["config"]["included"] is True
    assert result["coverage"]["storage_local"]["mode"] == "archive"
    assert result["coverage"]["s3"]["expected"] is True
    assert result["coverage"]["s3"]["included"] is True
    assert result["checksum_validation"]["checked"] is True
    assert result["checksum_validation"]["verified_archives"] == ["config", "database", "s3", "storage"]
    assert result["schedule"] == "0 2 * * *"
    assert result["rpo"]["exceeded"] is False
    assert SECRET not in json.dumps(result)
    status_data = json.loads(status_file.read_text(encoding="utf-8"))
    assert status_data["format"] == bs.STATUS_FORMAT
    assert status_data["last_attempt"]["status"] == "success"
    assert status_data["last_success"]["checksums_verified"] is True
    assert SECRET not in status_file.read_text(encoding="utf-8")
    assert (backup_dir / bs.archive_name("database", "20261226_020000")).exists()


def test_record_success_local_storage_modes(tmp_path):
    for storage_mode, expect_archive in (
        ("not_configured", False),
        ("in_config", False),
        ("archive_and_in_config", True),
    ):
        backup_dir, status_file, finished = _record_fixture(
            tmp_path / storage_mode, storage_mode=storage_mode,
            s3_mode="skipped_backend_local",
        )
        result = bs.evaluate_backup_status(status_file, now=finished + timedelta(seconds=5))
        assert result["state"] == "ok", storage_mode
        assert result["coverage"]["storage_local"]["mode"] == storage_mode
        assert result["coverage"]["s3"]["expected"] is False
        archive = backup_dir / bs.archive_name("storage", "20261226_020000")
        assert archive.exists() is expect_archive


def test_evaluate_stale_when_last_valid_backup_exceeds_rpo(tmp_path):
    _, status_file, finished = _record_fixture(tmp_path)
    now = finished + timedelta(seconds=86401)
    result = bs.evaluate_backup_status(status_file, now=now)
    assert result["state"] == "stale"
    assert result["alert"] is True
    assert result["alert_reasons"] == ["rpo_target_exceeded"]
    assert result["rpo_exceeded"] is True
    assert result["age_seconds"] == 86401.0


def test_evaluate_target_override_and_invalid_target(tmp_path):
    _, status_file, finished = _record_fixture(tmp_path)
    result = bs.evaluate_backup_status(
        status_file, now=finished + timedelta(seconds=120), rpo_target_seconds=60,
    )
    assert result["state"] == "stale"
    assert result["rpo_target_seconds"] == 60
    bad = bs.evaluate_backup_status(status_file, rpo_target_seconds=0)
    assert bad["state"] == "invalid"
    assert bad["alert_reasons"] == ["invalid_rpo_target"]


def test_record_failure_preserves_last_success_and_recovery_resets_counter(tmp_path):
    backup_dir, status_file, finished = _record_fixture(tmp_path)
    started_fail = bs._format_time(finished + timedelta(minutes=1))
    finished_fail = bs._format_time(finished + timedelta(minutes=1, seconds=3))
    failure = bs.record_failure(
        status_file=status_file, started_at=started_fail, finished_at=finished_fail,
        duration_seconds=3.0, attempt=1, rpo_target_seconds=86400,
        schedule="0 2 * * *", error_stage="s3_export", error_code="s3_export_failed",
    )
    assert failure["last_attempt"]["status"] == "failed"
    assert failure["last_attempt"]["error_code"] == "s3_export_failed"
    assert failure["last_attempt"]["error_stage"] == "s3_export"
    assert failure["last_attempt"]["error_message"] == "S3 object export failed"
    assert failure["last_success"]["finished_at"] == bs._format_time(finished)
    assert failure["consecutive_failures"] == 1
    result = bs.evaluate_backup_status(status_file, now=finished + timedelta(minutes=2))
    assert result["state"] == "failed"
    assert result["alert"] is True
    assert result["alert_reasons"] == ["last_attempt_failed"]
    assert result["last_attempt_failed"] is True
    assert result["last_success"] is not None
    assert result["age_seconds"] == 120.0

    # A second failed attempt counts consecutive failures and a stale success
    # reports both the failure and the exceeded target.
    bs.record_failure(
        status_file=status_file,
        started_at=bs._format_time(finished + timedelta(seconds=86500)),
        finished_at=bs._format_time(finished + timedelta(seconds=86502)),
        duration_seconds=2.0, attempt=2, rpo_target_seconds=86400,
        schedule="0 2 * * *", error_stage="database_dump", error_code="db_dump_failed",
    )
    stale_failed = bs.evaluate_backup_status(
        status_file, now=finished + timedelta(seconds=86510),
    )
    assert stale_failed["state"] == "failed"
    assert stale_failed["consecutive_failures"] == 2
    assert stale_failed["rpo_exceeded"] is True
    assert set(stale_failed["alert_reasons"]) == {"last_attempt_failed", "rpo_target_exceeded"}

    # Recovery: a new successful backup clears the failure state.
    ts = "20261226_030000"
    _write_archive(backup_dir, bs.archive_name("database", ts), b"db2")
    _write_archive(backup_dir, bs.archive_name("config", ts), b"config2")
    _write_archive(backup_dir, bs.archive_name("storage", ts), b"storage2")
    _write_archive(backup_dir, bs.archive_name("s3", ts), b"s32")
    recovered_at = finished + timedelta(seconds=87000)
    bs.record_success(
        status_file=status_file, archive_dir=backup_dir, timestamp=ts,
        started_at=bs._format_time(recovered_at - timedelta(seconds=30)),
        finished_at=bs._format_time(recovered_at),
        duration_seconds=30.0, attempt=3, rpo_target_seconds=86400,
        schedule="0 2 * * *", storage_mode="archive", s3_mode="included",
    )
    recovered = bs.evaluate_backup_status(status_file, now=recovered_at + timedelta(seconds=1))
    assert recovered["state"] == "ok"
    assert recovered["alert"] is False
    assert recovered["consecutive_failures"] == 0
    assert recovered["last_attempt_failed"] is False


def test_failure_without_previous_success_is_failed_never_run(tmp_path):
    status_file = tmp_path / "kraken_backup_status.json"
    bs.record_failure(
        status_file=status_file, started_at="2026-12-26T02:00:00Z",
        finished_at="2026-12-26T02:00:02Z", duration_seconds=2.0, attempt=1,
        rpo_target_seconds=86400, schedule="0 2 * * *",
        error_stage="database_dump", error_code="db_dump_failed",
    )
    result = bs.evaluate_backup_status(status_file)
    assert result["state"] == "failed"
    assert "never_run" in result["alert_reasons"]
    assert result["last_success"] is None
    assert result["consecutive_failures"] == 1


def test_record_failure_sanitizes_error_tokens_and_ignores_corrupt_status(tmp_path):
    status_file = tmp_path / "kraken_backup_status.json"
    status_file.write_text('{"format":"wrong"}', encoding="utf-8")
    result = bs.record_failure(
        status_file=status_file, started_at="2026-12-26T02:00:00Z",
        finished_at="2026-12-26T02:00:01Z", duration_seconds=1.0, attempt=1,
        rpo_target_seconds=86400, schedule="0 2 * * *",
        error_stage=f"stage {SECRET} !!!", error_code=f"code {SECRET} !!!",
    )
    assert result["last_attempt"]["error_stage"] == "unknown"
    assert result["last_attempt"]["error_code"] == "backup_failed"
    assert SECRET not in status_file.read_text(encoding="utf-8")
    assert SECRET not in json.dumps(result)


def test_record_success_rejects_bad_sidecar_or_missing_archive_without_writing(tmp_path):
    status_file = tmp_path / "kraken_backup_status.json"
    archive_dir = tmp_path / "backups"
    ts = "20261226_020000"
    _write_archive(archive_dir, bs.archive_name("database", ts), b"db", bad_sidecar=True)
    _write_archive(archive_dir, bs.archive_name("config", ts), b"config")
    with pytest.raises(bs.BackupStatusError, match="checksum mismatch"):
        bs.record_success(
            status_file=status_file, archive_dir=archive_dir, timestamp=ts,
            started_at="2026-12-26T02:00:00Z", finished_at="2026-12-26T02:00:05Z",
            duration_seconds=5.0, attempt=1, rpo_target_seconds=86400,
            schedule="0 2 * * *", storage_mode="not_configured",
            s3_mode="skipped_backend_local",
        )
    assert not status_file.exists()

    # Missing the required S3 archive fails validation.
    _write_archive(archive_dir, bs.archive_name("database", ts), b"db")
    with pytest.raises(bs.BackupStatusError, match="archive missing"):
        bs.record_success(
            status_file=status_file, archive_dir=archive_dir, timestamp=ts,
            started_at="2026-12-26T02:00:00Z", finished_at="2026-12-26T02:00:05Z",
            duration_seconds=5.0, attempt=1, rpo_target_seconds=86400,
            schedule="0 2 * * *", storage_mode="not_configured", s3_mode="included",
        )
    assert not status_file.exists()


def test_evaluate_detects_missing_partial_and_tampered_archives(tmp_path):
    backup_dir, status_file, finished = _record_fixture(tmp_path)
    status_data = json.loads(status_file.read_text(encoding="utf-8"))
    s3_entry = next(item for item in status_data["last_success"]["archives"] if item["kind"] == "s3")
    s3_archive = backup_dir / s3_entry["file"]
    original = b"s3-archive"
    sidecar = Path(f"{s3_archive}.sha256")
    good_sidecar = sidecar.read_text(encoding="utf-8")

    # Same size, changed content, unchanged sidecar: quick mode checks the
    # sidecar hash and size, explicit content verification catches the tamper.
    s3_archive.write_bytes(b"Y" * len(original))
    quick_same_size = bs.evaluate_backup_status(status_file, now=finished)
    assert quick_same_size["state"] == "ok"
    content = bs.evaluate_backup_status(status_file, now=finished, verify_checksums=True)
    assert content["state"] == "invalid"
    assert "archive_checksum_mismatch:s3" in content["validation_errors"]

    # A size change is detected even in quick mode.
    s3_archive.write_bytes(b"tampered-longer")
    result = bs.evaluate_backup_status(status_file, now=finished)
    assert result["state"] == "invalid"
    assert "archive_size_mismatch:s3" in result["validation_errors"]

    # Restore the archive but corrupt the sidecar hash: quick mode catches it.
    s3_archive.write_bytes(original)
    sidecar.write_text(f"{'0' * 64}  {s3_archive.name}\n", encoding="utf-8")
    bad_sidecar = bs.evaluate_backup_status(status_file, now=finished)
    assert bad_sidecar["state"] == "invalid"
    assert "archive_checksum_mismatch:s3" in bad_sidecar["validation_errors"]

    # A partial backup missing the S3 archive (with sidecar removed) is invalid.
    sidecar.write_text(good_sidecar, encoding="utf-8")
    s3_archive.unlink()
    sidecar.unlink()
    missing = bs.evaluate_backup_status(status_file, now=finished)
    assert missing["state"] == "invalid"
    assert "archive_missing:s3" in missing["validation_errors"]
    assert "coverage_missing:s3" not in missing["validation_errors"]

    # A status that claims S3 coverage without listing the archive is invalid.
    status_data["last_success"]["archives"] = [
        item for item in status_data["last_success"]["archives"] if item["kind"] != "s3"
    ]
    status_file.write_text(json.dumps(status_data), encoding="utf-8")
    partial = bs.evaluate_backup_status(status_file, now=finished)
    assert partial["state"] == "invalid"
    assert "coverage_missing:s3" in partial["validation_errors"]


def test_evaluate_storage_archive_missing_is_partial(tmp_path):
    backup_dir, status_file, finished = _record_fixture(tmp_path)
    storage = backup_dir / bs.archive_name("storage", "20261226_020000")
    storage.unlink()
    Path(f"{storage}.sha256").unlink()
    result = bs.evaluate_backup_status(status_file, now=finished)
    assert result["state"] == "invalid"
    assert "archive_missing:storage" in result["validation_errors"]


def test_cli_check_exit_codes(tmp_path, capsys):
    status_file = tmp_path / "missing.json"
    assert bs.main(["check", "--status-file", str(status_file)]) == 2
    missing = json.loads(capsys.readouterr().out)
    assert missing["state"] == "never_run"

    _, status_file, finished = _record_fixture(tmp_path)
    assert bs.main([
        "check", "--status-file", str(status_file),
        "--now", bs._format_time(finished),
    ]) == 0
    ok = json.loads(capsys.readouterr().out)
    assert ok["state"] == "ok"

    assert bs.main([
        "check", "--status-file", str(status_file),
        "--now", bs._format_time(finished + timedelta(seconds=86401)),
    ]) == 1
    stale = json.loads(capsys.readouterr().out)
    assert stale["state"] == "stale"

    bs.record_failure(
        status_file=status_file,
        started_at=bs._format_time(finished + timedelta(seconds=86500)),
        finished_at=bs._format_time(finished + timedelta(seconds=86501)),
        duration_seconds=1.0, attempt=1, rpo_target_seconds=86400,
        schedule="0 2 * * *", error_stage="database_dump", error_code="db_dump_failed",
    )
    assert bs.main(["check", "--status-file", str(status_file)]) == 3
    failed = json.loads(capsys.readouterr().out)
    assert failed["state"] == "failed"

    status_file.write_text("[]", encoding="utf-8")
    assert bs.main(["check", "--status-file", str(status_file)]) == 4
    invalid = json.loads(capsys.readouterr().out)
    assert invalid["state"] == "invalid"


@pytest.mark.asyncio
async def test_backup_status_api_auth_and_states(
    client, viewer_auth_headers, monkeypatch, tmp_path,
):
    from app.core.config import settings

    status_file = tmp_path / "backups" / "kraken_backup_status.json"
    monkeypatch.setattr(settings, "BACKUP_STATUS_FILE", str(status_file))
    monkeypatch.setattr(settings, "BACKUP_RPO_SECONDS", 86400)

    assert (await client.get("/api/v1/ops/backup-status")).status_code == 401

    missing = await client.get("/api/v1/ops/backup-status", headers=viewer_auth_headers)
    assert missing.status_code == 200
    body = missing.json()
    assert body["state"] == "never_run"
    assert body["alert"] is True
    assert body["status_file_present"] is False
    assert body["rpo_target_seconds"] == 86400

    backup_dir, status_file, finished = _record_fixture(
        tmp_path, storage_mode="not_configured", s3_mode="skipped_backend_local",
    )
    from scripts import backup_status as api_bs
    monkeypatch.setattr(api_bs, "_utcnow", lambda: finished + timedelta(seconds=5))
    ok = await client.get("/api/v1/ops/backup-status", headers=viewer_auth_headers)
    assert ok.status_code == 200
    ok_body = ok.json()
    assert ok_body["state"] == "ok"
    assert ok_body["alert"] is False
    assert ok_body["last_success"]["checksums_verified"] is True
    assert SECRET not in ok.text

    # A failure in the status file is exposed as an explicit alert, keeping
    # the last valid backup details for the operator.
    bs.record_failure(
        status_file=status_file, started_at="2026-12-27T02:00:00Z",
        finished_at="2026-12-27T02:00:01Z", duration_seconds=1.0, attempt=1,
        rpo_target_seconds=86400, schedule="0 2 * * *",
        error_stage="s3_export", error_code="s3_export_failed",
    )
    failed = await client.get("/api/v1/ops/backup-status", headers=viewer_auth_headers)
    assert failed.status_code == 200
    assert failed.json()["state"] == "failed"
    assert failed.json()["alert"] is True
    assert failed.json()["last_attempt"]["error_code"] == "s3_export_failed"

    # Missing archive sidecar makes the endpoint fail closed.
    db_archive = backup_dir / bs.archive_name("database", "20261226_020000")
    Path(f"{db_archive}.sha256").unlink()
    invalid = await client.get("/api/v1/ops/backup-status", headers=viewer_auth_headers)
    assert invalid.status_code == 200
    assert invalid.json()["state"] == "invalid"
    assert invalid.json()["alert"] is True


def test_backup_status_api_stale_alert(monkeypatch):
    # Pure evaluation check for the stale case used by the endpoint's helper.
    import tempfile

    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        _, status_file, finished = _record_fixture(root)
        result = bs.evaluate_backup_status(
            status_file, now=finished + timedelta(seconds=86401),
            rpo_target_seconds=86400,
        )
        assert result["state"] == "stale"
        assert result["alert_reasons"] == ["rpo_target_exceeded"]


def test_status_file_permissions_default_group_readable_and_fallback(monkeypatch):
    monkeypatch.delenv("BACKUP_STATUS_FILE_MODE", raising=False)
    monkeypatch.delenv("BACKUP_STATUS_GROUP_GID", raising=False)
    assert bs._status_file_permissions() == (0o600, None)

    monkeypatch.setenv("BACKUP_STATUS_FILE_MODE", "0640")
    monkeypatch.setenv("BACKUP_STATUS_GROUP_GID", "1000")
    assert bs._status_file_permissions() == (0o640, 1000)

    # Never allow a world-readable or group-writable status file.
    monkeypatch.setenv("BACKUP_STATUS_FILE_MODE", "0666")
    monkeypatch.setenv("BACKUP_STATUS_GROUP_GID", "not-a-gid")
    assert bs._status_file_permissions() == (0o600, None)
