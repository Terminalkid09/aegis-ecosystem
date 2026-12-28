"""Isolated failure-mode tests for backup.sh, restore.sh and backup_status.py.

Uses fake gpg/docker executables and a fake boto3 module so the real shell
scripts run without PostgreSQL, S3 or a keyring. No secrets are written to
status files or captured logs.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

SERVICE_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = SERVICE_ROOT / "scripts"
BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(not BASH, reason="bash is required for shell backup tests")

PASSPHRASE = "unit-passphrase-secret"
DB_PASSWORD = "unit-db-secret-password"
S3_SECRET = "unit-s3-secret-key"


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8", newline="\n")
    try:
        path.chmod(0o755)
    except OSError:
        pass


def _make_fake_bin(root: Path) -> Path:
    fakebin = root / "fakebin"
    fakebin.mkdir(parents=True, exist_ok=True)
    _write_executable(fakebin / "gpg", """#!/usr/bin/env bash
set -euo pipefail
out=""
in=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) out="$2"; shift 2 ;;
    --passphrase-file) shift 2 ;;
    --*) shift ;;
    *) in="$1"; shift ;;
  esac
done
if [ -z "$out" ] || [ -z "$in" ]; then
  echo "fake gpg: missing output or input" >&2
  exit 2
fi
if [ "${FAKE_GPG_FAIL:-0}" = "1" ]; then
  echo "fake gpg: simulated failure" >&2
  exit 1
fi
cp "$in" "$out"
""")
    _write_executable(fakebin / "docker", """#!/usr/bin/env bash
set -euo pipefail
mode=""
single="0"
for arg in "$@"; do
  case "$arg" in
    pg_dump) mode="dump" ;;
    psql) mode="psql" ;;
    --single-transaction) single="1" ;;
  esac
done
if [ "$mode" = "dump" ]; then
  if [ "${FAKE_PG_DUMP_FAIL:-0}" = "always" ]; then
    echo "pg_dump: error: connection refused" >&2
    exit 1
  fi
  if [ "${FAKE_PG_DUMP_FAIL:-0}" = "once" ] && [ ! -f "${FAKE_FAIL_COUNTER}" ]; then
    : > "${FAKE_FAIL_COUNTER}"
    echo "pg_dump: error: transient" >&2
    exit 1
  fi
  printf -- '-- fake pg dump\\nCREATE TABLE k6 (id integer);\\n'
  exit 0
fi
if [ "$mode" = "psql" ]; then
  if [ -n "${FAKE_PSQL_LOG:-}" ]; then
    printf 'single_transaction=%s\\n' "$single" >> "${FAKE_PSQL_LOG}"
  fi
  cat >/dev/null
  if [ "${FAKE_PSQL_FAIL:-0}" = "1" ]; then
    echo "psql: error: simulated failure" >&2
    exit 1
  fi
  exit 0
fi
echo "fake docker: unsupported command" >&2
exit 2
""")
    return fakebin


def _make_fake_boto3(root: Path) -> Path:
    package = root / "fakeboto"
    botocore = package / "botocore"
    botocore.mkdir(parents=True, exist_ok=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "boto3.py").write_text("""import os
from pathlib import Path

PAYLOAD = b"unit-s3-bytes"


class FakeS3Error(Exception):
    def __init__(self, code="AccessDenied"):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _FakeS3:
    def list_objects_v2(self, Bucket, Prefix="", ContinuationToken=None):
        if os.environ.get("FAKE_S3_FAIL") == "1":
            raise RuntimeError("denied " + os.environ.get("OBJECT_STORE_S3_SECRET_KEY", ""))
        key = Prefix.rstrip("/") + "/unit-job/" + "a" * 64
        return {"Contents": [{"Key": key, "Size": len(PAYLOAD)}], "IsTruncated": False}

    def download_file(self, bucket, key, path):
        if os.environ.get("FAKE_S3_FAIL") == "1":
            raise RuntimeError("denied")
        Path(path).write_bytes(PAYLOAD)

    def upload_file(self, path, bucket, key):
        if os.environ.get("FAKE_S3_FAIL") == "1":
            raise FakeS3Error("ServiceUnavailable")

    def head_object(self, Bucket, Key):
        return {"ContentLength": len(PAYLOAD)}


def client(service, **kwargs):
    return _FakeS3()
""", encoding="utf-8")
    (botocore / "__init__.py").write_text("", encoding="utf-8")
    (botocore / "config.py").write_text("""class Config:
    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs
""", encoding="utf-8")
    return package


def _base_env(tmp_path: Path) -> tuple[dict, Path, Path]:
    fakebin = _make_fake_bin(tmp_path)
    fakeboto = _make_fake_boto3(tmp_path)
    app = tmp_path / "app"
    (app / "data" / "reports").mkdir(parents=True, exist_ok=True)
    (app / "data" / "malware").mkdir(parents=True, exist_ok=True)
    (app / ".env").write_text("SECRET_KEY=unit-secret\n", encoding="utf-8")
    (app / "data" / "reports" / "r.json").write_text('{"ok": true}\n', encoding="utf-8")
    (app / "data" / "malware" / "sample.bin").write_bytes(b"sample-fixture")
    external = tmp_path / "external-storage"
    external.mkdir(exist_ok=True)
    (external / "obj-1.bin").write_bytes(b"external-object-fixture")
    backups = tmp_path / "backups"
    backups.mkdir(exist_ok=True)
    passphrase_file = tmp_path / "backup_passphrase"
    passphrase_file.write_text(PASSPHRASE + "\n", encoding="utf-8")
    psql_log = tmp_path / "psql.log"
    env = os.environ.copy()
    env.update({
        "PATH": str(fakebin) + os.pathsep + env.get("PATH", ""),
        "BACKUP_DIR": str(backups),
        "APP_DIR": str(app),
        "BACKUP_PASSPHRASE_FILE": str(passphrase_file),
        "DB_PASSWORD": DB_PASSWORD,
        "DB_USER": "kraken",
        "DB_NAME": "krakendb",
        "BACKUP_DB_CONTAINER": "fake-pg",
        "PYTHON_BIN": Path(sys.executable).as_posix(),
        "PYTHONPATH": str(fakeboto),
        "OBJECT_STORE_BACKEND": "local",
        "FILE_ANALYSIS_STORAGE_DIR": str(external),
        "MALWARE_DIR": str(app / "data" / "malware"),
        "BACKUP_RETRY_DELAY_SECONDS": "0",
        "BACKUP_RPO_SECONDS": "86400",
        "FAKE_FAIL_COUNTER": (tmp_path / "fail_counter").as_posix(),
        "FAKE_PSQL_LOG": psql_log.as_posix(),
    })
    return env, backups, psql_log


def _run(script: str, env: dict, *args: str) -> subprocess.CompletedProcess:
    assert BASH
    return subprocess.run(
        [BASH, str(SCRIPTS / script), *args],
        env=env, text=True, capture_output=True, timeout=180,
    )


def _status(env: dict) -> dict:
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "backup_status.py"), "check",
         "--status-file", str(Path(env["BACKUP_DIR"]) / "kraken_backup_status.json")],
        env=env, text=True, capture_output=True, timeout=60,
    )
    return json.loads(result.stdout)


def _archive_files(backups: Path, prefix: str) -> list[Path]:
    return sorted(backups.glob(f"{prefix}*.gpg"))


def _s3_env(env: dict, **overrides) -> dict:
    updated = dict(env)
    updated.update({
        "OBJECT_STORE_BACKEND": "s3",
        "OBJECT_STORE_S3_BUCKET": "kraken-samples",
        "OBJECT_STORE_S3_PREFIX": "kraken-samples",
        "OBJECT_STORE_S3_ENDPOINT": "http://127.0.0.1:9",
        "OBJECT_STORE_S3_ACCESS_KEY": "unit-s3-access",
        "OBJECT_STORE_S3_SECRET_KEY": S3_SECRET,
        "OBJECT_STORE_S3_REGION": "us-east-1",
        "OBJECT_STORE_S3_USE_SSL": "false",
    })
    updated.update(overrides)
    return updated


def _write_sidecar(archive: Path, payload: bytes) -> None:
    digest = hashlib.sha256(payload).hexdigest()
    Path(f"{archive}.sha256").write_text(
        f"{digest}  {archive.name}\n", encoding="utf-8", newline="\n",
    )


def _restore(env: dict, backups: Path, restored: Path, *extra_args: str,
             files: list[Path] | None = None) -> subprocess.CompletedProcess:
    restore_env = dict(env)
    restore_env.update({
        "RESTORE_DB_CONTAINER": "fake-pg",
        "RESTORE_APP_DIR": str(restored),
        "RESTORE_YES": "1",
    })
    restore_env.pop("BACKUP_DB_CONTAINER", None)
    args = ["--yes"]
    for archive in files or []:
        args += ["--files", str(archive)]
    args += list(extra_args)
    db_archive = _archive_files(backups, "kraken_backup_")[-1]
    args.append(str(db_archive))
    return _run("restore.sh", restore_env, *args)


def _assert_no_secrets(blob: str) -> None:
    for secret in (PASSPHRASE, DB_PASSWORD, S3_SECRET, "unit-s3-access"):
        assert secret not in blob, f"secret leaked: {secret}"


def test_backup_success_records_status_archives_and_coverage(tmp_path):
    env, backups, _ = _base_env(tmp_path)
    result = _run("backup.sh", env)
    assert result.returncode == 0, result.stdout + result.stderr
    _assert_no_secrets(result.stdout + result.stderr)
    assert not list(backups.glob(".stage.*"))

    db_files = _archive_files(backups, "kraken_backup_")
    config_files = _archive_files(backups, "kraken_config_")
    storage_files = _archive_files(backups, "kraken_storage_")
    assert len(db_files) == 1 and len(config_files) == 1 and len(storage_files) == 1
    for archive in (db_files[0], config_files[0], storage_files[0]):
        sidecar = Path(f"{archive}.sha256")
        assert sidecar.exists()
        recorded_hash, recorded_name = sidecar.read_text(encoding="utf-8").split()
        assert recorded_name.lstrip("*\\") == archive.name
        assert recorded_hash == hashlib.sha256(archive.read_bytes()).hexdigest()

    status_file = backups / "kraken_backup_status.json"
    assert status_file.exists()
    _assert_no_secrets(status_file.read_text(encoding="utf-8"))
    status = _status(env)
    assert status["state"] == "ok"
    assert status["alert"] is False
    assert status["last_attempt"]["status"] == "success"
    assert status["coverage"]["database"]["included"] is True
    assert status["coverage"]["config"]["included"] is True
    assert status["coverage"]["storage_local"]["mode"] == "archive_and_in_config"
    assert status["coverage"]["s3"]["expected"] is False
    assert status["checksum_validation"]["checked"] is True
    assert status["rpo_target_seconds"] == 86400


def test_backup_s3_success_and_failure_preserve_last_success(tmp_path):
    env, backups, _ = _base_env(tmp_path)
    first = _run("backup.sh", env)
    assert first.returncode == 0, first.stdout + first.stderr
    first_status = _status(env)
    first_success_finished = first_status["last_success"]["finished_at"]
    time.sleep(1.05)

    failed_env = _s3_env(env, FAKE_S3_FAIL="1")
    failed = _run("backup.sh", failed_env)
    assert failed.returncode != 0
    _assert_no_secrets(failed.stdout + failed.stderr)
    assert "ALERT: Kraken backup failed" in failed.stderr
    assert "s3_export" in failed.stderr
    failed_status = _status(failed_env)
    assert failed_status["state"] == "failed"
    assert failed_status["alert"] is True
    assert failed_status["alert_reasons"] == ["last_attempt_failed"]
    assert failed_status["last_attempt"]["error_stage"] == "s3_export"
    assert failed_status["last_attempt"]["error_code"] == "s3_export_failed"
    assert failed_status["last_success"]["finished_at"] == first_success_finished
    assert failed_status["consecutive_failures"] == 1
    assert _archive_files(backups, "kraken_s3_") == []
    assert not list(backups.glob(".stage.*"))
    status_blob = (backups / "kraken_backup_status.json").read_text(encoding="utf-8")
    _assert_no_secrets(status_blob)
    _assert_no_secrets(json.dumps(failed_status))

    time.sleep(1.05)
    recovered_env = _s3_env(env, FAKE_S3_FAIL="0")
    recovered = _run("backup.sh", recovered_env)
    assert recovered.returncode == 0, recovered.stdout + recovered.stderr
    _assert_no_secrets(recovered.stdout + recovered.stderr)
    status = _status(recovered_env)
    assert status["state"] == "ok"
    assert status["alert"] is False
    assert status["consecutive_failures"] == 0
    assert status["last_attempt"]["status"] == "success"
    assert status["last_success"]["finished_at"] != first_success_finished
    assert status["coverage"]["s3"]["expected"] is True
    assert status["coverage"]["s3"]["included"] is True
    assert len(_archive_files(backups, "kraken_s3_")) == 1
    assert len(_archive_files(backups, "kraken_backup_")) == 2
    _assert_no_secrets((backups / "kraken_backup_status.json").read_text(encoding="utf-8"))


def test_backup_database_failure_leaves_no_archives_or_secrets(tmp_path):
    env, backups, _ = _base_env(tmp_path)
    env["FAKE_PG_DUMP_FAIL"] = "always"
    result = _run("backup.sh", env)
    assert result.returncode != 0
    _assert_no_secrets(result.stdout + result.stderr)
    assert "ALERT: Kraken backup failed" in result.stderr
    assert not _archive_files(backups, "kraken_")
    assert not list(backups.glob(".stage.*"))
    status = _status(env)
    assert status["state"] == "failed"
    assert status["alert_reasons"] == ["last_attempt_failed", "never_run"]
    assert status["last_attempt"]["error_stage"] == "database_dump"
    assert status["last_attempt"]["error_code"] == "db_dump_failed"
    assert status["last_success"] is None
    _assert_no_secrets((backups / "kraken_backup_status.json").read_text(encoding="utf-8"))


def test_backup_storage_path_missing_fails_partial_coverage(tmp_path):
    env, backups, _ = _base_env(tmp_path)
    env["FILE_ANALYSIS_STORAGE_DIR"] = str(tmp_path / "missing-storage")
    result = _run("backup.sh", env)
    assert result.returncode != 0
    assert "ALERT: Kraken backup failed" in result.stderr
    assert not _archive_files(backups, "kraken_")
    assert not list(backups.glob(".stage.*"))
    status = _status(env)
    assert status["state"] == "failed"
    assert status["last_attempt"]["error_stage"] == "storage_backup"
    assert status["last_attempt"]["error_code"] == "storage_path_missing"
    _assert_no_secrets((backups / "kraken_backup_status.json").read_text(encoding="utf-8"))


def test_backup_retry_recovers_and_exhaustion_counts_attempts(tmp_path):
    env, backups, _ = _base_env(tmp_path)
    env.update({"FAKE_PG_DUMP_FAIL": "once", "BACKUP_RETRY_ATTEMPTS": "2"})
    result = _run("backup.sh", env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Retrying backup" in result.stderr
    assert _archive_files(backups, "kraken_backup_")
    status = _status(env)
    assert status["state"] == "ok"
    assert status["last_attempt"]["status"] == "success"
    assert status["last_attempt"]["attempt"] == 2
    assert status["consecutive_failures"] == 0

    env2, backups2, _ = _base_env(tmp_path / "exhausted")
    env2.update({"FAKE_PG_DUMP_FAIL": "always", "BACKUP_RETRY_ATTEMPTS": "2"})
    exhausted = _run("backup.sh", env2)
    assert exhausted.returncode != 0
    assert exhausted.stdout.count("=== Kraken Backup") == 2
    status2 = _status(env2)
    assert status2["state"] == "failed"
    assert status2["last_attempt"]["attempt"] == 2
    assert status2["consecutive_failures"] == 2
    assert not _archive_files(backups2, "kraken_")


def test_restore_success_single_transaction_and_no_secrets(tmp_path):
    env, backups, psql_log = _base_env(tmp_path)
    assert _run("backup.sh", env).returncode == 0
    restored = tmp_path / "restored-app"
    config_archive = _archive_files(backups, "kraken_config_")[0]
    storage_archive = _archive_files(backups, "kraken_storage_")[0]
    result = _restore(env, backups, restored, files=[config_archive, storage_archive])
    assert result.returncode == 0, result.stdout + result.stderr
    _assert_no_secrets(result.stdout + result.stderr)
    assert "Restoring staged files" in result.stdout and "Restore complete" in result.stdout
    assert (restored / ".env").read_text(encoding="utf-8") == "SECRET_KEY=unit-secret\n"
    assert (restored / "data" / "reports" / "r.json").exists()
    assert (restored / "storage" / "external-storage" / "obj-1.bin").read_bytes() == b"external-object-fixture"
    assert psql_log.exists()
    assert psql_log.read_text(encoding="utf-8").strip().splitlines() == ["single_transaction=1"]


def test_restore_checksum_mismatch_fails_before_database_or_files(tmp_path):
    env, backups, psql_log = _base_env(tmp_path)
    assert _run("backup.sh", env).returncode == 0
    db_archive = _archive_files(backups, "kraken_backup_")[0]
    db_archive.write_bytes(b"tampered-archive")
    restored = tmp_path / "restored-app"
    result = _restore(env, backups, restored)
    assert result.returncode != 0
    assert "FAILED" in result.stdout + result.stderr
    assert not psql_log.exists()
    assert not restored.exists()


def test_restore_corrupt_staged_tar_fails_before_database_or_files(tmp_path):
    env, backups, psql_log = _base_env(tmp_path)
    assert _run("backup.sh", env).returncode == 0
    bogus = backups / "kraken_config_20990101_000000.tar.gz.gpg"
    payload = b"not-a-tar-archive"
    bogus.write_bytes(payload)
    _write_sidecar(bogus, payload)
    restored = tmp_path / "restored-app"
    result = _restore(env, backups, restored, files=[bogus])
    assert result.returncode != 0
    assert not psql_log.exists()
    assert not restored.exists()


def test_restore_s3_manifest_validation_fails_before_database(tmp_path):
    env, backups, psql_log = _base_env(tmp_path)
    assert _run("backup.sh", env).returncode == 0
    s3_dir = tmp_path / "s3-stage"
    (s3_dir / "objects").mkdir(parents=True)
    (s3_dir / "manifest.json").write_text('{"format": "invalid"}\n', encoding="utf-8")
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w:gz") as archive:
        archive.add(s3_dir / "manifest.json", arcname="manifest.json")
        archive.add(s3_dir / "objects", arcname="objects")
    bogus = backups / "kraken_s3_20990101_000000.tar.gz.gpg"
    payload = tar_buffer.getvalue()
    bogus.write_bytes(payload)
    _write_sidecar(bogus, payload)
    restore_env = _s3_env(env)
    restored = tmp_path / "restored-app"
    result = _restore(restore_env, backups, restored, files=[bogus])
    assert result.returncode != 0
    assert not psql_log.exists()
    assert not restored.exists()


def test_restore_database_failure_keeps_staged_files_unapplied(tmp_path):
    env, backups, psql_log = _base_env(tmp_path)
    assert _run("backup.sh", env).returncode == 0
    restore_env = dict(env)
    restore_env["FAKE_PSQL_FAIL"] = "1"
    restored = tmp_path / "restored-app"
    config_archive = _archive_files(backups, "kraken_config_")[0]
    result = _restore(restore_env, backups, restored, files=[config_archive])
    assert result.returncode != 0
    assert "transaction was rolled back" in result.stderr
    assert not restored.exists()
    assert psql_log.read_text(encoding="utf-8").strip().splitlines() == ["single_transaction=1"]
    _assert_no_secrets(result.stdout + result.stderr)


def test_restore_corrupt_database_payload_fails(tmp_path):
    env, backups, psql_log = _base_env(tmp_path)
    assert _run("backup.sh", env).returncode == 0
    db_archive = _archive_files(backups, "kraken_backup_")[0]
    payload = b"not-gzip-payload"
    db_archive.write_bytes(payload)
    _write_sidecar(db_archive, payload)
    restored = tmp_path / "restored-app"
    result = _restore(env, backups, restored)
    assert result.returncode != 0
    assert "database restore failed" in result.stderr
    assert not restored.exists()
    _assert_no_secrets(result.stdout + result.stderr)


def test_restore_s3_upload_failure_then_retry_succeeds(tmp_path):
    env, backups, _ = _base_env(tmp_path)
    s3_env = _s3_env(env)
    assert _run("backup.sh", s3_env).returncode == 0
    config_archive = _archive_files(backups, "kraken_config_")[0]
    storage_archive = _archive_files(backups, "kraken_storage_")[0]
    s3_archive = _archive_files(backups, "kraken_s3_")[0]
    restored = tmp_path / "restored-app"
    failed_env = dict(s3_env)
    failed_env["FAKE_S3_FAIL"] = "1"
    failed = _restore(failed_env, backups, restored,
                      files=[config_archive, storage_archive, s3_archive])
    assert failed.returncode != 0
    assert "S3 upload failed" in failed.stdout + failed.stderr
    _assert_no_secrets(failed.stdout + failed.stderr)
    assert restored.exists()

    retry_env = dict(s3_env)
    retry_env["FAKE_S3_FAIL"] = "0"
    retried = _restore(retry_env, backups, restored,
                       files=[config_archive, storage_archive, s3_archive])
    assert retried.returncode == 0, retried.stdout + retried.stderr
    assert "Restore complete" in retried.stdout
    _assert_no_secrets(retried.stdout + retried.stderr)
