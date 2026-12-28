"""K6 backup/restore drill across two isolated disposable Docker stacks.

Host A: isolated Docker project (network/volumes/containers with a unique
label), real migrations, seeded rows/files, a local-storage fixture and an
object under an isolated MinIO S3 bucket. It runs scripts/backup.sh (encrypted
with GPG) and verifies checksums, portable basename sidecars and absence of
plaintext markers. Host A is then destroyed (containers, volumes, network and
local directories) and only the encrypted archives, checksum sidecars and a
separate passphrase copy are transferred to host B.

Host B is a separate fresh isolated stack (new network, Postgres/MinIO
volumes, loopback ports, different database and MinIO credentials and new
directories). scripts/restore.sh restores the database, configuration files,
local storage and the S3 object there; the drill verifies row counts, file
hashes, config, schema version, health query and the restored S3 object. This
proves restore on a separate disposable stack, not on a separate physical host.

Only resources created by this run are removed and cleanup is verified.

Prerequisite (not built from the shared stack):
    docker pull elestio/minio:latest

Run from services/kraken:
    python scripts/k6_backup_restore_drill.py
"""
from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import alembic  # noqa: E402,F401
import alembic.command  # noqa: E402
import alembic.config  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))

from isolated_docker import IsolatedEnv, cleanup_evidence, docker, docker_available, shared_containers  # noqa: E402

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

MALWARE_BYTES = b"kraken-k6-malware-fixture"
OBJECT_BYTES = b"kraken-k6-object-storage-fixture"
S3_OBJECT_BYTES = b"kraken-k6-s3-object-fixture"
S3_BUCKET = "kraken-samples"
S3_PREFIX = "kraken-samples"
S3_OBJECT_KEY = f"{S3_PREFIX}/k6-s3-job/{'d' * 64}"
RPO_TARGET_SECONDS = 86400


def _alembic_cfg():
    cfg = alembic.config.Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    return cfg


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _rmtree(path: Path) -> None:
    """Remove a temp tree, making 0400 files writable on Windows first."""
    if not path.exists():
        return

    def _on_error(func, target, _exc):
        try:
            os.chmod(target, 0o700)
            func(target)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_on_error)


def _checksum_sidecar(archive: Path) -> tuple[str, str]:
    """Return (hash, archive name) from a sha256sum sidecar.

    New sidecars record only the archive basename; GNU coreutils may prefix
    the filename with '*' in binary mode, and Windows backslashes are escaped
    with a leading backslash for legacy absolute-path sidecars.
    """
    parts = Path(f"{archive}.sha256").read_text(encoding="utf-8").split()
    if len(parts) != 2:
        raise AssertionError(f"unexpected checksum sidecar for {archive.name}: {parts}")
    return parts[0].lstrip("\\"), parts[1].lstrip("*\\")


def _s3_client(endpoint: str, access_key: str, secret_key: str):
    import boto3
    from botocore.config import Config

    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name="us-east-1",
        config=Config(
            s3={"addressing_style": "path"},
            connect_timeout=3,
            read_timeout=15,
            retries={"max_attempts": 2, "mode": "standard"},
        ),
    )


def _run_script(script: str, env: dict) -> subprocess.CompletedProcess:
    bash = shutil.which("bash")
    if not bash:
        raise RuntimeError("bash not found")
    result = subprocess.run(
        [bash, str(ROOT / "scripts" / script)], env=env,
        text=True, capture_output=True, timeout=300,
    )
    if result.returncode != 0:
        raise RuntimeError(f"{script} failed ({result.returncode}): {result.stdout}\n{result.stderr}")
    return result


async def _main() -> dict:
    if not docker_available():
        raise RuntimeError("Docker daemon is not available")
    evidence: dict = {"started_at": datetime.now(timezone.utc).isoformat()}
    env_a = IsolatedEnv(prefix="kraken-k6drill")
    env_b = IsolatedEnv(prefix="kraken-k6drill")
    before_containers = shared_containers()
    tmp_root = Path(tempfile.mkdtemp(prefix="kraken-k6drill-"))
    host_a_dir = tmp_root / "host-a"
    host_b_dir = tmp_root / "host-b"
    app_dir_a = host_a_dir / "app"
    backup_dir_a = host_a_dir / "backups"
    external_storage_a = host_a_dir / "external-object-store"
    passphrase_file_a = host_a_dir / "backup_passphrase"
    transfer_dir_b = host_b_dir / "transferred-backups"
    restore_app_dir_b = host_b_dir / "restored-app"
    passphrase_file_b = host_b_dir / "backup_passphrase"
    negative_dir_b = host_b_dir / "negative-archives"
    for directory in (
        app_dir_a / "data" / "malware",
        app_dir_a / "data" / "reports",
        backup_dir_a,
        external_storage_a,
        transfer_dir_b,
        negative_dir_b,
    ):
        directory.mkdir(parents=True, exist_ok=True)

    passphrase = secrets.token_hex(24)
    passphrase_file_a.write_text(passphrase + "\n", encoding="utf-8")
    try:
        os.chmod(passphrase_file_a, 0o400)
    except OSError:
        pass

    # Fixtures: config, sample/object files on host A.
    (app_dir_a / ".env").write_text("SECRET_KEY=drill-dummy-not-a-real-secret\n", encoding="utf-8")
    (app_dir_a / "data" / "reports" / "r.json").write_text('{"report": "k6"}', encoding="utf-8")
    (app_dir_a / "data" / "malware" / "sample.bin").write_bytes(MALWARE_BYTES)
    external_object_a = external_storage_a / "obj-1.bin"
    external_object_a.write_bytes(OBJECT_BYTES)

    minio_user_a = "kraken_minio"
    minio_password_a = "kraken_minio_pass_123"
    pg_password_a = "kraken_it_pass"
    # Host B has different credentials: restore must not depend on host A's
    # database password or MinIO keys.
    minio_user_b = "kraken_hostb_minio"
    minio_password_b = "kraken_hostb_minio_pass_456"
    pg_password_b = "kraken_hostb_pg_pass_456"

    pg_a_name = ""
    minio_a_name = ""
    pg_b_name = ""
    minio_b_name = ""
    transferred_files: list[str] = []
    backup_archive_names: list[str] = []
    backup_sizes: dict[str, int] = {}

    try:
        # ── Host A: seed and back up ────────────────────────────────────────
        env_a.create_network()
        pg_a_name, pg_a_port = env_a.start_postgres()
        minio_a_name, minio_a_port = env_a.start_minio(
            user=minio_user_a, password=minio_password_a
        )
        minio_a_endpoint = f"http://127.0.0.1:{minio_a_port}"
        s3_a = _s3_client(minio_a_endpoint, minio_user_a, minio_password_a)
        await asyncio.to_thread(s3_a.create_bucket, Bucket=S3_BUCKET)
        await asyncio.to_thread(
            s3_a.put_object, Bucket=S3_BUCKET, Key=S3_OBJECT_KEY, Body=S3_OBJECT_BYTES
        )
        os.environ.update({
            "DATABASE_URL": f"postgresql+asyncpg://kraken:{pg_password_a}@127.0.0.1:{pg_a_port}/krakendb",
            "DEBUG": "true",
            "SECRET_KEY": "k6-drill-secret-key-32-characters-minimum",
            "INTERNAL_API_KEY": "k6-drill-internal-key-32-characters-minimum",
            "DATA_DIR": str(app_dir_a / "data"),
            "MALWARE_DIR": str(app_dir_a / "data" / "malware"),
            "LOGS_DIR": str(app_dir_a / "data" / "logs"),
            "SIEM_LOG_FILE": str(app_dir_a / "data" / "logs" / "siem.jsonl"),
        })
        await asyncio.to_thread(alembic.command.upgrade, _alembic_cfg(), "head")

        import asyncpg
        conn = await asyncpg.connect(
            user="kraken", password=pg_password_a, host="127.0.0.1",
            port=pg_a_port, database="krakendb",
        )
        try:
            await conn.execute(
                "INSERT INTO users (username, hashed_password, is_active, is_admin, role, token_version) "
                "VALUES ('drill-admin', 'bcrypt-placeholder', true, true, 'admin', 0)"
            )
            event_id = await conn.fetchval(
                "INSERT INTO attack_events (session_id, attacker_ip, attacker_port, sensor_type, sensor_port, threat_tags) "
                "VALUES ('k6-drill-session', '203.0.113.99', 40000, 'ssh', 22, 'lab') RETURNING id"
            )
            await conn.execute(
                "INSERT INTO attack_commands (event_id, command) VALUES ($1, 'id')", event_id
            )
            await conn.execute(
                "INSERT INTO analysis_jobs (job_id, sha256, filename, size, storage_path, status, report) "
                "VALUES ('k6-drill-job', $1, 'sample.bin', $2, $3, 'completed', '{}'::json)",
                "c" * 64, len(MALWARE_BYTES), str(external_object_a),
            )
            await conn.execute(
                "INSERT INTO analysis_jobs (job_id, sha256, filename, size, storage_path, status, report) "
                "VALUES ('k6-s3-job', $1, 's3-sample.bin', $2, $3, 'completed', '{}'::json)",
                "d" * 64, len(S3_OBJECT_BYTES), f"s3://{S3_BUCKET}/{S3_OBJECT_KEY}",
            )
            counts_before = {}
            for table in ("users", "attack_events", "attack_commands", "analysis_jobs"):
                counts_before[table] = await conn.fetchval(f"SELECT count(*) FROM {table}")
            version_before = await conn.fetchval("SELECT version_num FROM alembic_version")
        finally:
            await conn.close()

        base_env = os.environ.copy()
        base_env.update({
            "BACKUP_DIR": str(backup_dir_a),
            "APP_DIR": str(app_dir_a),
            "DB_HOST": "127.0.0.1",
            "DB_PORT": str(pg_a_port),
            "DB_USER": "kraken",
            "DB_PASSWORD": pg_password_a,
            "DB_NAME": "krakendb",
            "BACKUP_PASSPHRASE_FILE": str(passphrase_file_a),
            "FILE_ANALYSIS_STORAGE_DIR": str(external_storage_a),
            "MALWARE_DIR": str(app_dir_a / "data" / "malware"),
            "BACKUP_DB_CONTAINER": pg_a_name,
            "PYTHON_BIN": Path(sys.executable).as_posix(),
            "OBJECT_STORE_BACKEND": "s3",
            "OBJECT_STORE_S3_BUCKET": S3_BUCKET,
            "OBJECT_STORE_S3_PREFIX": S3_PREFIX,
            "OBJECT_STORE_S3_ENDPOINT": minio_a_endpoint,
            "OBJECT_STORE_S3_ACCESS_KEY": minio_user_a,
            "OBJECT_STORE_S3_SECRET_KEY": minio_password_a,
            "OBJECT_STORE_S3_REGION": "us-east-1",
            "OBJECT_STORE_S3_USE_SSL": "false",
        })

        started = time.perf_counter()
        backup_out = _run_script("backup.sh", base_env)
        backup_seconds = round(time.perf_counter() - started, 3)
        backup_files = sorted(p for p in backup_dir_a.iterdir() if p.is_file())
        db_backup = next(p for p in backup_files if p.name.startswith("kraken_backup_") and p.name.endswith(".gpg"))
        config_backup = next(p for p in backup_files if p.name.startswith("kraken_config_") and p.name.endswith(".gpg"))
        storage_backup = next(p for p in backup_files if p.name.startswith("kraken_storage_") and p.name.endswith(".gpg"))
        s3_backup = next(p for p in backup_files if p.name.startswith("kraken_s3_") and p.name.endswith(".gpg"))
        backup_archive_names = [p.name for p in backup_files if p.name.endswith(".gpg")]
        backup_sizes = {p.name: p.stat().st_size for p in backup_files if p.name.endswith(".gpg")}

        # Checksums, portable sidecar names and encryption checks (no plaintext
        # or lab passwords in the encrypted bundle).
        for archive in (db_backup, config_backup, storage_backup, s3_backup):
            recorded_hash, recorded_name = _checksum_sidecar(archive)
            assert recorded_hash == _sha256(archive), f"checksum mismatch for {archive.name}"
            assert recorded_name == archive.name, (
                f"checksum sidecar for {archive.name} is not portable: {recorded_name!r}"
            )
            assert "/" not in recorded_name and "\\" not in recorded_name
            raw = archive.read_bytes()
            for marker in (
                b"CREATE TABLE", MALWARE_BYTES, OBJECT_BYTES, S3_OBJECT_BYTES,
                passphrase.encode(), minio_password_a.encode(),
                minio_password_b.encode(), pg_password_b.encode(),
            ):
                assert marker not in raw, f"plaintext marker in {archive.name}"
        assert b"SECRET_KEY" not in config_backup.read_bytes()

        # Backup status/RPO observability: status written by backup.sh must be
        # valid, verify the recorded archives and include S3 coverage.
        backup_status_file = backup_dir_a / "kraken_backup_status.json"
        assert backup_status_file.exists(), "backup status file missing"
        status_proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "backup_status.py"),
             "check", "--status-file", str(backup_status_file), "--verify-content"],
            env=base_env, text=True, capture_output=True, timeout=120,
        )
        assert status_proc.returncode == 0, status_proc.stdout + status_proc.stderr
        backup_status_evidence = json.loads(status_proc.stdout)
        assert backup_status_evidence["state"] == "ok", backup_status_evidence
        assert backup_status_evidence["alert"] is False
        assert backup_status_evidence["rpo_exceeded"] is False
        assert backup_status_evidence["checksum_validation"]["checked"] is True
        assert backup_status_evidence["coverage"]["s3"]["expected"] is True
        assert backup_status_evidence["coverage"]["s3"]["included"] is True
        assert backup_status_evidence["coverage"]["storage_local"]["mode"] == "archive_and_in_config"
        for secret_value in (passphrase, minio_password_a, pg_password_a):
            assert secret_value not in status_proc.stdout
            assert secret_value not in status_proc.stderr

        # ── Transfer to host B and destroy host A completely ───────────────
        transferred_files = sorted(
            p.name for p in backup_files
            if p.name.endswith(".gpg") or p.name.endswith(".gpg.sha256")
        )
        for name in transferred_files:
            shutil.copy2(backup_dir_a / name, transfer_dir_b / name)
        passphrase_file_b.write_text(passphrase + "\n", encoding="utf-8")
        try:
            os.chmod(passphrase_file_b, 0o400)
        except OSError:
            pass

        env_a.cleanup()
        _rmtree(host_a_dir)
        leftovers_a_after_cleanup = env_a.leftovers()
        source_host_removed = not any(leftovers_a_after_cleanup.values())
        assert source_host_removed, leftovers_a_after_cleanup
        assert not host_a_dir.exists()

        db_backup_b = transfer_dir_b / db_backup.name
        config_backup_b = transfer_dir_b / config_backup.name
        storage_backup_b = transfer_dir_b / storage_backup.name
        s3_backup_b = transfer_dir_b / s3_backup.name

        # ── Host B: fresh stack, empty bucket, restore ─────────────────────
        env_b.create_network()
        pg_b_name, pg_b_port = env_b.start_postgres(password=pg_password_b)
        minio_b_name, minio_b_port = env_b.start_minio(
            user=minio_user_b, password=minio_password_b
        )
        minio_b_endpoint = f"http://127.0.0.1:{minio_b_port}"
        s3_b = _s3_client(minio_b_endpoint, minio_user_b, minio_password_b)
        await asyncio.to_thread(s3_b.create_bucket, Bucket=S3_BUCKET)
        empty_before = await asyncio.to_thread(
            s3_b.list_objects_v2, Bucket=S3_BUCKET, Prefix=f"{S3_PREFIX}/"
        )
        assert not (empty_before.get("Contents") or []), empty_before
        restore_app_dir_b.mkdir(parents=True, exist_ok=True)

        restore_env = os.environ.copy()
        # Do not leak host A connection settings into the host B restore.
        for key in (
            "DATABASE_URL", "DATA_DIR", "MALWARE_DIR", "LOGS_DIR", "SIEM_LOG_FILE",
            "FILE_ANALYSIS_STORAGE_DIR", "BACKUP_DIR", "APP_DIR", "DB_HOST",
            "DB_PORT", "DB_USER", "DB_PASSWORD", "DB_NAME", "BACKUP_DB_CONTAINER",
            "OBJECT_STORE_BACKEND", "OBJECT_STORE_S3_BUCKET", "OBJECT_STORE_S3_PREFIX",
            "OBJECT_STORE_S3_ENDPOINT", "OBJECT_STORE_S3_ACCESS_KEY",
            "OBJECT_STORE_S3_SECRET_KEY", "OBJECT_STORE_S3_REGION",
            "OBJECT_STORE_S3_USE_SSL",
        ):
            restore_env.pop(key, None)
        restore_env.update({
            "BACKUP_PASSPHRASE_FILE": str(passphrase_file_b),
            "DB_HOST": "127.0.0.1",
            "DB_PORT": str(pg_b_port),
            "DB_USER": "kraken",
            "DB_PASSWORD": pg_password_b,
            "DB_NAME": "krakendb",
            "RESTORE_DB_CONTAINER": pg_b_name,
            "RESTORE_APP_DIR": str(restore_app_dir_b),
            "RESTORE_YES": "1",
            "PYTHON_BIN": Path(sys.executable).as_posix(),
            "OBJECT_STORE_BACKEND": "s3",
            "OBJECT_STORE_S3_BUCKET": S3_BUCKET,
            "OBJECT_STORE_S3_PREFIX": S3_PREFIX,
            "OBJECT_STORE_S3_ENDPOINT": minio_b_endpoint,
            "OBJECT_STORE_S3_ACCESS_KEY": minio_user_b,
            "OBJECT_STORE_S3_SECRET_KEY": minio_password_b,
            "OBJECT_STORE_S3_REGION": "us-east-1",
            "OBJECT_STORE_S3_USE_SSL": "false",
        })
        started = time.perf_counter()
        # restore.sh takes positional args; invoke it explicitly here.
        bash = shutil.which("bash")
        restore_proc = subprocess.run(
            [bash, str(ROOT / "scripts" / "restore.sh"), "--yes",
             "--files", str(config_backup_b), "--files", str(storage_backup_b),
             "--files", str(s3_backup_b), str(db_backup_b)],
            env=restore_env, text=True, capture_output=True, timeout=300,
        )
        restore_seconds = round(time.perf_counter() - started, 3)
        if restore_proc.returncode != 0:
            raise RuntimeError(f"restore.sh failed: {restore_proc.stdout}\n{restore_proc.stderr}")
        for label, proc in (("backup", backup_out), ("restore", restore_proc)):
            log_blob = f"{proc.stdout}\n{proc.stderr}"
            for secret_name, secret_value in (
                ("passphrase", passphrase),
                ("source MinIO secret", minio_password_a),
                ("target MinIO secret", minio_password_b),
                ("target DB password", pg_password_b),
            ):
                assert secret_value not in log_blob, f"{secret_name} printed in {label} logs"

        # ── Verify restored state on host B ────────────────────────────────
        conn = await asyncpg.connect(
            user="kraken", password=pg_password_b, host="127.0.0.1",
            port=pg_b_port, database="krakendb",
        )
        try:
            counts_after = {}
            for table in ("users", "attack_events", "attack_commands", "analysis_jobs"):
                counts_after[table] = await conn.fetchval(f"SELECT count(*) FROM {table}")
            version_after = await conn.fetchval("SELECT version_num FROM alembic_version")
            restored_command = await conn.fetchval(
                "SELECT c.command FROM attack_commands c JOIN attack_events e ON e.id = c.event_id "
                "WHERE e.session_id = 'k6-drill-session'"
            )
            restored_s3_storage_path = await conn.fetchval(
                "SELECT storage_path FROM analysis_jobs WHERE job_id = 'k6-s3-job'"
            )
            health_ok = (await conn.fetchval("SELECT 1")) == 1
        finally:
            await conn.close()

        restored_s3 = await asyncio.to_thread(s3_b.get_object, Bucket=S3_BUCKET, Key=S3_OBJECT_KEY)
        restored_s3_bytes = restored_s3["Body"].read()
        restored_s3_head = await asyncio.to_thread(s3_b.head_object, Bucket=S3_BUCKET, Key=S3_OBJECT_KEY)
        s3_listing = await asyncio.to_thread(
            s3_b.list_objects_v2, Bucket=S3_BUCKET, Prefix=f"{S3_PREFIX}/"
        )
        s3_contents = s3_listing.get("Contents") or []

        restored_env = restore_app_dir_b / ".env"
        restored_report = restore_app_dir_b / "data" / "reports" / "r.json"
        restored_malware = restore_app_dir_b / "data" / "malware" / "sample.bin"
        restored_object = restore_app_dir_b / "storage" / external_storage_a.name / "obj-1.bin"
        assert counts_after == counts_before, (counts_before, counts_after)
        assert version_after == version_before == "0009"
        assert restored_command == "id"
        assert health_ok is True
        assert restored_env.read_text(encoding="utf-8") == "SECRET_KEY=drill-dummy-not-a-real-secret\n"
        assert restored_report.exists()
        assert _sha256(restored_malware) == hashlib.sha256(MALWARE_BYTES).hexdigest()
        assert _sha256(restored_object) == hashlib.sha256(OBJECT_BYTES).hexdigest()
        assert restored_s3_storage_path == f"s3://{S3_BUCKET}/{S3_OBJECT_KEY}"
        assert restored_s3_bytes == S3_OBJECT_BYTES
        assert hashlib.sha256(restored_s3_bytes).hexdigest() == hashlib.sha256(S3_OBJECT_BYTES).hexdigest()
        assert int(restored_s3_head["ContentLength"]) == len(S3_OBJECT_BYTES)
        assert [item["Key"] for item in s3_contents] == [S3_OBJECT_KEY]

        async def snapshot_db() -> tuple[dict[str, int], str | None]:
            snapshot_conn = await asyncpg.connect(
                user="kraken", password=pg_password_b, host="127.0.0.1",
                port=pg_b_port, database="krakendb",
            )
            try:
                snapshot_counts = {}
                for table in ("users", "attack_events", "attack_commands", "analysis_jobs"):
                    snapshot_counts[table] = await snapshot_conn.fetchval(
                        f"SELECT count(*) FROM {table}"
                    )
                snapshot_version = await snapshot_conn.fetchval(
                    "SELECT version_num FROM alembic_version"
                )
                rollback_table = await snapshot_conn.fetchval(
                    "SELECT to_regclass('public.k6_should_rollback')"
                )
                assert rollback_table is None, rollback_table
                return snapshot_counts, snapshot_version
            finally:
                await snapshot_conn.close()

        failure_modes: dict = {}

        # 1) Checksum mismatch: fails closed before touching the database.
        checksum_dir = negative_dir_b / "checksum"
        checksum_dir.mkdir(parents=True, exist_ok=True)
        checksum_bad = checksum_dir / db_backup_b.name
        checksum_bad.write_bytes(db_backup_b.read_bytes() + b"tampered")
        shutil.copy2(f"{db_backup_b}.sha256", f"{checksum_bad}.sha256")
        checksum_proc = subprocess.run(
            [bash, str(ROOT / "scripts" / "restore.sh"), "--yes", str(checksum_bad)],
            env=restore_env, text=True, capture_output=True, timeout=120,
        )
        assert checksum_proc.returncode != 0
        assert "FAILED" in (checksum_proc.stdout + checksum_proc.stderr)
        checksum_counts, checksum_version = await snapshot_db()
        assert checksum_counts == counts_after and checksum_version == "0009"
        failure_modes["checksum_mismatch"] = {
            "exit_code": checksum_proc.returncode,
            "rejected_before_db_change": True,
            "rows_preserved": True,
            "schema_version_preserved": True,
        }

        # 2) Database unavailable: docker exec into a missing container fails,
        #    existing rows and schema stay intact.
        db_down_env = dict(restore_env)
        db_down_env["RESTORE_DB_CONTAINER"] = "kraken-k6drill-missing-db"
        db_down_proc = subprocess.run(
            [bash, str(ROOT / "scripts" / "restore.sh"), "--yes", str(db_backup_b)],
            env=db_down_env, text=True, capture_output=True, timeout=120,
        )
        assert db_down_proc.returncode != 0
        db_down_counts, db_down_version = await snapshot_db()
        assert db_down_counts == counts_after and db_down_version == "0009"
        failure_modes["database_unavailable"] = {
            "exit_code": db_down_proc.returncode,
            "rows_preserved": True,
            "schema_version_preserved": True,
        }

        # 3) Interrupted/failing SQL restore: psql --single-transaction rolls
        #    back the partial table and keeps existing rows.
        rollback_archive = negative_dir_b / "kraken_backup_rollback.sql.gz.gpg"
        rollback_plain = negative_dir_b / "rollback.sql.gz"
        rollback_plain.write_bytes(gzip.compress(
            b"CREATE TABLE k6_should_rollback (id integer);\n"
            b"SELECT * FROM k6_table_that_does_not_exist;\n"
        ))
        gpg_bin = shutil.which("gpg")
        if not gpg_bin:
            raise RuntimeError("gpg not found")
        gpg_proc = subprocess.run(
            [gpg_bin, "--batch", "--yes", "--quiet", "--pinentry-mode", "loopback",
             "--symmetric", "--cipher-algo", "AES256", "--passphrase-file",
             str(passphrase_file_b), "--output", str(rollback_archive), str(rollback_plain)],
            text=True, capture_output=True, timeout=120,
        )
        if gpg_proc.returncode != 0:
            raise RuntimeError(f"gpg failed: {gpg_proc.stderr}")
        rollback_archive.with_name(rollback_archive.name + ".sha256").write_text(
            f"{_sha256(rollback_archive)}  {rollback_archive.name}\n", encoding="utf-8", newline="\n",
        )
        rollback_proc = subprocess.run(
            [bash, str(ROOT / "scripts" / "restore.sh"), "--yes", str(rollback_archive)],
            env=restore_env, text=True, capture_output=True, timeout=120,
        )
        assert rollback_proc.returncode != 0
        rollback_counts, rollback_version = await snapshot_db()
        assert rollback_counts == counts_after and rollback_version == "0009"
        for secret_name, secret_value in (
            ("passphrase", passphrase), ("target DB password", pg_password_b),
        ):
            assert secret_value not in (rollback_proc.stdout + rollback_proc.stderr), (
                f"{secret_name} printed in rollback restore logs"
            )
        failure_modes["interrupted_sql_rollback"] = {
            "exit_code": rollback_proc.returncode,
            "partial_table_rolled_back": True,
            "rows_preserved": True,
            "schema_version_preserved": True,
            "secrets_in_logs": False,
        }

        # 4) S3 unavailable: DB/file restore completes, S3 import fails; after
        #    the backend is reachable again, re-running restore recovers.
        await asyncio.to_thread(s3_b.delete_object, Bucket=S3_BUCKET, Key=S3_OBJECT_KEY)
        s3_down_env = dict(restore_env)
        s3_down_env["OBJECT_STORE_S3_ENDPOINT"] = "http://127.0.0.1:9"
        s3_down_proc = subprocess.run(
            [bash, str(ROOT / "scripts" / "restore.sh"), "--yes",
             "--files", str(config_backup_b), "--files", str(storage_backup_b),
             "--files", str(s3_backup_b), str(db_backup_b)],
            env=s3_down_env, text=True, capture_output=True, timeout=180,
        )
        assert s3_down_proc.returncode != 0
        s3_empty_after_failure = await asyncio.to_thread(
            s3_b.list_objects_v2, Bucket=S3_BUCKET, Prefix=f"{S3_PREFIX}/"
        )
        assert not (s3_empty_after_failure.get("Contents") or [])
        s3_retry_proc = subprocess.run(
            [bash, str(ROOT / "scripts" / "restore.sh"), "--yes",
             "--files", str(config_backup_b), "--files", str(storage_backup_b),
             "--files", str(s3_backup_b), str(db_backup_b)],
            env=restore_env, text=True, capture_output=True, timeout=180,
        )
        assert s3_retry_proc.returncode == 0, s3_retry_proc.stdout + s3_retry_proc.stderr
        s3_retry_counts, s3_retry_version = await snapshot_db()
        assert s3_retry_counts == counts_after and s3_retry_version == "0009"
        retry_head = await asyncio.to_thread(
            s3_b.head_object, Bucket=S3_BUCKET, Key=S3_OBJECT_KEY
        )
        def _retry_object_body() -> bytes:
            return s3_b.get_object(Bucket=S3_BUCKET, Key=S3_OBJECT_KEY)["Body"].read()

        retry_body = await asyncio.to_thread(_retry_object_body)
        assert retry_body == S3_OBJECT_BYTES
        assert int(retry_head["ContentLength"]) == len(S3_OBJECT_BYTES)
        for secret_name, secret_value in (
            ("passphrase", passphrase), ("target MinIO secret", minio_password_b),
            ("target DB password", pg_password_b),
        ):
            for label, proc in (("s3 down", s3_down_proc), ("s3 retry", s3_retry_proc)):
                assert secret_value not in (proc.stdout + proc.stderr), (
                    f"{secret_name} printed in {label} logs"
                )
        failure_modes["s3_unavailable_then_retry"] = {
            "first_exit_code": s3_down_proc.returncode,
            "retry_exit_code": s3_retry_proc.returncode,
            "s3_objects_after_failure": 0,
            "rows_and_schema_preserved_after_retry": True,
            "restored_s3_object_sha256_ok": True,
            "secrets_in_logs": False,
        }

        minio_image_id = docker(
            "image", "inspect", "elestio/minio:latest", "--format", "{{.Id}}"
        ).stdout.strip()
        evidence.update({
            "resources": {
                "source_host": {
                    "network": env_a.network,
                    "postgres_container": pg_a_name,
                    "postgres_host_port": pg_a_port,
                    "minio_container": minio_a_name,
                    "minio_host_port": minio_a_port,
                },
                "target_host": {
                    "network": env_b.network,
                    "postgres_container": pg_b_name,
                    "postgres_host_port": pg_b_port,
                    "minio_container": minio_b_name,
                    "minio_host_port": minio_b_port,
                },
                "images": {
                    "postgres": "postgres:16-alpine",
                    "minio": "elestio/minio:latest",
                    "minio_id": minio_image_id,
                },
            },
            "backup": {
                "seconds": backup_seconds,
                "archives": backup_archive_names,
                "sizes_bytes": backup_sizes,
                "database_archive": db_backup.name,
                "config_archive": config_backup.name,
                "storage_archive": storage_backup.name,
                "s3_archive": s3_backup.name,
                "checksum_sidecars_relative": True,
                "plaintext_markers_found": False,
            },
            "transfer": {
                "files": transferred_files,
                "destination_dir": transfer_dir_b.name,
                "source_host_removed_before_restore": True,
                "source_local_dirs_removed": True,
            },
            "cross_host": {
                "mode": (
                    "isolated second Docker stack (new network, volumes, loopback "
                    "ports, credentials and directories); not a separate physical host"
                ),
                "source_removed_before_restore": True,
                "distinct_network": env_a.network != env_b.network,
                "distinct_containers": pg_a_name != pg_b_name and minio_a_name != minio_b_name,
                "distinct_ports": pg_a_port != pg_b_port and minio_a_port != minio_b_port,
                "different_minio_credentials": (
                    (minio_user_a, minio_password_a) != (minio_user_b, minio_password_b)
                ),
                "different_db_password": pg_password_b != pg_password_a,
                "target_bucket_empty_before_restore": True,
            },
            "restore": {
                "seconds": restore_seconds,
                "counts_before": counts_before,
                "counts_after": counts_after,
                "schema_version_after": version_after,
                "health_query_ok": health_ok,
                "restored_command": restored_command,
                "restored_malware_sha256_ok": True,
                "restored_object_sha256_ok": True,
                "restored_config_ok": True,
                "restored_s3_object_key": S3_OBJECT_KEY,
                "restored_s3_object_bytes": len(restored_s3_bytes),
                "restored_s3_object_sha256_ok": True,
                "restored_s3_db_row_ok": True,
                "s3_objects_after_restore": len(s3_contents),
                "stdout_tail": [line for line in restore_proc.stdout.splitlines() if line.strip()][-4:],
            },
            "rto_seconds_measured": restore_seconds,
            "rpo_seconds": None,
            "rpo_target_seconds": RPO_TARGET_SECONDS,
            "rpo_definition": {
                "target_seconds": RPO_TARGET_SECONDS,
                "schedule": "daily at 02:00 in Dockerfile.backup crontab (backup container)",
                "measured": False,
                "observable_backup_status": True,
                "note": (
                    "RPO is policy: with one successful daily backup the maximum data "
                    "loss is the backup interval (up to 24 h) plus time to detect and "
                    "repair a failed run. backup.sh records last valid backup, age, "
                    "coverage, checksums and failures in backup_status.json; "
                    "backup_status.py and GET /api/v1/ops/backup-status expose the "
                    "age and an explicit alert when the target is exceeded or a "
                    "backup fails. The drill verifies status/archives and measures "
                    "backup window and RTO, not production RPO over time."
                ),
            },
            "backup_status": {
                "state": backup_status_evidence["state"],
                "alert": backup_status_evidence["alert"],
                "rpo_target_seconds": backup_status_evidence["rpo_target_seconds"],
                "rpo_exceeded": backup_status_evidence["rpo_exceeded"],
                "checksums_verified": backup_status_evidence["checksum_validation"]["checked"],
                "verified_archives": backup_status_evidence["checksum_validation"].get(
                    "verified_archives", []
                ),
                "coverage": backup_status_evidence["coverage"],
            },
            "failure_modes": failure_modes,
            "rpo_note": (
                "RPO declared (daily 02:00 schedule in Dockerfile.backup -> target "
                "<=24 h); backup status now measures age of last valid backup and "
                "alerts on failure/exceeded target. Production RPO over time is not "
                "measured by this drill."
            ),
            "backup_stdout_tail": [line for line in backup_out.stdout.splitlines() if line.strip()][-5:],
            "secrets_in_logs": False,
        })
    finally:
        env_a.cleanup()
        env_b.cleanup()
        after_containers = shared_containers()
        leftovers_a = env_a.leftovers()
        leftovers_b = env_b.leftovers()
        leftovers = {
            key: sorted(set(leftovers_a.get(key, [])) | set(leftovers_b.get(key, [])))
            for key in ("containers", "volumes", "networks")
        }
        result = cleanup_evidence("kraken-k6drill", before_containers, after_containers, leftovers)
        evidence["shared_stack"] = result["shared_stack"]
        evidence["cleanup"] = result["cleanup"]
        _rmtree(tmp_root)
    assert evidence["cleanup"]["clean"], evidence["cleanup"]
    evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
    return evidence


if __name__ == "__main__":
    print(json.dumps(asyncio.run(_main()), indent=2, default=str))
