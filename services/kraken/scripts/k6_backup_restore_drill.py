"""K6 backup/restore drill on an isolated disposable PostgreSQL container.

Creates an isolated Docker project (network/volume/container with a unique
label), applies real migrations, seeds rows and files, runs scripts/backup.sh
(encrypted with GPG), destroys the state, runs scripts/restore.sh and verifies
row counts, object hashes, config files, schema version and health query.
Only resources created by this run are removed and cleanup is verified.

Run from services/kraken:
    python scripts/k6_backup_restore_drill.py
"""
from __future__ import annotations

import asyncio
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

from isolated_docker import IsolatedEnv, docker_available, shared_containers  # noqa: E402

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


def _alembic_cfg():
    cfg = alembic.config.Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    return cfg


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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
    env_res = IsolatedEnv(prefix="kraken-k6drill")
    tmp_root = Path(tempfile.mkdtemp(prefix="kraken-k6drill-"))
    app_dir = tmp_root / "app"
    backup_dir = tmp_root / "backups"
    restore_app_dir = tmp_root / "restored-app"
    external_storage = tmp_root / "external-object-store"
    passphrase_file = tmp_root / "backup_passphrase"
    for directory in (app_dir / "data" / "malware", app_dir / "data" / "reports",
                      backup_dir, external_storage):
        directory.mkdir(parents=True, exist_ok=True)

    passphrase = secrets.token_hex(24)
    passphrase_file.write_text(passphrase + "\n", encoding="utf-8")
    try:
        os.chmod(passphrase_file, 0o400)
    except OSError:
        pass

    # Fixtures: config, sample/object files.
    (app_dir / ".env").write_text("SECRET_KEY=drill-dummy-not-a-real-secret\n", encoding="utf-8")
    (app_dir / "data" / "reports" / "r.json").write_text('{"report": "k6"}', encoding="utf-8")
    malware_bytes = b"kraken-k6-malware-fixture"
    (app_dir / "data" / "malware" / "sample.bin").write_bytes(malware_bytes)
    object_bytes = b"kraken-k6-object-storage-fixture"
    external_object = external_storage / "obj-1.bin"
    external_object.write_bytes(object_bytes)

    env_res.create_network()
    before_containers = shared_containers()
    try:
        pg_name, pg_port = env_res.start_postgres()
        os.environ.update({
            "DATABASE_URL": f"postgresql+asyncpg://kraken:kraken_it_pass@127.0.0.1:{pg_port}/krakendb",
            "DEBUG": "true",
            "SECRET_KEY": "k6-drill-secret-key-32-characters-minimum",
            "INTERNAL_API_KEY": "k6-drill-internal-key-32-characters-minimum",
            "DATA_DIR": str(app_dir / "data"),
            "MALWARE_DIR": str(app_dir / "data" / "malware"),
            "LOGS_DIR": str(app_dir / "data" / "logs"),
            "SIEM_LOG_FILE": str(app_dir / "data" / "logs" / "siem.jsonl"),
        })
        await asyncio.to_thread(alembic.command.upgrade, _alembic_cfg(), "head")

        import asyncpg
        conn = await asyncpg.connect(
            user="kraken", password="kraken_it_pass", host="127.0.0.1",
            port=pg_port, database="krakendb",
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
                "c" * 64, len(malware_bytes), str(external_object),
            )
            counts_before = {}
            for table in ("users", "attack_events", "attack_commands", "analysis_jobs"):
                counts_before[table] = await conn.fetchval(f"SELECT count(*) FROM {table}")
            version_before = await conn.fetchval("SELECT version_num FROM alembic_version")
        finally:
            await conn.close()

        base_env = os.environ.copy()
        base_env.update({
            "BACKUP_DIR": str(backup_dir),
            "APP_DIR": str(app_dir),
            "DB_HOST": "127.0.0.1",
            "DB_PORT": str(pg_port),
            "DB_USER": "kraken",
            "DB_PASSWORD": "kraken_it_pass",
            "DB_NAME": "krakendb",
            "BACKUP_PASSPHRASE_FILE": str(passphrase_file),
            "FILE_ANALYSIS_STORAGE_DIR": str(external_storage),
            "MALWARE_DIR": str(app_dir / "data" / "malware"),
            "BACKUP_DB_CONTAINER": pg_name,
        })

        started = time.perf_counter()
        backup_out = _run_script("backup.sh", base_env)
        backup_seconds = round(time.perf_counter() - started, 3)
        backup_files = sorted(p for p in backup_dir.iterdir() if p.is_file())
        db_backup = next(p for p in backup_files if p.name.startswith("kraken_backup_") and p.name.endswith(".gpg"))
        config_backup = next(p for p in backup_files if p.name.startswith("kraken_config_") and p.name.endswith(".gpg"))
        storage_backup = next(p for p in backup_files if p.name.startswith("kraken_storage_") and p.name.endswith(".gpg"))

        # Checksums and encryption checks (no plaintext in the bundle).
        for archive in (db_backup, config_backup, storage_backup):
            # GNU coreutils escapes Windows backslashes with a leading '\'.
            recorded = Path(f"{archive}.sha256").read_text(encoding="utf-8").split()[0].lstrip("\\")
            assert recorded == _sha256(archive), f"checksum mismatch for {archive.name}"
            raw = archive.read_bytes()
            for marker in (b"CREATE TABLE", malware_bytes, object_bytes, passphrase.encode()):
                assert marker not in raw, f"plaintext marker in {archive.name}"
        assert b"SECRET_KEY" not in config_backup.read_bytes()

        # Destroy local state to prove restore.
        shutil.rmtree(app_dir)
        shutil.rmtree(external_storage)
        restore_app_dir.mkdir(parents=True, exist_ok=True)

        restore_env = os.environ.copy()
        restore_env.update({
            "BACKUP_PASSPHRASE_FILE": str(passphrase_file),
            "DB_HOST": "127.0.0.1",
            "DB_PORT": str(pg_port),
            "DB_USER": "kraken",
            "DB_PASSWORD": "kraken_it_pass",
            "DB_NAME": "krakendb",
            "RESTORE_DB_CONTAINER": pg_name,
            "RESTORE_APP_DIR": str(restore_app_dir),
            "RESTORE_YES": "1",
        })
        started = time.perf_counter()
        # restore.sh takes positional args; invoke it explicitly here.
        bash = shutil.which("bash")
        restore_proc = subprocess.run(
            [bash, str(ROOT / "scripts" / "restore.sh"), "--yes",
             "--files", str(config_backup), "--files", str(storage_backup), str(db_backup)],
            env=restore_env, text=True, capture_output=True, timeout=300,
        )
        restore_seconds = round(time.perf_counter() - started, 3)
        if restore_proc.returncode != 0:
            raise RuntimeError(f"restore.sh failed: {restore_proc.stdout}\n{restore_proc.stderr}")

        conn = await asyncpg.connect(
            user="kraken", password="kraken_it_pass", host="127.0.0.1",
            port=pg_port, database="krakendb",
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
            health_ok = (await conn.fetchval("SELECT 1")) == 1
        finally:
            await conn.close()

        restored_env = restore_app_dir / ".env"
        restored_report = restore_app_dir / "data" / "reports" / "r.json"
        restored_malware = restore_app_dir / "data" / "malware" / "sample.bin"
        restored_object = restore_app_dir / "storage" / external_storage.name / "obj-1.bin"
        assert counts_after == counts_before, (counts_before, counts_after)
        assert version_after == version_before == "0009"
        assert restored_command == "id"
        assert health_ok is True
        assert restored_env.read_text(encoding="utf-8") == "SECRET_KEY=drill-dummy-not-a-real-secret\n"
        assert restored_report.exists()
        assert _sha256(restored_malware) == hashlib.sha256(malware_bytes).hexdigest()
        assert _sha256(restored_object) == hashlib.sha256(object_bytes).hexdigest()

        evidence.update({
            "resources": {
                "network": env_res.network,
                "postgres_container": pg_name,
                "image": "postgres:16-alpine",
            },
            "backup": {
                "seconds": backup_seconds,
                "archives": [p.name for p in backup_files if p.name.endswith(".gpg")],
                "sizes_bytes": {p.name: p.stat().st_size for p in backup_files if p.name.endswith(".gpg")},
                "database_archive": db_backup.name,
                "config_archive": config_backup.name,
                "storage_archive": storage_backup.name,
                "plaintext_markers_found": False,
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
                "stdout_tail": [line for line in restore_proc.stdout.splitlines() if line.strip()][-4:],
            },
            "rto_seconds_measured": restore_seconds,
            "rpo_seconds": None,
            "rpo_note": "RPO depends on the operator backup schedule; no scheduler is bundled, so RPO is declared, not measured.",
            "backup_stdout_tail": [line for line in backup_out.stdout.splitlines() if line.strip()][-5:],
        })
    finally:
        env_res.cleanup()
        after_containers = shared_containers()
        leftovers = env_res.leftovers()
        evidence["shared_stack"] = {
            "before": len(before_containers),
            "after": len(after_containers),
            "unchanged": before_containers == after_containers,
        }
        evidence["cleanup"] = {"leftovers": leftovers, "clean": not any(leftovers.values())}
        shutil.rmtree(tmp_root, ignore_errors=True)
    assert evidence["shared_stack"]["unchanged"], "shared stack container set changed"
    assert evidence["cleanup"]["clean"], evidence["cleanup"]["leftovers"]
    evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
    return evidence


if __name__ == "__main__":
    print(json.dumps(asyncio.run(_main()), indent=2, default=str))
