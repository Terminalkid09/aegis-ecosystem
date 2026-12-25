"""K2/K3 real-dependency integration proof on isolated Docker Postgres + Redis.

Uses only local images (postgres:16-alpine, redis:7-alpine), a unique project
token, dedicated network/volume and loopback ports. Removes only resources it
created and verifies that no labelled resource remains. The shared stack is
only listed (before/after) to prove it was not changed.

Run from services/kraken:
    python scripts/k2_real_integration.py
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Import PyPI alembic before the service root is on sys.path (the local
# `alembic/` directory would otherwise shadow the package).
import alembic  # noqa: E402,F401
import alembic.command  # noqa: E402
import alembic.config  # noqa: E402

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from isolated_docker import IsolatedEnv, docker_available, shared_containers  # noqa: E402

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


def _alembic_cfg():
    cfg = alembic.config.Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    return cfg


async def _main() -> dict:
    evidence: dict = {"started_at": datetime.now(timezone.utc).isoformat()}
    if not docker_available():
        raise RuntimeError("Docker daemon is not available")
    env = IsolatedEnv(prefix="kraken-k2it")
    tmp_root = Path(tempfile.mkdtemp(prefix="kraken-k2it-data-"))
    samples_dir = tmp_root / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)
    env.create_network()
    before_containers = shared_containers()
    try:
        pg_name, pg_port = env.start_postgres()
        redis_name, redis_port = env.start_redis()
        evidence["resources"] = {
            "network": env.network,
            "postgres": {"container": pg_name, "host_port": pg_port},
            "redis": {"container": redis_name, "host_port": redis_port},
            "image_postgres": "postgres:16-alpine",
            "image_redis": "redis:7-alpine",
        }
        db_url = f"postgresql+asyncpg://kraken:kraken_it_pass@127.0.0.1:{pg_port}/krakendb"
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        os.environ.update({
            "DATABASE_URL": db_url,
            "REDIS_URL": redis_url,
            "DEBUG": "true",
            "SECRET_KEY": "k2-real-integration-secret-key-32-chars-min",
            "INTERNAL_API_KEY": "k2-real-integration-internal-key-32-chars",
            "DATA_DIR": str(tmp_root),
            "MALWARE_DIR": str(tmp_root / "malware"),
            "LOGS_DIR": str(tmp_root / "logs"),
            "SIEM_LOG_FILE": str(tmp_root / "logs" / "siem.jsonl"),
            "FILE_ANALYSIS_STORAGE_DIR": str(samples_dir),
            "OBJECT_STORE_BACKEND": "local",
            "RUFF": "",
        })

        # 1) Real PostgreSQL migrations 0001 -> head.
        # alembic/env.py calls asyncio.run(); run it in a worker thread so it
        # gets its own event loop and does not collide with this loop.
        started = time.perf_counter()
        await asyncio.to_thread(alembic.command.upgrade, _alembic_cfg(), "head")
        evidence["migration_upgrade_s"] = round(time.perf_counter() - started, 3)

        import asyncpg
        conn = await asyncpg.connect(
            user="kraken", password="kraken_it_pass", host="127.0.0.1",
            port=pg_port, database="krakendb",
        )
        try:
            version = await conn.fetchval("SELECT version_num FROM alembic_version")
            tables = [row["tablename"] for row in await conn.fetch(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
            )]
            assert version == "0009", f"head version is {version}"
            for table in ("attack_events", "attack_commands", "analysis_jobs",
                          "audit_logs", "sensor_telemetry", "sensor_nodes", "users"):
                assert table in tables, f"missing table {table}"
            evidence["migration"] = {
                "alembic_version": version,
                "table_count": len(tables),
                "has_sensor_telemetry": "sensor_telemetry" in tables,
            }

            # Reversible migration on real Postgres: 0009 -> 0008 -> head.
            started = time.perf_counter()
            await asyncio.to_thread(alembic.command.downgrade, _alembic_cfg(), "0008")
            down_version = await conn.fetchval("SELECT version_num FROM alembic_version")
            down_tables = {row["tablename"] for row in await conn.fetch(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
            )}
            assert down_version == "0008", f"downgrade version is {down_version}"
            assert "sensor_telemetry" not in down_tables
            await asyncio.to_thread(alembic.command.upgrade, _alembic_cfg(), "head")
            up_version = await conn.fetchval("SELECT version_num FROM alembic_version")
            up_tables = {row["tablename"] for row in await conn.fetch(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
            )}
            assert up_version == "0009" and "sensor_telemetry" in up_tables
            evidence["migration_rollback"] = {
                "downgrade_version": down_version,
                "reupgrade_version": up_version,
                "seconds": round(time.perf_counter() - started, 3),
            }
        finally:
            await conn.close()

        # 2) K2 retention on real PostgreSQL + local object store.
        from sqlalchemy import select, text
        from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

        from app.core.config import settings
        from app.models.models import AnalysisJob, AuditLog
        from app.services.retention import enforce_analysis_retention

        settings.FILE_ANALYSIS_STORAGE_DIR = str(samples_dir)
        settings.OBJECT_STORE_BACKEND = "local"
        engine = create_async_engine(db_url, pool_pre_ping=True)
        Session = async_sessionmaker(engine, expire_on_commit=False)
        now = datetime.now(timezone.utc)
        expired_ref = samples_dir / "k2-expired" / ("a" * 64)
        fresh_ref = samples_dir / "k2-fresh" / ("b" * 64)
        for ref, content in ((expired_ref, b"expired-sample"),
                             (fresh_ref, b"fresh-sample")):
            ref.parent.mkdir(parents=True, exist_ok=True)
            ref.write_bytes(content)
        try:
            async with Session() as db:
                db.add(AnalysisJob(
                    job_id="k2-pg-expired", sha256="a" * 64, filename="old.bin",
                    size=len(b"expired-sample"), storage_path=str(expired_ref),
                    status="completed", report={},
                    created_at=now - timedelta(days=120),
                ))
                db.add(AnalysisJob(
                    job_id="k2-pg-fresh", sha256="b" * 64, filename="new.bin",
                    size=len(b"fresh-sample"), storage_path=str(fresh_ref),
                    status="completed", report={},
                    created_at=now - timedelta(days=5),
                ))
                await db.commit()

                result = await enforce_analysis_retention(
                    db, retention_days=90, max_total_bytes=10 * 1024 * 1024,
                    now=now,
                )
                await db.commit()
                remaining = {
                    row.job_id for row in (await db.execute(
                        select(AnalysisJob).where(AnalysisJob.job_id.like("k2-pg-%"))
                    )).scalars().all()
                }
                audits = (await db.execute(
                    select(AuditLog).where(AuditLog.action == "retention.analysis_job.delete")
                )).scalars().all()
                assert remaining == {"k2-pg-fresh"}, remaining
                assert not expired_ref.exists(), "expired object not deleted"
                assert fresh_ref.exists(), "fresh object deleted"
                assert any(row.target_id == "k2-pg-expired" for row in audits)
                evidence["retention_postgres"] = {
                    "deleted_jobs_age": result.get("deleted_jobs_age") or [],
                    "deleted_objects": result.get("deleted_objects"),
                    "deleted_bytes": result.get("deleted_bytes"),
                    "remaining_jobs": sorted(remaining),
                    "expired_object_deleted": not expired_ref.exists(),
                    "fresh_object_kept": fresh_ref.exists(),
                    "audit_rows": len(audits),
                    "result_keys": sorted(result.keys()),
                }
                await db.execute(text("DELETE FROM analysis_jobs WHERE job_id LIKE 'k2-pg-%'"))
                await db.execute(text("DELETE FROM audit_logs WHERE action LIKE 'retention.%'"))
                await db.commit()
        finally:
            await engine.dispose()

        # 3) K1 Redis real: blacklist, single-use refresh jti, single-use SSO jti.
        import redis.asyncio as aioredis

        from app.db import redis as redis_module

        client = aioredis.from_url(redis_url, encoding="utf-8", decode_responses=True)
        redis_module.redis_client = client
        try:
            assert await client.ping() is True
            await redis_module.blacklist_token("k2-jti-black", 30)
            assert await redis_module.is_token_blacklisted("k2-jti-black") is True
            black_ttl = await client.ttl(f"{redis_module.TOKEN_BLACKLIST_PREFIX}k2-jti-black")
            assert 0 < black_ttl <= 30
            assert await redis_module.consume_refresh_jti("k2-jti-rt", 30) is True
            assert await redis_module.consume_refresh_jti("k2-jti-rt", 30) is False
            assert await redis_module.consume_refresh_jti("k2-jti-black", 30) is False
            assert await redis_module.consume_sso_jti("k2-jti-sso", 30) is True
            assert await redis_module.consume_sso_jti("k2-jti-sso", 30) is False
            rt_ttl = await client.ttl(f"{redis_module.REFRESH_USED_PREFIX}k2-jti-rt")
            sso_ttl = await client.ttl(f"{redis_module.SSO_USED_PREFIX}k2-jti-sso")
            assert rt_ttl > 0 and sso_ttl > 0
            evidence["redis_real"] = {
                "ping": True,
                "blacklist_ttl_s": black_ttl,
                "refresh_single_use": True,
                "refresh_rejected_when_blacklisted": True,
                "sso_single_use": True,
                "refresh_ttl_s": rt_ttl,
                "sso_ttl_s": sso_ttl,
            }
        finally:
            await client.aclose()
            redis_module.redis_client = None
    finally:
        env.cleanup()
        after_containers = shared_containers()
        leftovers = env.leftovers()
        evidence["shared_stack"] = {
            "before": len(before_containers),
            "after": len(after_containers),
            "unchanged": before_containers == after_containers,
        }
        evidence["cleanup"] = {"leftovers": leftovers, "clean": not any(leftovers.values())}
        import shutil
        shutil.rmtree(tmp_root, ignore_errors=True)
    assert evidence["shared_stack"]["unchanged"], "shared stack container set changed"
    assert evidence["cleanup"]["clean"], evidence["cleanup"]["leftovers"]
    evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
    return evidence


if __name__ == "__main__":
    out = asyncio.run(_main())
    print(json.dumps(out, indent=2, default=str))
