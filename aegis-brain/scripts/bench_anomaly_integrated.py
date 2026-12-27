"""Integrated anomaly-path benchmark on disposable PostgreSQL and Redis.

Runs ``telemetry_service.process_telemetry`` (agent lookup, Telemetry insert,
anomaly analysis with real Redis history/streak/last-seen, alert persistence,
commit and post-commit hooks) against a dedicated database on a disposable
PostgreSQL instance and a real Redis instance. It refuses non-test database
names. This is a reproducible lab measurement, not a production capacity or
false-positive claim.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import statistics
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse


def _latency_summary(samples_us: list[float]) -> dict[str, float]:
    ordered = sorted(samples_us)
    if not ordered:
        return {"p50_us": 0.0, "p95_us": 0.0, "mean_us": 0.0}
    index95 = min(len(ordered) - 1, int(len(ordered) * 0.95))
    return {
        "p50_us": round(statistics.median(ordered), 2),
        "p95_us": round(ordered[index95], 2),
        "mean_us": round(statistics.fmean(ordered), 2),
    }


def _maxrss_mib() -> float:
    try:
        import resource
        value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # Linux reports KiB; macOS reports bytes.
        if sys.platform == "darwin":
            return round(value / (1024 * 1024), 2)
        return round(value / 1024, 2)
    except Exception:
        return 0.0


def _rss_mib() -> float:
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return round(int(line.split()[1]) / 1024, 2)
    except Exception:
        pass
    return 0.0


def _db_name_from_url(url: str) -> str:
    path = urlparse(url.replace("postgresql+asyncpg://", "postgresql://")).path
    return path.lstrip("/").split("?")[0]


async def _ensure_db(url: str, db_name: str) -> None:
    allow_override = os.getenv("ALLOW_NON_TEST_DB", "").lower() in ("1", "true", "yes")
    if not allow_override and not db_name.lower().endswith("bench_test"):
        raise RuntimeError(
            f"Refusing benchmark drop/create on {db_name!r}; use a disposable *bench_test DB."
        )
    import asyncpg
    parsed = urlparse(url.replace("postgresql+asyncpg://", "postgresql://"))
    dsn_root = (
        f"postgresql://{parsed.username}:{parsed.password}@{parsed.hostname}"
        f":{parsed.port or 5432}/postgres"
    )
    conn = await asyncpg.connect(dsn_root)
    try:
        exists = await conn.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", db_name)
        if not exists:
            await conn.execute(f'CREATE DATABASE "{db_name}"')
    finally:
        await conn.close()


async def run(args) -> dict:
    database_url = os.environ.get("DATABASE_URL", "")
    if not database_url:
        raise RuntimeError("DATABASE_URL is required")
    db_name = _db_name_from_url(database_url)
    await _ensure_db(database_url, db_name)

    os.environ.setdefault("DEBUG", "true")
    os.environ.setdefault("JWT_SECRET", "test_jwt_secret_for_testing_only_32_chars_minimum_length")
    os.environ.setdefault("AGENT_ENROLL_KEY", "test_enrollment_token_16_chars_min")
    os.environ.setdefault("MASTER_KEY_B64", "Q/wCZ5reU82bQpZppUc6Qq80sybBPz4Q276NbMBF97Q=")

    from sqlalchemy import delete, func, select
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
    from app.database.connection import Base
    from app.database.models import Agent, Alert, Telemetry
    from app.services import telemetry_service as ts

    engine = create_async_engine(database_url, pool_size=5, max_overflow=5, echo=False)
    session_factory = async_sessionmaker(
        bind=engine, class_=AsyncSession, expire_on_commit=False,
        autocommit=False, autoflush=False,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)

    from redis.asyncio import from_url as redis_from_url
    rc = redis_from_url(os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0"), decode_responses=True)
    await rc.ping()
    redis_db = urlparse(os.environ.get("REDIS_URL", "/0")).path.lstrip("/") or "0"

    base_dt = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)

    async def run_phase(label: str, events: int, warmup: bool) -> dict:
        agent_id = uuid.uuid4()
        agent_id_str = str(agent_id)
        async with session_factory() as db:
            db.add(Agent(
                agent_id=agent_id, hostname="bench-host", os_type="linux",
                agent_type="unified", capabilities={"sensor_mode": "ebpf"},
            ))
            await db.commit()
        samples: list[float] = []
        cpu_before = time.process_time()
        wall_before = time.perf_counter()
        for index in range(events):
            value = 50.0 + ((index % 5) - 2) * 0.5
            if not warmup and index % 97 == 96:
                value = 99.0
            data = {
                "agent_id": agent_id_str,
                "event_type": "METRICS_REPORT",
                "timestamp": base_dt + timedelta(seconds=index * 10),
                "cpu_usage": value,
                "ram_usage": 40.0,
                "hostname": "bench-host",
                "os": "linux",
            }
            start = time.perf_counter_ns()
            async with session_factory() as db:
                await ts.process_telemetry(db, agent_id, data)
            samples.append((time.perf_counter_ns() - start) / 1000.0)
        wall = time.perf_counter() - wall_before
        cpu = time.process_time() - cpu_before
        async with session_factory() as db:
            telemetry_rows = await db.scalar(
                select(func.count()).select_from(Telemetry).where(Telemetry.device_id == agent_id)
            )
            alert_rows = await db.scalar(
                select(func.count()).select_from(Alert).where(Alert.agent_id == agent_id)
            )
        redis_keys = 0
        async for _key in rc.scan_iter(match=f"*{agent_id_str}*"):
            redis_keys += 1
        result = {
            "label": label,
            "events": events,
            "wall_s": round(wall, 4),
            "cpu_s": round(cpu, 4),
            "cpu_per_event_ms": round((cpu / events) * 1000.0, 4) if events else 0.0,
            "latency": _latency_summary(samples),
            "telemetry_rows": int(telemetry_rows or 0),
            "alert_rows": int(alert_rows or 0),
            "redis_keys": redis_keys,
        }
        # Cleanup only the rows and keys created by this phase.
        async with session_factory() as db:
            await db.execute(delete(Alert).where(Alert.agent_id == agent_id))
            await db.execute(delete(Telemetry).where(Telemetry.device_id == agent_id))
            await db.execute(delete(Agent).where(Agent.agent_id == agent_id))
            await db.commit()
        async for key in rc.scan_iter(match=f"*{agent_id_str}*"):
            await rc.delete(key)
        return result

    warm = await run_phase("warmup", args.warmup, True) if args.warmup > 0 else {
        "label": "warmup", "events": 0, "wall_s": 0.0, "cpu_s": 0.0,
        "cpu_per_event_ms": 0.0, "latency": _latency_summary([]),
        "telemetry_rows": 0, "alert_rows": 0, "redis_keys": 0,
    }
    measured = await run_phase(args.label, args.events, False)
    maxrss = _maxrss_mib()
    rss_after = _rss_mib()
    try:
        await ts.redis_client.aclose()
    except Exception:
        pass
    await rc.aclose()
    await engine.dispose()
    return {
        "label": args.label,
        "fixture_note": (
            "disposable PostgreSQL/Redis integrated telemetry path; synthetic deterministic "
            "workload, not production capacity/FP measurement"
        ),
        "config": {
            "events": args.events,
            "warmup_events": args.warmup,
            "database_name": db_name,
            "redis_db": redis_db,
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "warmup": warm,
        "measured": measured,
        "memory": {"maxrss_mib": maxrss, "rss_after_mib": rss_after},
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="integrated-after")
    parser.add_argument("--events", type=int, default=300)
    parser.add_argument("--warmup", type=int, default=30)
    parser.add_argument("--out")
    args = parser.parse_args()
    result = asyncio.run(run(args))
    text = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
