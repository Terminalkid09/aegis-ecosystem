"""Reproducible Brain ingest load harness on disposable PostgreSQL/Redis.

Seeds disposable agents with valid device-token proofs, then drives the real
HTTP ingest path via ``scripts/bench_ingest.py`` (batch endpoint, rate guard,
dedup, PostgreSQL fast-metrics writes) through a ramp and a sustained phase.
It records offered/accepted throughput, rejects, duplicates, latency, DB
growth, Redis growth and queue/loss counters. It refuses to reset a database
unless its name ends with ``_bench_test`` (override only with
``ALLOW_NON_TEST_DB=1``).

Run against a disposable Brain HTTP server (see the benchmark document for
the exact container commands); the companion ``scripts/scale_observe.py``
records container CPU/RSS and PostgreSQL/Redis stats for the same window.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse


def _db_name(url: str) -> str:
    return urlparse(url.replace("postgresql+asyncpg://", "postgresql://")).path.lstrip("/").split("?")[0]


async def _ensure_database(url: str) -> str:
    db_name = _db_name(url)
    allow = os.getenv("ALLOW_NON_TEST_DB", "").lower() in ("1", "true", "yes")
    if not allow and not db_name.lower().endswith("_bench_test"):
        raise RuntimeError(
            f"Refusing to reset {db_name!r}; use a disposable *_bench_test database"
        )
    import asyncpg
    parsed = urlparse(url.replace("postgresql+asyncpg://", "postgresql://"))
    root = (
        f"postgresql://{parsed.username}:{parsed.password}@{parsed.hostname}"
        f":{parsed.port or 5432}/postgres"
    )
    conn = await asyncpg.connect(root)
    try:
        exists = await conn.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", db_name)
        if not exists:
            await conn.execute(f'CREATE DATABASE "{db_name}"')
    finally:
        await conn.close()
    return db_name


def _parse_phases(value: str) -> list[tuple[str, float, float]]:
    phases: list[tuple[str, float, float]] = []
    for raw in (value or "").split(","):
        item = raw.strip()
        if not item:
            continue
        eps_text, _, seconds_text = item.partition(":")
        if not seconds_text:
            raise ValueError("--ramp entries must look like EPS:SECONDS")
        eps = float(eps_text)
        seconds = float(seconds_text)
        if eps <= 0 or seconds <= 0:
            raise ValueError("--ramp EPS and SECONDS must be > 0")
        phases.append((f"ramp-{int(eps) if eps.is_integer() else eps}", eps, seconds))
    if not phases:
        raise ValueError("--ramp must contain at least one EPS:SECONDS phase")
    return phases


def _environment() -> dict:
    cpu_model = ""
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass
    mem_bytes = None
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_bytes = int(line.split()[1]) * 1024
                break
    except Exception:
        pass
    cgroup = {}
    for name, path in (
        ("cpu.max", "/sys/fs/cgroup/cpu.max"),
        ("memory.max", "/sys/fs/cgroup/memory.max"),
        ("pids.max", "/sys/fs/cgroup/pids.max"),
    ):
        try:
            cgroup[name] = Path(path).read_text(encoding="utf-8").strip()
        except Exception:
            cgroup[name] = None
    return {
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
        "cpu_model": cpu_model or None,
        "mem_total_bytes": mem_bytes,
        "harness_cgroup": cgroup,
    }


async def _snapshot(database_url: str, redis_url: str) -> dict:
    import asyncpg
    import redis.asyncio as aioredis
    dsn = database_url.replace("postgresql+asyncpg://", "postgresql://")
    conn = await asyncpg.connect(dsn)
    try:
        row = await conn.fetchrow(
            """
            SELECT pg_database_size(current_database()) AS db_size_bytes,
                   (SELECT count(*) FROM telemetry) AS telemetry_rows,
                   (SELECT count(*) FROM alerts) AS alert_rows,
                   (SELECT count(*) FROM agents) AS agent_rows,
                   (SELECT count(*) FROM pg_stat_activity
                     WHERE datname = current_database()) AS connections,
                   (SELECT count(*) FROM pg_stat_activity
                     WHERE datname = current_database() AND wait_event_type = 'Lock') AS lock_waiters,
                   (SELECT xact_rollback FROM pg_stat_database
                     WHERE datname = current_database()) AS xact_rollback,
                   (SELECT deadlocks FROM pg_stat_database
                     WHERE datname = current_database()) AS deadlocks
            """
        )
        out = {key: int(value) if value is not None else None for key, value in dict(row).items()}
    finally:
        await conn.close()
    rc = aioredis.from_url(redis_url, decode_responses=True)
    try:
        info = await rc.info("memory")
        stats = await rc.info("stats")
        out.update({
            "redis_used_memory_bytes": int(info.get("used_memory", 0)),
            "redis_dbsize": int(await rc.dbsize()),
            "redis_evicted_keys": int(stats.get("evicted_keys", 0)),
            "redis_connected_clients": int((await rc.info("clients")).get("connected_clients", 0)),
        })
    finally:
        await rc.aclose()
    return out


async def _seed_agents(database_url: str, hosts: int) -> tuple[list[dict], str]:
    os.environ.setdefault("DEBUG", "true")
    os.environ.setdefault("JWT_SECRET", "test_jwt_secret_for_testing_only_32_chars_minimum_length")
    os.environ.setdefault("AGENT_ENROLL_KEY", "test_enrollment_token_16_chars_min")
    os.environ.setdefault("MASTER_KEY_B64", "Q/wCZ5reU82bQpZppUc6Qq80sybBPz4Q276NbMBF97Q=")
    os.environ["DATABASE_URL"] = database_url
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
    from app.core.security import device_token_proof, hash_password
    from app.database.base import Base
    from app.database.models import Agent
    engine = create_async_engine(database_url, pool_size=5, max_overflow=5, echo=False)
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    secret = "bench-test-agent-secret-" + uuid.uuid4().hex[:12]
    secret_hash = hash_password(secret)
    proof = device_token_proof(secret, secret_hash)
    agents: list[dict] = []
    async with factory() as db:
        for index in range(hosts):
            agent_id = uuid.uuid4()
            db.add(Agent(
                agent_id=agent_id, hostname=f"bench-load-{index:03d}", os_type="linux",
                agent_type="unified", device_token_hash=secret_hash,
                meta={"device_token_proof": proof, "benchmark": "ingest-load"},
            ))
            agents.append({"agent_id": str(agent_id), "secret": secret})
        await db.commit()
    await engine.dispose()
    return agents, secret


def _run_phase(args, bench_script: Path, agents_file: Path, label: str, eps: float, seconds: float) -> dict:
    cmd = [
        sys.executable, str(bench_script),
        "--base", args.base.rstrip("/"),
        "--path", "/api/v1/telemetry/report/batch",
        "--hosts", str(args.hosts),
        "--events-per-second", str(eps),
        "--duration-minutes", str(seconds / 60.0),
        "--batch-size", str(args.batch_size),
        "--agents-file", str(agents_file),
        "--report-interval", str(min(args.report_interval, max(1.0, seconds))),
        "--timeout", str(args.timeout),
        "--max-p95-ms", str(args.max_p95_ms),
        "--min-achieved-ratio", str(args.min_achieved_ratio),
        "--max-lost-events", "0",
    ]
    started = time.perf_counter()
    proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
    elapsed = round(time.perf_counter() - started, 3)
    stdout = proc.stdout.strip()
    try:
        result = json.loads(stdout)
    except Exception:
        start = stdout.rfind("{")
        result = json.loads(stdout[start:]) if start >= 0 else {"raw_stdout": stdout[:4000]}
    result["_meta"] = {"label": label, "exit_code": proc.returncode,
                       "wall_seconds": elapsed,
                       "stderr_tail": proc.stderr[-2000:] if proc.stderr else ""}
    return result


async def run(args) -> dict:
    database_url = args.database_url or os.environ.get("DATABASE_URL", "")
    redis_url = args.redis_url or os.environ.get("REDIS_URL", "")
    if not database_url or not redis_url:
        raise RuntimeError("DATABASE_URL and REDIS_URL are required")
    db_name = await _ensure_database(database_url)
    os.environ["DATABASE_URL"] = database_url
    os.environ["REDIS_URL"] = redis_url
    bench_script = Path(__file__).resolve().parents[2] / "scripts" / "bench_ingest.py"
    if not bench_script.is_file():
        raise RuntimeError(f"bench_ingest.py not found at {bench_script}")

    phases = _parse_phases(args.ramp)
    if args.sustained_seconds > 0:
        phases.append((
            f"sustained-{int(args.sustained_eps) if float(args.sustained_eps).is_integer() else args.sustained_eps}",
            float(args.sustained_eps), float(args.sustained_seconds),
        ))

    agents, _secret = await _seed_agents(database_url, args.hosts)
    tmp = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", suffix=".json", prefix="bench-agents-", delete=False
    )
    try:
        json.dump({"agents": agents}, tmp)
        tmp.close()
        agents_file = Path(tmp.name)
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        before_all = await _snapshot(database_url, redis_url)
        phase_results: list[dict] = []
        for label, eps, seconds in phases:
            before = await _snapshot(database_url, redis_url)
            result = _run_phase(args, bench_script, agents_file, label, eps, seconds)
            after = await _snapshot(database_url, redis_url)
            result["db_before"] = before
            result["db_after"] = after
            result["db_delta"] = {
                key: (after[key] - before[key])
                if isinstance(after.get(key), int) and isinstance(before.get(key), int) else None
                for key in (
                    "db_size_bytes", "telemetry_rows", "alert_rows", "connections",
                    "lock_waiters", "redis_used_memory_bytes", "redis_dbsize",
                    "redis_evicted_keys",
                )
            }
            phase_results.append(result)
            print(
                f"[{label}] target={eps:g} ev/s duration={seconds:g}s "
                f"achieved={result.get('events_per_s')} ratio={result.get('achieved_ratio')} "
                f"p95={result.get('p95_ms')}ms exit={result['_meta']['exit_code']}",
                flush=True,
            )
        after_all = await _snapshot(database_url, redis_url)
        sustained = [p for p in phase_results if str(p.get("_meta", {}).get("label", "")).startswith("sustained-")]
        ramp = [p for p in phase_results if p not in sustained]
        summary = {
            "schema": "aegis-brain-ingest-load-v1",
            "base": args.base.rstrip("/"),
            "database_name": db_name,
            "config": {
                "hosts": args.hosts,
                "batch_size": args.batch_size,
                "path": "/api/v1/telemetry/report/batch",
                "payload": {
                    "event_type": "SYSTEM_METRICS", "cpu_usage": 12.5,
                    "ram_usage": 33.0, "disk_free": 1_000_000, "disk_total": 2_000_000,
                    "event_id": "uuid per event", "timestamp": "UTC ISO-8601",
                },
                "ramp": [
                    {"label": label, "eps": eps, "seconds": seconds}
                    for label, eps, seconds in phases if not label.startswith("sustained-")
                ],
                "sustained": next(
                    ({"label": label, "eps": eps, "seconds": seconds}
                     for label, eps, seconds in phases if label.startswith("sustained-")),
                    None,
                ),
                "thresholds": {
                    "min_achieved_ratio": args.min_achieved_ratio,
                    "max_p95_ms": args.max_p95_ms,
                    "max_lost_events": 0,
                },
            },
            "environment": _environment(),
            "database_initial": before_all,
            "database_final": after_all,
            "database_growth": {
                key: (after_all[key] - before_all[key])
                if isinstance(after_all.get(key), int) and isinstance(before_all.get(key), int) else None
                for key in ("db_size_bytes", "telemetry_rows", "alert_rows", "redis_used_memory_bytes", "redis_dbsize")
            },
            "phases": phase_results,
            "peak_ramp_events_per_s": max(
                (float(p.get("events_per_s") or 0.0) for p in ramp), default=0.0
            ),
            "sustained_events_per_s": float(sustained[-1].get("events_per_s") or 0.0) if sustained else None,
            "sustained_passed_harness_thresholds": (
                bool(sustained[-1].get("passed")) if sustained else None
            ),
        }
        out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return summary
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


def main() -> int:
    ap = argparse.ArgumentParser(description="Brain ingest load harness (disposable stack)")
    ap.add_argument("--base", required=True, help="URL of disposable Brain HTTP server")
    ap.add_argument("--database-url", default="")
    ap.add_argument("--redis-url", default="")
    ap.add_argument("--hosts", type=int, default=100)
    ap.add_argument("--batch-size", type=int, default=20)
    ap.add_argument("--ramp", default="500:20,1000:20,2000:20,3000:20,4000:20,5000:20")
    ap.add_argument("--sustained-eps", type=float, default=5000.0)
    ap.add_argument("--sustained-seconds", type=float, default=120.0)
    ap.add_argument("--report-interval", type=float, default=10.0)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--max-p95-ms", type=float, default=2000.0)
    ap.add_argument("--min-achieved-ratio", type=float, default=0.98)
    ap.add_argument("--out", required=True, help="JSON report path")
    args = ap.parse_args()
    summary = asyncio.run(run(args))
    failed_phases = [
        str(p.get("_meta", {}).get("label", "unknown"))
        for p in summary["phases"]
        if int(p.get("_meta", {}).get("exit_code", 1)) != 0
    ]
    if summary["sustained_passed_harness_thresholds"] is False:
        failed_phases.append("sustained-thresholds")
    print(json.dumps({
        "out": args.out,
        "peak_ramp_events_per_s": summary["peak_ramp_events_per_s"],
        "sustained_events_per_s": summary["sustained_events_per_s"],
        "sustained_passed_harness_thresholds": summary["sustained_passed_harness_thresholds"],
        "failed_phases": failed_phases,
    }, indent=2))
    return 2 if failed_phases else 0


if __name__ == "__main__":
    raise SystemExit(main())
