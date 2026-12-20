#!/usr/bin/env python3
"""Read-only sampler for the 100 hosts / 5,000 events/s scale run.

`scripts/bench_ingest.py` records the client side: latency, status codes and
Brain `/metrics`. This companion records the rest of the path during the same
window: container CPU/RAM/IO, PostgreSQL connections/IO/database size (and
`pg_stat_statements` when installed), Redis memory/clients/evictions, optional
disk paths and agent spool, plus Brain readiness and metrics.

The script is read-only. It never sends telemetry, restarts services or changes
configuration. A missing optional source is recorded as an error in the sample
instead of stopping the run. No secret is printed or stored.

Example (run in a second terminal during the 60-minute benchmark):
    python scripts/scale_observe.py --duration-minutes 61 --interval 15 \
      --base https://aegis.local:18443 --host-header aegis.local --insecure \
      --containers aegis-brain,aegis-postgres,aegis-redis,aegis-caddy \
      --pg-container aegis-postgres --pg-user postgres --pg-db aegis \
      --redis-container aegis-redis --require-pg-stat-statements \
      --out docs/benchmarks/5.0/raw/scale-100x5000/observe.jsonl
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import bench_ingest  # noqa: E402
import requests  # noqa: E402

SCHEMA = "aegis-scale-observe-v1"
DEFAULT_CONTAINERS = (
    "aegis-brain,aegis-postgres,aegis-redis,aegis-caddy,aegis-frontend,aegis-dnsmasq"
)
_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]*)\s*$")
_UNITS = {
    "": 1,
    "b": 1,
    "kb": 1000, "kib": 1024,
    "mb": 1000 ** 2, "mib": 1024 ** 2,
    "gb": 1000 ** 3, "gib": 1024 ** 3,
    "tb": 1000 ** 4, "tib": 1024 ** 4,
}

PG_STATS_SQL = """
SELECT json_build_object(
  'database', current_database(),
  'size_bytes', pg_database_size(current_database()),
  'connections', (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()),
  'active', (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND state='active'),
  'idle_in_transaction', (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND state='idle in transaction'),
  'lock_waiters', (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'),
  'numbackends', numbackends,
  'xact_commit', xact_commit,
  'xact_rollback', xact_rollback,
  'blks_read', blks_read,
  'blks_hit', blks_hit,
  'blk_read_time_ms', blk_read_time,
  'blk_write_time_ms', blk_write_time,
  'tup_inserted', tup_inserted,
  'tup_updated', tup_updated,
  'tup_deleted', tup_deleted,
  'temp_bytes', temp_bytes,
  'deadlocks', deadlocks
)::text
FROM pg_stat_database
WHERE datname = current_database();
""".strip()

PG_STATEMENTS_SQL = """
SELECT json_build_object(
  'available', true,
  'top', coalesce((
    SELECT json_agg(t)
    FROM (
      SELECT
        queryid::text AS queryid,
        calls,
        round(total_exec_time::numeric, 3) AS total_exec_ms,
        round(mean_exec_time::numeric, 3) AS mean_exec_ms,
        rows,
        left(query, 160) AS query
      FROM pg_stat_statements
      ORDER BY total_exec_time DESC
      LIMIT 10
    ) t
  ), '[]'::json)
)::text;
""".strip()

PG_EXTENSION_SQL = (
    "SELECT coalesce((SELECT extname FROM pg_extension "
    "WHERE extname = 'pg_stat_statements'), '');"
)

REDIS_SHELL = (
    'if [ -n "${REDIS_PASSWORD:-}" ]; then '
    'redis-cli --no-auth-warning -a "$REDIS_PASSWORD" INFO memory; '
    'echo __AEGIS_CLIENTS__; redis-cli --no-auth-warning -a "$REDIS_PASSWORD" INFO clients; '
    'echo __AEGIS_STATS__; redis-cli --no-auth-warning -a "$REDIS_PASSWORD" INFO stats; '
    'echo __AEGIS_DBSIZE__; redis-cli --no-auth-warning -a "$REDIS_PASSWORD" DBSIZE; '
    'else redis-cli INFO memory; echo __AEGIS_CLIENTS__; redis-cli INFO clients; '
    'echo __AEGIS_STATS__; redis-cli INFO stats; echo __AEGIS_DBSIZE__; redis-cli DBSIZE; fi'
)


def run_command(argv: list[str], timeout: float = 30.0) -> tuple[int, str, str]:
    """Run a command without a shell; return (rc, stdout, stderr)."""
    try:
        proc = subprocess.run(
            argv, check=False, text=True, capture_output=True, timeout=timeout
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)[:200]
    return proc.returncode, proc.stdout, proc.stderr.strip()[:400]


def parse_size_bytes(value: str | None) -> int | None:
    if value is None:
        return None
    match = _SIZE_RE.match(str(value))
    if not match:
        return None
    number, unit = match.groups()
    factor = _UNITS.get(unit.lower())
    if factor is None:
        return None
    return int(float(number) * factor)


def _split_pair(value: str | None) -> tuple[int | None, int | None]:
    if not value:
        return None, None
    left, _, right = str(value).partition("/")
    return parse_size_bytes(left), parse_size_bytes(right)


def _parse_percent(value: str | None) -> float | None:
    if value is None:
        return None
    text = str(value).strip().rstrip("%").strip()
    try:
        return round(float(text), 3)
    except ValueError:
        return None


def parse_docker_stats_line(line: str) -> dict | None:
    try:
        row = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(row, dict):
        return None
    name = str(row.get("Name") or row.get("Container") or "").strip()
    if not name:
        return None
    mem_usage, mem_limit = _split_pair(str(row.get("MemUsage") or ""))
    net_rx, net_tx = _split_pair(str(row.get("NetIO") or ""))
    block_read, block_write = _split_pair(str(row.get("BlockIO") or ""))
    try:
        pids = int(str(row.get("PIDs") or "").strip() or 0)
    except ValueError:
        pids = None
    return {
        "name": name,
        "container": str(row.get("Container") or name),
        "cpu_pct": _parse_percent(str(row.get("CPUPerc") or "")),
        "mem_pct": _parse_percent(str(row.get("MemPerc") or "")),
        "mem_usage_bytes": mem_usage,
        "mem_limit_bytes": mem_limit,
        "net_rx_bytes": net_rx,
        "net_tx_bytes": net_tx,
        "block_read_bytes": block_read,
        "block_write_bytes": block_write,
        "pids": pids,
    }


def sample_containers(containers: list[str], runner=run_command) -> dict:
    if not containers:
        return {"ok": False, "error": "no containers configured"}
    rc, out, err = runner(
        ["docker", "stats", "--no-stream", "--format", "{{json .}}", *containers],
        timeout=45.0,
    )
    if rc != 0:
        return {"ok": False, "error": err or f"docker stats exit {rc}"}
    parsed: dict[str, dict] = {}
    for line in out.splitlines():
        row = parse_docker_stats_line(line)
        if row is not None:
            parsed[row["name"]] = row
    if not parsed:
        return {"ok": False, "error": "docker stats returned no rows"}
    return {"ok": True, "containers": parsed}


def _psql(container: str, user: str, db: str, sql: str, runner=run_command) -> tuple[int, str]:
    rc, out, err = runner(
        [
            "docker", "exec", container, "psql",
            "-U", user, "-d", db, "-X", "-q", "-A", "-t",
            "-v", "ON_ERROR_STOP=1", "-c", sql,
        ],
        timeout=20.0,
    )
    if rc != 0:
        return rc, err or out.strip() or f"psql exit {rc}"
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    return 0, lines[-1] if lines else ""


def preflight_pg_statements(
    container: str, user: str, db: str, runner=run_command
) -> dict:
    rc, payload = _psql(container, user, db, PG_EXTENSION_SQL, runner=runner)
    if rc != 0:
        return {"available": False, "status": "unknown", "error": payload}
    available = payload.strip().strip('"') == "pg_stat_statements"
    return {
        "available": available,
        "status": "available" if available else "not_installed",
    }


def sample_postgres(
    container: str,
    user: str,
    db: str,
    statements_available: bool,
    runner=run_command,
) -> dict:
    rc, payload = _psql(container, user, db, PG_STATS_SQL, runner=runner)
    if rc != 0:
        return {"ok": False, "error": payload}
    try:
        stats = json.loads(payload)
    except (ValueError, TypeError) as exc:
        return {"ok": False, "error": f"invalid pg json: {exc}"[:160]}
    out: dict = {"ok": True, "stats": stats}
    if statements_available:
        rc2, payload2 = _psql(container, user, db, PG_STATEMENTS_SQL, runner=runner)
        if rc2 != 0:
            out["pg_stat_statements"] = {"available": True, "error": payload2}
        else:
            try:
                out["pg_stat_statements"] = json.loads(payload2)
            except (ValueError, TypeError) as exc:
                out["pg_stat_statements"] = {
                    "available": True, "error": f"invalid json: {exc}"[:160]
                }
    return out


def _numeric(value: str) -> int | float | None:
    text = value.strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        try:
            return float(text)
        except ValueError:
            return None


def parse_redis_info(text: str) -> dict:
    sections: dict[str, str] = {"memory": "", "clients": "", "stats": ""}
    current = "memory"
    dbsize_raw = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line == "__AEGIS_CLIENTS__":
            current = "clients"
            continue
        if line == "__AEGIS_STATS__":
            current = "stats"
            continue
        if line == "__AEGIS_DBSIZE__":
            current = "dbsize"
            continue
        if current == "dbsize":
            if line:
                dbsize_raw = line
            continue
        if ":" not in line or line.startswith("#"):
            continue
        key, value = line.split(":", 1)
        sections[current] += f"{key}={value}\n"

    def fields(section: str) -> dict:
        out: dict = {}
        for line in sections[section].splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                out[key] = _numeric(value)
        return out

    memory = fields("memory")
    clients = fields("clients")
    stats = fields("stats")
    return {
        "used_memory_bytes": memory.get("used_memory"),
        "used_memory_rss_bytes": memory.get("used_memory_rss"),
        "used_memory_peak_bytes": memory.get("used_memory_peak"),
        "maxmemory_bytes": memory.get("maxmemory"),
        "fragmentation_ratio": memory.get("mem_fragmentation_ratio"),
        "connected_clients": clients.get("connected_clients"),
        "blocked_clients": clients.get("blocked_clients"),
        "evicted_keys": stats.get("evicted_keys"),
        "expired_keys": stats.get("expired_keys"),
        "keyspace_hits": stats.get("keyspace_hits"),
        "keyspace_misses": stats.get("keyspace_misses"),
        "total_commands_processed": stats.get("total_commands_processed"),
        "dbsize": _numeric(dbsize_raw) if dbsize_raw else None,
    }


def sample_redis(container: str, runner=run_command) -> dict:
    rc, out, err = runner(
        ["docker", "exec", container, "sh", "-c", REDIS_SHELL], timeout=20.0
    )
    if rc != 0:
        return {"ok": False, "error": err or f"redis-cli exit {rc}"}
    parsed = parse_redis_info(out)
    if not any(value is not None for value in parsed.values()):
        return {"ok": False, "error": "redis INFO returned no numeric fields"}
    return {"ok": True, "stats": parsed}


def sample_brain(
    base: str, timeout: float, insecure: bool, host_header: str
) -> dict:
    if not base:
        return {"ok": False, "healthy": False, "error": "no base URL"}
    session = requests.Session()
    session.trust_env = False
    session.verify = not insecure
    if host_header:
        session.headers["Host"] = host_header
    healthy = False
    error = ""
    try:
        response = session.get(f"{base.rstrip('/')}/health/ready", timeout=timeout)
        healthy = response.status_code == 200
        if not healthy:
            error = f"health HTTP {response.status_code}"
    except Exception as exc:  # noqa: BLE001 - sampling must not stop the load
        error = str(exc)[:160]
    finally:
        session.close()
    metrics = bench_ingest.scrape_metrics(
        base, timeout, insecure, host_header=host_header
    )
    metrics_ok = isinstance(metrics, dict) and "error" not in metrics
    if not metrics_ok and not error:
        error = str((metrics or {}).get("error", "metrics unavailable"))[:160]
    if metrics_ok:
        metrics = {k: v for k, v in metrics.items() if k in bench_ingest.TRACKED_METRICS}
    else:
        metrics = {}
    return {
        "ok": bool(healthy and metrics_ok),
        "healthy": healthy,
        "metrics": metrics,
        "error": error,
    }


def path_size_bytes(path: str | None) -> int | None:
    if not path:
        return None
    target = Path(path)
    try:
        if not target.exists():
            return None
        if target.is_file():
            return target.stat().st_size
    except OSError:
        return None
    total = 0
    for root, _dirs, files in os.walk(target):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                continue
    return total


def sample_disk(disk_paths: list[str], spool_dir: str) -> dict:
    paths: dict[str, dict] = {}
    for raw in disk_paths:
        path = raw.strip()
        if not path:
            continue
        size = path_size_bytes(path)
        paths[path] = {
            "bytes": size,
            "error": None if size is not None else "path missing or unreadable",
        }
    spool = None
    if spool_dir:
        size = path_size_bytes(spool_dir)
        spool = {
            "path": spool_dir,
            "bytes": size,
            "error": None if size is not None else "path missing or unreadable",
        }
    return {"ok": bool(paths or spool), "paths": paths, "spool": spool}


def sample_once(
    args: argparse.Namespace,
    statements_available: bool,
    started: float,
    runner=run_command,
) -> dict:
    sample: dict = {
        "at": datetime.now(timezone.utc).isoformat(),
        "elapsed_s": round(time.monotonic() - started, 1),
    }
    sample["brain"] = sample_brain(
        args.base, args.timeout, args.insecure, args.host_header
    )
    sample["docker"] = sample_containers(args.containers_list, runner=runner)
    if args.postgres_enabled:
        sample["postgres"] = sample_postgres(
            args.pg_container, args.pg_user, args.pg_db,
            statements_available, runner=runner,
        )
    if args.redis_container:
        sample["redis"] = sample_redis(args.redis_container, runner=runner)
    sample["disk"] = sample_disk(args.disk_paths, args.spool_dir)
    return sample


def _series_delta(values: list, field: str) -> float | int | None:
    points = [
        item.get(field) for item in values
        if isinstance(item, dict) and isinstance(item.get(field), (int, float))
        and not isinstance(item.get(field), bool)
    ]
    if len(points) < 2:
        return None
    delta = points[-1] - points[0]
    if isinstance(delta, float):
        return round(delta, 3)
    return delta


def summarize(
    samples: list[dict],
    preflight: dict,
    started_at: str,
    finished_at: str,
) -> dict:
    availability: dict[str, int] = {}
    errors: list[str] = []
    health_failures = 0
    for key in ("brain", "docker", "postgres", "redis"):
        availability[key] = 0
    container_values: dict[str, list[dict]] = {}
    pg_stats: list[dict] = []
    pg_statements_last: dict | None = None
    redis_stats: list[dict] = []
    brain_metrics: list[dict] = []
    disk_values: dict[str, list[int]] = {}
    spool_values: list[int] = []

    for sample in samples:
        for key in ("brain", "docker", "postgres", "redis"):
            source = sample.get(key)
            if isinstance(source, dict) and source.get("ok"):
                availability[key] += 1
            elif isinstance(source, dict) and source.get("error") and len(errors) < 20:
                errors.append(f"{key}: {source['error']}")
        brain = sample.get("brain") or {}
        if isinstance(brain, dict):
            if "healthy" in brain and not brain.get("healthy"):
                health_failures += 1
            if brain.get("metrics"):
                brain_metrics.append(brain["metrics"])
        docker = sample.get("docker") or {}
        if isinstance(docker, dict) and docker.get("ok"):
            for name, item in (docker.get("containers") or {}).items():
                if isinstance(item, dict):
                    container_values.setdefault(name, []).append(item)
        pg = sample.get("postgres") or {}
        if isinstance(pg, dict) and pg.get("ok"):
            pg_stats.append(pg["stats"])
            if pg.get("pg_stat_statements"):
                pg_statements_last = pg["pg_stat_statements"]
        redis = sample.get("redis") or {}
        if isinstance(redis, dict) and redis.get("ok"):
            redis_stats.append(redis["stats"])
        disk = sample.get("disk") or {}
        if isinstance(disk, dict):
            for path, item in (disk.get("paths") or {}).items():
                if isinstance(item, dict) and isinstance(item.get("bytes"), int):
                    disk_values.setdefault(path, []).append(item["bytes"])
            spool = disk.get("spool")
            if isinstance(spool, dict) and isinstance(spool.get("bytes"), int):
                spool_values.append(spool["bytes"])

    containers: dict[str, dict] = {}
    for name, values in container_values.items():
        cpu = [item.get("cpu_pct") for item in values
               if isinstance(item.get("cpu_pct"), (int, float))]
        mem = [item.get("mem_usage_bytes") for item in values
               if isinstance(item.get("mem_usage_bytes"), int)]
        containers[name] = {
            "samples": len(values),
            "cpu_pct_max": round(max(cpu), 3) if cpu else None,
            "cpu_pct_mean": round(sum(cpu) / len(cpu), 3) if cpu else None,
            "cpu_pct_last": cpu[-1] if cpu else None,
            "mem_bytes_first": mem[0] if mem else None,
            "mem_bytes_max": max(mem) if mem else None,
            "mem_bytes_last": mem[-1] if mem else None,
            "mem_growth_bytes": (mem[-1] - mem[0]) if len(mem) >= 2 else None,
            "net_rx_bytes_delta": _series_delta(values, "net_rx_bytes"),
            "net_tx_bytes_delta": _series_delta(values, "net_tx_bytes"),
            "block_read_bytes_delta": _series_delta(values, "block_read_bytes"),
            "block_write_bytes_delta": _series_delta(values, "block_write_bytes"),
            "pids_max": max(
                (item.get("pids") for item in values
                 if isinstance(item.get("pids"), int)),
                default=None,
            ),
        }

    postgres: dict | None = None
    if pg_stats:
        def max_field(name: str):
            vals = [item.get(name) for item in pg_stats
                    if isinstance(item.get(name), (int, float))]
            return max(vals) if vals else None

        sizes = [item.get("size_bytes") for item in pg_stats
                 if isinstance(item.get("size_bytes"), int)]
        postgres = {
            "samples": len(pg_stats),
            "size_bytes_first": sizes[0] if sizes else None,
            "size_bytes_last": sizes[-1] if sizes else None,
            "size_bytes_delta": (sizes[-1] - sizes[0]) if len(sizes) >= 2 else None,
            "connections_max": max_field("connections"),
            "active_max": max_field("active"),
            "idle_in_transaction_max": max_field("idle_in_transaction"),
            "lock_waiters_max": max_field("lock_waiters"),
            "xact_commit_delta": _series_delta(pg_stats, "xact_commit"),
            "xact_rollback_delta": _series_delta(pg_stats, "xact_rollback"),
            "blks_read_delta": _series_delta(pg_stats, "blks_read"),
            "blks_hit_delta": _series_delta(pg_stats, "blks_hit"),
            "blk_read_time_ms_delta": _series_delta(pg_stats, "blk_read_time_ms"),
            "blk_write_time_ms_delta": _series_delta(pg_stats, "blk_write_time_ms"),
            "tup_inserted_delta": _series_delta(pg_stats, "tup_inserted"),
            "tup_updated_delta": _series_delta(pg_stats, "tup_updated"),
            "tup_deleted_delta": _series_delta(pg_stats, "tup_deleted"),
            "temp_bytes_delta": _series_delta(pg_stats, "temp_bytes"),
            "deadlocks_delta": _series_delta(pg_stats, "deadlocks"),
            "pg_stat_statements_top": (
                pg_statements_last.get("top") if pg_statements_last else None
            ),
        }

    redis_summary: dict | None = None
    if redis_stats:
        def max_field(name: str):
            vals = [item.get(name) for item in redis_stats
                    if isinstance(item.get(name), (int, float))]
            return max(vals) if vals else None

        used = [item.get("used_memory_bytes") for item in redis_stats
                if isinstance(item.get("used_memory_bytes"), (int, float))]
        redis_summary = {
            "samples": len(redis_stats),
            "used_memory_bytes_first": used[0] if used else None,
            "used_memory_bytes_last": used[-1] if used else None,
            "used_memory_bytes_max": max(used) if used else None,
            "used_memory_rss_bytes_max": max_field("used_memory_rss_bytes"),
            "used_memory_peak_bytes_max": max_field("used_memory_peak_bytes"),
            "maxmemory_bytes": max_field("maxmemory_bytes"),
            "fragmentation_ratio_max": max_field("fragmentation_ratio"),
            "connected_clients_max": max_field("connected_clients"),
            "blocked_clients_max": max_field("blocked_clients"),
            "evicted_keys_delta": _series_delta(redis_stats, "evicted_keys"),
            "expired_keys_delta": _series_delta(redis_stats, "expired_keys"),
            "keyspace_hits_delta": _series_delta(redis_stats, "keyspace_hits"),
            "keyspace_misses_delta": _series_delta(redis_stats, "keyspace_misses"),
            "dbsize_first": redis_stats[0].get("dbsize"),
            "dbsize_last": redis_stats[-1].get("dbsize"),
        }

    brain_summary: dict | None = None
    if brain_metrics:
        def metric_delta(name: str):
            values = [item.get(name) for item in brain_metrics
                      if isinstance(item.get(name), (int, float))]
            if len(values) < 2:
                return None
            return round(values[-1] - values[0], 6)

        queue = [item.get("aegis_queue_depth") for item in brain_metrics
                 if isinstance(item.get("aegis_queue_depth"), (int, float))]
        lat_count = metric_delta("aegis_ingestion_latency_seconds_count")
        lat_sum = metric_delta("aegis_ingestion_latency_seconds_sum")
        brain_summary = {
            "samples": len(brain_metrics),
            "health_failures": health_failures,
            "lost_delta": metric_delta("aegis_events_lost_total"),
            "received_delta": metric_delta("aegis_events_received_total"),
            "accepted_delta": metric_delta("aegis_events_accepted_total"),
            "dropped_delta": metric_delta("aegis_events_dropped_total"),
            "duplicate_delta": metric_delta("aegis_events_duplicate_total"),
            "queue_depth_min": min(queue) if queue else None,
            "queue_depth_max": max(queue) if queue else None,
            "queue_depth_last": queue[-1] if queue else None,
            "mean_ingest_latency_ms_delta": (
                round((lat_sum / lat_count) * 1000.0, 3)
                if lat_sum is not None and lat_count
                else None
            ),
        }
    elif samples:
        brain_summary = {"samples": 0, "health_failures": health_failures}

    disk_summary = {
        path: {
            "first_bytes": values[0],
            "last_bytes": values[-1],
            "growth_bytes": values[-1] - values[0] if len(values) >= 2 else None,
        }
        for path, values in disk_values.items()
    }

    return {
        "schema": SCHEMA,
        "started_at": started_at,
        "finished_at": finished_at,
        "samples": len(samples),
        "preflight": preflight,
        "availability": availability,
        "health_failures": health_failures,
        "source_errors": errors,
        "brain": brain_summary,
        "containers": containers,
        "postgres": postgres,
        "redis": redis_summary,
        "disk": disk_summary,
        "spool_bytes_max": max(spool_values) if spool_values else None,
        "spool_bytes_last": spool_values[-1] if spool_values else None,
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Read-only sampler for 100x5000 run")
    ap.add_argument("--base", default="http://127.0.0.1:8000",
                    help="Brain base URL for readiness and /metrics")
    ap.add_argument("--host-header", default="",
                    help="Host header for Caddy (e.g. aegis.local)")
    ap.add_argument("--insecure", action="store_true",
                    help="accept the local lab TLS certificate")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--duration-minutes", type=float, default=60.0)
    ap.add_argument("--interval", type=float, default=15.0)
    ap.add_argument("--max-samples", type=int, default=0,
                    help="stop after N samples (smoke/tests); 0 = full duration")
    ap.add_argument("--containers", default=DEFAULT_CONTAINERS,
                    help="comma-separated containers for docker stats")
    ap.add_argument("--pg-container", default="aegis-postgres")
    ap.add_argument("--pg-user", default="postgres")
    ap.add_argument("--pg-db", default="aegis")
    ap.add_argument("--skip-postgres", action="store_true")
    ap.add_argument("--redis-container", default="aegis-redis")
    ap.add_argument("--skip-redis", action="store_true")
    ap.add_argument("--require-pg-stat-statements", action="store_true",
                    help="exit 3 before sampling when pg_stat_statements is absent")
    ap.add_argument("--disk-paths", default="",
                    help="comma-separated host paths to size for growth")
    ap.add_argument("--spool-dir", default="",
                    help="agent spool directory to size (optional)")
    ap.add_argument("--out", default="scale-observe.jsonl")
    ap.add_argument("--summary", default="",
                    help="summary JSON path (default: <out>.summary.json)")
    ap.add_argument("--dry-run", action="store_true")
    return ap


def _normalize_args(args: argparse.Namespace) -> argparse.Namespace:
    args.base = (args.base or "").strip().rstrip("/")
    args.containers_list = [
        item.strip() for item in (args.containers or "").split(",") if item.strip()
    ]
    args.disk_paths = [
        item.strip() for item in (args.disk_paths or "").split(",") if item.strip()
    ]
    args.postgres_enabled = not args.skip_postgres and bool(args.pg_container)
    if args.skip_redis:
        args.redis_container = ""
    return args


def main(
    argv: list[str] | None = None,
    runner=run_command,
    sleep=time.sleep,
) -> int:
    ap = build_parser()
    args = _normalize_args(ap.parse_args(argv))
    if args.interval <= 0:
        raise SystemExit("--interval must be > 0")
    if args.duration_minutes <= 0 and args.max_samples <= 0:
        raise SystemExit("--duration-minutes must be > 0")
    if args.max_samples < 0:
        raise SystemExit("--max-samples must be >= 0")
    if args.timeout <= 0:
        raise SystemExit("--timeout must be > 0")
    duration_s = args.duration_minutes * 60.0
    out_path = Path(args.out)
    summary_path = (
        Path(args.summary) if args.summary
        else out_path.with_name(out_path.stem + ".summary.json")
    )
    if args.dry_run:
        print(json.dumps({
            "dry_run": True,
            "schema": SCHEMA,
            "base": args.base,
            "host_header": args.host_header,
            "insecure": args.insecure,
            "require_pg_stat_statements": args.require_pg_stat_statements,
            "containers": args.containers_list,
            "postgres": args.pg_container if args.postgres_enabled else None,
            "redis": args.redis_container or None,
            "interval_s": args.interval,
            "duration_s": duration_s,
            "max_samples": args.max_samples,
            "disk_paths": args.disk_paths,
            "spool_dir": args.spool_dir or None,
            "out": str(out_path),
            "summary": str(summary_path),
            "read_only": True,
        }, indent=2))
        return 0

    preflight = {
        "pg_stat_statements": "skipped",
        "postgres_source": "skipped" if not args.postgres_enabled else "configured",
        "redis_source": "configured" if args.redis_container else "skipped",
    }
    statements_available = False
    if args.postgres_enabled:
        pg_check = preflight_pg_statements(
            args.pg_container, args.pg_user, args.pg_db, runner=runner
        )
        statements_available = bool(pg_check.get("available"))
        preflight["pg_stat_statements"] = pg_check
        if pg_check.get("status") != "available":
            message = f"pg_stat_statements: {pg_check.get('status')}"
            if pg_check.get("error"):
                message += f" ({pg_check['error']})"
            if args.require_pg_stat_statements:
                print(f"REFUSING: {message}", file=sys.stderr)
                return 3
            print(f"WARNING: {message}", file=sys.stderr)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    samples: list[dict] = []
    started_at = datetime.now(timezone.utc).isoformat()
    started = time.monotonic()
    deadline = started + duration_s
    interrupted = False
    try:
        with out_path.open("w", encoding="utf-8") as handle:
            while True:
                sample = sample_once(
                    args, statements_available, started, runner=runner
                )
                samples.append(sample)
                handle.write(json.dumps(sample, ensure_ascii=False, sort_keys=True) + "\n")
                handle.flush()
                if args.max_samples and len(samples) >= args.max_samples:
                    break
                now = time.monotonic()
                remaining = deadline - now
                if remaining <= 0:
                    break
                next_at = started + len(samples) * args.interval
                wait_s = max(0.0, min(next_at - now, remaining))
                if wait_s > 0:
                    sleep(wait_s)
    except KeyboardInterrupt:
        interrupted = True

    finished_at = datetime.now(timezone.utc).isoformat()
    summary = summarize(samples, preflight, started_at, finished_at)
    summary["out"] = str(out_path)
    summary["interrupted"] = interrupted
    summary_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps({
        "summary": str(summary_path),
        "out": str(out_path),
        "samples": len(samples),
        "availability": summary["availability"],
        "interrupted": interrupted,
    }, indent=2))
    return 130 if interrupted else 0


if __name__ == "__main__":
    raise SystemExit(main())
