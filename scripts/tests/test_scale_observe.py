"""Focused tests for the read-only scale observer; no real stack needed."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts import scale_observe


def test_parse_docker_stats_line_converts_units_and_percentages() -> None:
    line = json.dumps({
        "Name": "aegis-brain",
        "Container": "aegis-brain",
        "CPUPerc": "12.50%",
        "MemUsage": "123.4MiB / 1GiB",
        "MemPerc": "12.06%",
        "NetIO": "1.5kB / 2KiB",
        "BlockIO": "3MB / 4MiB",
        "PIDs": "42",
    })
    row = scale_observe.parse_docker_stats_line(line)
    assert row is not None
    assert row["name"] == "aegis-brain"
    assert row["cpu_pct"] == 12.5
    assert row["mem_pct"] == 12.06
    assert row["mem_usage_bytes"] == int(123.4 * 1024 ** 2)
    assert row["mem_limit_bytes"] == 1024 ** 3
    assert row["net_rx_bytes"] == 1500
    assert row["net_tx_bytes"] == 2048
    assert row["block_read_bytes"] == 3_000_000
    assert row["block_write_bytes"] == 4 * 1024 ** 2
    assert row["pids"] == 42
    assert scale_observe.parse_docker_stats_line("not json") is None
    assert scale_observe.parse_size_bytes("bogus") is None


REDIS_INFO = (
    "# Memory\r\n"
    "used_memory:524288\r\n"
    "used_memory_rss:1048576\r\n"
    "used_memory_peak:600000\r\n"
    "maxmemory:0\r\n"
    "mem_fragmentation_ratio:1.25\r\n"
    "__AEGIS_CLIENTS__\r\n"
    "connected_clients:7\r\n"
    "blocked_clients:0\r\n"
    "__AEGIS_STATS__\r\n"
    "evicted_keys:2\r\n"
    "expired_keys:1\r\n"
    "keyspace_hits:10\r\n"
    "keyspace_misses:4\r\n"
    "total_commands_processed:99\r\n"
    "__AEGIS_DBSIZE__\r\n"
    "3\r\n"
)


class _FakeRunner:
    def __init__(self, extension: str = "pg_stat_statements") -> None:
        self.extension = extension
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout=30.0):
        self.calls.append(list(argv))
        if argv[:4] == ["docker", "stats", "--no-stream", "--format"]:
            return 0, json.dumps({
                "Name": "aegis-brain", "Container": "aegis-brain",
                "CPUPerc": "5.00%", "MemUsage": "10MiB / 1GiB",
                "MemPerc": "1.00%", "NetIO": "0B / 0B",
                "BlockIO": "0B / 0B", "PIDs": "12",
            }) + "\n", ""
        if argv[:3] == ["docker", "exec", "probe-pg"]:
            sql = argv[-1]
            if "pg_extension" in sql:
                return 0, (self.extension or "") + "\n", ""
            if "pg_stat_database" in sql:
                return 0, json.dumps({
                    "database": "aegis", "size_bytes": 4096,
                    "connections": 3, "active": 1,
                    "idle_in_transaction": 0, "lock_waiters": 0,
                    "xact_commit": 10, "xact_rollback": 0,
                    "blks_read": 1, "blks_hit": 50,
                    "blk_read_time_ms": 0.5, "blk_write_time_ms": 0.25,
                    "tup_inserted": 5, "tup_updated": 0, "tup_deleted": 0,
                    "temp_bytes": 0, "deadlocks": 0,
                }) + "\n", ""
            if "pg_stat_statements" in sql:
                return 0, json.dumps({
                    "available": True,
                    "top": [{"queryid": "1", "calls": 10,
                             "mean_exec_ms": 1.5, "query": "SELECT 1"}],
                }) + "\n", ""
        if argv[:3] == ["docker", "exec", "probe-redis"]:
            return 0, REDIS_INFO, ""
        return 1, "", "unexpected command"


def test_sources_parse_pg_redis_and_docker_with_stub_runner() -> None:
    runner = _FakeRunner()
    check = scale_observe.preflight_pg_statements(
        "probe-pg", "postgres", "aegis", runner=runner
    )
    assert check["available"] is True
    assert check["status"] == "available"

    pg = scale_observe.sample_postgres(
        "probe-pg", "postgres", "aegis", True, runner=runner
    )
    assert pg["ok"] is True
    assert pg["stats"]["connections"] == 3
    assert pg["stats"]["blk_write_time_ms"] == 0.25
    assert pg["pg_stat_statements"]["top"][0]["calls"] == 10

    redis = scale_observe.sample_redis("probe-redis", runner=runner)
    assert redis["ok"] is True
    stats = redis["stats"]
    assert stats["used_memory_bytes"] == 524288
    assert stats["used_memory_rss_bytes"] == 1048576
    assert stats["fragmentation_ratio"] == 1.25
    assert stats["connected_clients"] == 7
    assert stats["evicted_keys"] == 2
    assert stats["dbsize"] == 3

    docker = scale_observe.sample_containers(["aegis-brain"], runner=runner)
    assert docker["ok"] is True
    assert docker["containers"]["aegis-brain"]["mem_usage_bytes"] == 10 * 1024 ** 2


def test_missing_pg_stat_statements_is_reported_not_fatal() -> None:
    runner = _FakeRunner(extension="")
    check = scale_observe.preflight_pg_statements(
        "probe-pg", "postgres", "aegis", runner=runner
    )
    assert check == {"available": False, "status": "not_installed"}
    pg = scale_observe.sample_postgres(
        "probe-pg", "postgres", "aegis", False, runner=runner
    )
    assert pg["ok"] is True
    assert "pg_stat_statements" not in pg


def test_summarize_computes_deltas_peaks_and_availability() -> None:
    def sample(seq: int, *, size: int, xact: int, mem: int, evicted: int,
               cpu: float, disk: int, spool: int, healthy: bool = True) -> dict:
        return {
            "brain": {
                "ok": healthy, "healthy": healthy,
                "metrics": {
                    "aegis_events_lost_total": 0,
                    "aegis_events_received_total": 100 * seq,
                    "aegis_events_accepted_total": 90 * seq,
                    "aegis_events_dropped_total": seq - 1,
                    "aegis_events_duplicate_total": 0,
                    "aegis_queue_depth": seq + 1,
                    "aegis_ingestion_latency_seconds_count": 10 * seq,
                    "aegis_ingestion_latency_seconds_sum": 1.0 * seq,
                },
            },
            "docker": {
                "ok": True,
                "containers": {
                    "aegis-brain": {
                        "cpu_pct": cpu, "mem_usage_bytes": 100 + 10 * seq,
                        "net_rx_bytes": 1000 * seq, "net_tx_bytes": 10 * seq,
                        "block_read_bytes": 0, "block_write_bytes": 20 * seq,
                        "pids": 10 + seq,
                    },
                },
            },
            "postgres": {
                "ok": True,
                "stats": {
                    "size_bytes": size, "connections": 3 + seq,
                    "active": 1, "idle_in_transaction": 0,
                    "lock_waiters": 0, "xact_commit": xact,
                    "xact_rollback": 0, "blks_read": 2 * seq,
                    "blks_hit": 50 * seq, "blk_read_time_ms": 0.5,
                    "blk_write_time_ms": 0.25, "tup_inserted": 5 * seq,
                    "tup_updated": 0, "tup_deleted": 0,
                    "temp_bytes": 0, "deadlocks": 0,
                },
                "pg_stat_statements": {"available": True, "top": []},
            },
            "redis": {
                "ok": True,
                "stats": {
                    "used_memory_bytes": mem, "used_memory_rss_bytes": mem * 2,
                    "used_memory_peak_bytes": mem * 2, "maxmemory_bytes": 0,
                    "fragmentation_ratio": 1.1, "connected_clients": 2,
                    "blocked_clients": 0, "evicted_keys": evicted,
                    "expired_keys": 1, "keyspace_hits": 5 * seq,
                    "keyspace_misses": 0, "dbsize": 3,
                },
            },
            "disk": {
                "paths": {"/var/lib/aegis": {"bytes": disk}},
                "spool": {"path": "/spool", "bytes": spool},
            },
        }

    samples = [
        sample(1, size=1000, xact=10, mem=500, evicted=0,
               cpu=5.0, disk=100, spool=20),
        sample(2, size=1500, xact=25, mem=600, evicted=1,
               cpu=8.0, disk=160, spool=30),
        sample(3, size=2000, xact=30, mem=550, evicted=1,
               cpu=3.0, disk=180, spool=25, healthy=False),
    ]
    summary = scale_observe.summarize(
        samples, {"pg_stat_statements": "available"}, "t0", "t1"
    )
    assert summary["samples"] == 3
    assert summary["availability"] == {
        "brain": 2, "docker": 3, "postgres": 3, "redis": 3,
    }
    assert summary["health_failures"] == 1
    assert summary["brain"]["lost_delta"] == 0
    assert summary["brain"]["received_delta"] == 200
    assert summary["brain"]["queue_depth_max"] == 4
    assert summary["brain"]["mean_ingest_latency_ms_delta"] == 100.0
    assert summary["containers"]["aegis-brain"]["cpu_pct_max"] == 8.0
    assert summary["containers"]["aegis-brain"]["mem_growth_bytes"] == 20
    assert summary["containers"]["aegis-brain"]["block_write_bytes_delta"] == 40
    assert summary["postgres"]["size_bytes_delta"] == 1000
    assert summary["postgres"]["connections_max"] == 6
    assert summary["postgres"]["xact_commit_delta"] == 20
    assert summary["postgres"]["blks_read_delta"] == 4
    assert summary["redis"]["used_memory_bytes_max"] == 600
    assert summary["redis"]["evicted_keys_delta"] == 1
    assert summary["disk"]["/var/lib/aegis"]["growth_bytes"] == 80
    assert summary["spool_bytes_max"] == 30


def test_dry_run_and_required_extension_fail_closed(tmp_path, capsys) -> None:
    out = tmp_path / "observe.jsonl"
    code = scale_observe.main([
        "--dry-run", "--base", "https://aegis.local:18443",
        "--host-header", "aegis.local", "--out", str(out),
    ], runner=_FakeRunner(), sleep=lambda _: None)
    assert code == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["dry_run"] is True
    assert plan["read_only"] is True
    assert plan["host_header"] == "aegis.local"
    assert plan["summary"].endswith("observe.summary.json")

    code = scale_observe.main([
        "--require-pg-stat-statements", "--pg-container", "probe-pg",
        "--skip-redis", "--base", "", "--max-samples", "1",
        "--out", str(out),
    ], runner=_FakeRunner(extension=""), sleep=lambda _: None)
    assert code == 3
    assert not out.exists()


def test_sampling_loop_writes_jsonl_and_summary(tmp_path, capsys) -> None:
    out = tmp_path / "observe.jsonl"
    out.write_text("stale-row-from-previous-run\n", encoding="utf-8")
    code = scale_observe.main([
        "--base", "", "--pg-container", "probe-pg",
        "--redis-container", "probe-redis",
        "--containers", "aegis-brain", "--max-samples", "2",
        "--interval", "0.01", "--duration-minutes", "1",
        "--out", str(out),
    ], runner=_FakeRunner(), sleep=lambda _: None)
    assert code == 0
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2
    assert rows[0]["docker"]["ok"] is True
    assert rows[0]["postgres"]["ok"] is True
    assert rows[0]["redis"]["ok"] is True
    summary_path = tmp_path / "observe.summary.json"
    assert summary_path.exists()
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["samples"] == 2
    assert summary["availability"]["postgres"] == 2
    assert summary["availability"]["redis"] == 2
    assert summary["preflight"]["pg_stat_statements"]["available"] is True
