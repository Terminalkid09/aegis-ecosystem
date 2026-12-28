"""Kraken-on benchmark on isolated real dependencies (K7).

Starts a disposable PostgreSQL + Redis (local images, unique project token,
dedicated network/volume/loopback ports), applies real migrations, runs the
Kraken API (uvicorn subprocess) and the sensor runner (real SSH + HTTP
listeners), then measures:

- idle (no traffic health latency, CPU, RSS);
- steady ingest load (rate, latency p50/p95/p99, errors);
- burst;
- recovery;
- real sensor ingest (SSH + HTTP connections -> API -> DB + telemetry);
- real static analysis jobs (C++ calculator upload -> worker -> report);
- storage growth and DB row counts.

Only resources created by this run are removed; cleanup is verified.
Run from services/kraken:
    python scripts/benchmark_kraken.py
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import alembic  # noqa: E402,F401
import alembic.command  # noqa: E402
import alembic.config  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts"))
from isolated_docker import IsolatedEnv, cleanup_evidence, docker_available, free_port, shared_containers  # noqa: E402

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

CALCULATOR_CPP = """\
#include <iostream>
#include <string>

class Calculator {
public:
    double add(double a, double b) { return a + b; }
    double sub(double a, double b) { return a - b; }
    double mul(double a, double b) { return a * b; }
    double div(double a, double b) {
        if (b == 0) {
            std::cout << "Division by zero" << std::endl;
            return 0;
        }
        return a / b;
    }
};

int main() {
    Calculator calc;
    double a = 0, b = 0;
    char op = '+';
    std::cout << "Simple calculator. Enter: a op b" << std::endl;
    std::cin >> a >> op >> b;
    switch (op) {
        case '+': std::cout << calc.add(a, b) << std::endl; break;
        case '-': std::cout << calc.sub(a, b) << std::endl; break;
        case '*': std::cout << calc.mul(a, b) << std::endl; break;
        case '/': std::cout << calc.div(a, b) << std::endl; break;
        default: std::cout << "Unknown operator" << std::endl;
    }
    return 0;
}
"""


def _alembic_cfg():
    cfg = alembic.config.Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    return cfg


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[index]


def _stats(latencies_ms: list[float]) -> dict:
    if not latencies_ms:
        return {"count": 0}
    return {
        "count": len(latencies_ms),
        "p50_ms": round(_percentile(latencies_ms, 50), 2),
        "p95_ms": round(_percentile(latencies_ms, 95), 2),
        "p99_ms": round(_percentile(latencies_ms, 99), 2),
        "max_ms": round(max(latencies_ms), 2),
        "mean_ms": round(sum(latencies_ms) / len(latencies_ms), 2),
    }


def _dir_bytes(path: Path) -> int:
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def _git_commit() -> str:
    try:
        return subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
            text=True, capture_output=True, check=True, timeout=10,
        ).stdout.strip()
    except Exception:
        return "unknown"


async def _wait_http(url: str, timeout: float = 45.0) -> float:
    import httpx
    started = time.perf_counter()
    deadline = started + timeout
    last_error = None
    async with httpx.AsyncClient(timeout=2.0) as client:
        while time.perf_counter() < deadline:
            try:
                resp = await client.get(url)
                if resp.status_code < 500:
                    return time.perf_counter() - started
                last_error = f"HTTP {resp.status_code}"
            except Exception as exc:
                last_error = type(exc).__name__
            await asyncio.sleep(0.3)
    raise RuntimeError(f"service did not become ready at {url}: {last_error}")


async def _wait_tcp(port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return
        except OSError:
            await asyncio.sleep(0.2)
    raise RuntimeError(f"port {port} did not open")


async def _stop_process(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        await asyncio.to_thread(proc.wait, 8)
    except Exception:
        proc.kill()
        await asyncio.to_thread(proc.wait, 5)


async def _main() -> dict:
    import httpx
    import psutil

    if not docker_available():
        raise RuntimeError("Docker daemon is not available")
    evidence: dict = {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "commit": _git_commit(),
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpu_count": psutil.cpu_count(logical=True),
            "memory_total_bytes": psutil.virtual_memory().total,
            "disk_free_bytes": shutil.disk_usage(Path.cwd()).free,
        },
        "workload": {
            "steady_rps_target": 40, "steady_seconds": 8, "steady_workers": 8,
            "burst_requests": 120, "burst_concurrency": 40,
            "recovery_rps_target": 20, "recovery_seconds": 3,
            "commands_per_event": 5,
            "sensor_http_connections": 5, "sensor_ssh_connections": 3,
            "analysis_jobs": 4,
            "analysis_concurrent_jobs": 4,
            "file_analysis_max_concurrent": 2,
            "rate_limit_default_override": "1000000/minute (raised to isolate T1 throughput; 60/min upload limit is covered by unit tests)",
        },
    }
    env_res = IsolatedEnv(prefix="kraken-bench")
    tmp_root = Path(tempfile.mkdtemp(prefix="kraken-bench-"))
    samples_dir = tmp_root / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)
    profile_path = tmp_root / "bench-web.yaml"
    ssh_port = free_port()
    http_port = free_port()
    profile_path.write_text(
        "name: bench-web\n"
        "description: Benchmark profile with SSH and HTTP listeners.\n"
        "services:\n"
        f"  - name: ssh\n    port: {ssh_port}\n"
        f"  - name: http\n    port: {http_port}\n",
        encoding="utf-8",
    )
    api_port = free_port()
    runner_health_port = free_port()
    api_log = tmp_root / "api.log"
    runner_log = tmp_root / "runner.log"
    api_proc = runner_proc = None
    env_res.create_network()
    before_containers = shared_containers()
    try:
        pg_name, pg_port = env_res.start_postgres()
        redis_name, redis_port = env_res.start_redis()
        db_url = f"postgresql+asyncpg://kraken:kraken_it_pass@127.0.0.1:{pg_port}/krakendb"
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        app_env = os.environ.copy()
        app_env.update({
            "DATABASE_URL": db_url,
            "REDIS_URL": redis_url,
            "DEBUG": "true",
            "SECRET_KEY": "bench-kraken-secret-key-32-characters-minimum",
            "INTERNAL_API_KEY": "bench-kraken-internal-key-32-characters-minimum",
            "DATA_DIR": str(tmp_root / "appdata"),
            "MALWARE_DIR": str(tmp_root / "appdata" / "malware"),
            "LOGS_DIR": str(tmp_root / "appdata" / "logs"),
            "SIEM_LOG_FILE": str(tmp_root / "appdata" / "logs" / "siem.jsonl"),
            "FILE_ANALYSIS_STORAGE_DIR": str(samples_dir),
            "OBJECT_STORE_BACKEND": "local",
            "FILE_ANALYSIS_ENABLED": "true",
            "FILE_ANALYSIS_MAX_CONCURRENT": "2",
            "RETENTION_ENABLED": "false",
            "AEGIS_INGEST_ENABLED": "false",
            "RATE_LIMIT_LOGIN": "1000/minute",
            "RATE_LIMIT_INGEST": "1000000/minute",
            "RATE_LIMIT_DEFAULT": "1000000/minute",
            "RATE_LIMIT_EXPORT": "1000/minute",
            "SENSOR_HEARTBEAT_INTERVAL_S": "2",
            "SANDBOX_API_URL": f"http://127.0.0.1:{api_port}/api/v1/containers",
        })
        os.environ.update({k: str(v) for k, v in app_env.items()})
        await asyncio.to_thread(alembic.command.upgrade, _alembic_cfg(), "head")

        # Seed one admin user with a real bcrypt hash.
        from app.core.security import hash_password
        import asyncpg
        conn = await asyncpg.connect(
            user="kraken", password="kraken_it_pass", host="127.0.0.1",
            port=pg_port, database="krakendb",
        )
        try:
            await conn.execute(
                "INSERT INTO users (username, hashed_password, is_active, is_admin, role, token_version) "
                "VALUES ('bench-admin', $1, true, true, 'admin', 0)",
                hash_password("BenchPass123!"),
            )
        finally:
            await conn.close()

        api_log_handle = open(api_log, "w", encoding="utf-8")
        api_proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
             "--port", str(api_port), "--log-level", "warning"],
            cwd=str(ROOT), env=app_env, stdout=api_log_handle, stderr=subprocess.STDOUT,
        )
        api_base = f"http://127.0.0.1:{api_port}"
        api_start_s = await _wait_http(f"{api_base}/api/v1/health")

        runner_env = app_env.copy()
        runner_env.update({
            "SENSOR_PROFILE": str(profile_path),
            "SENSOR_BIND_HOST": "127.0.0.1",
            "SENSOR_HEALTH_PORT": str(runner_health_port),
            "SENSOR_NODE_ID": "bench-node",
        })
        runner_env.pop("SENSOR_KEY", None)
        runner_log_handle = open(runner_log, "w", encoding="utf-8")
        runner_proc = subprocess.Popen(
            [sys.executable, "-m", "honeypot.runner"],
            cwd=str(ROOT), env=runner_env, stdout=runner_log_handle, stderr=subprocess.STDOUT,
        )
        await _wait_tcp(runner_health_port)
        await _wait_tcp(http_port)
        await _wait_tcp(ssh_port)

        def _api_tree():
            root = psutil.Process(api_proc.pid)
            return [root] + root.children(recursive=True)

        api_procs = _api_tree()

        def _tree_rss_mb() -> float:
            total = 0
            for proc in api_procs:
                try:
                    total += proc.memory_info().rss
                except psutil.Error:
                    pass
            return round(total / (1024 * 1024), 2)

        def _prime_cpu() -> None:
            for proc in api_procs:
                try:
                    proc.cpu_percent(None)
                except psutil.Error:
                    pass

        def _tree_cpu() -> float:
            total = 0.0
            for proc in api_procs:
                try:
                    total += proc.cpu_percent(None)
                except psutil.Error:
                    pass
            return round(total, 2)

        _prime_cpu()

        async with httpx.AsyncClient(
            base_url=api_base, timeout=15.0,
            limits=httpx.Limits(max_connections=200, max_keepalive_connections=100),
        ) as client:
            health_status = (await client.get("/api/v1/health")).status_code
            login = await client.post(
                "/api/v1/auth/login",
                json={"username": "bench-admin", "password": "BenchPass123!"},
            )
            if login.status_code != 200:
                raise RuntimeError(f"login failed: {login.status_code} {login.text[:200]}")
            token = login.json()["access_token"]
            auth = {"Authorization": f"Bearer {token}"}
            internal = {"X-Internal-API-Key": app_env["INTERNAL_API_KEY"]}

            # 1) Idle.
            rss_before_idle = _tree_rss_mb()
            _prime_cpu()
            idle_latencies = []
            t0 = time.perf_counter()
            for _ in range(10):
                s = time.perf_counter()
                r = await client.get("/api/v1/health")
                idle_latencies.append((time.perf_counter() - s) * 1000)
                assert r.status_code == 200
                await asyncio.sleep(0.1)
            idle_seconds = time.perf_counter() - t0
            evidence["idle"] = {
                "health_status": health_status,
                "health_latency": _stats(idle_latencies),
                "rss_mb": _tree_rss_mb(),
                "rss_before_requests_mb": rss_before_idle,
                "cpu_percent_avg": _tree_cpu(),
                "window_s": round(idle_seconds, 2),
            }

            # Ingest payload builder.
            def event_payload(index: int) -> dict:
                return {
                    "sensor_type": "http",
                    "attacker_ip": f"203.0.113.{(index % 200) + 1}",
                    "attacker_port": 40000 + (index % 20000),
                    "sensor_port": 8080,
                    "session_id": f"bench-{uuid.uuid4().hex}",
                    "username": "admin",
                    "password": "bench-password",
                    "commands": [
                        "GET /login HTTP/1.1",
                        "curl -u admin:benchsecret http://198.51.100.10/api",
                        "export API_TOKEN=bench-token-value",
                        "id",
                        "uname -a",
                    ],
                }

            sem = asyncio.Semaphore(100)
            counter = {"index": 0}

            async def one_ingest() -> tuple[int, float, str]:
                async with sem:
                    counter["index"] += 1
                    payload = event_payload(counter["index"])
                    started = time.perf_counter()
                    try:
                        r = await client.post("/api/v1/events/ingest", json=payload, headers=internal)
                        elapsed = (time.perf_counter() - started) * 1000
                        return r.status_code, elapsed, ""
                    except Exception as exc:
                        return 0, (time.perf_counter() - started) * 1000, type(exc).__name__

            async def rate_phase(rate: float, seconds: float, workers: int) -> dict:
                latencies: list[float] = []
                errors = 0
                status_counts: dict[str, int] = {}
                error_kinds: dict[str, int] = {}
                deadline = time.perf_counter() + seconds

                async def worker():
                    nonlocal errors
                    interval = 1.0 / rate * workers
                    next_at = time.perf_counter()
                    while time.perf_counter() < deadline:
                        status, elapsed, kind = await one_ingest()
                        latencies.append(elapsed)
                        if status not in (200, 201):
                            errors += 1
                            key = kind or str(status)
                            error_kinds[key] = error_kinds.get(key, 0) + 1
                        status_counts[str(status)] = status_counts.get(str(status), 0) + 1
                        next_at += interval
                        delay = next_at - time.perf_counter()
                        if delay > 0:
                            await asyncio.sleep(delay)

                started = time.perf_counter()
                await asyncio.gather(*(worker() for _ in range(workers)))
                elapsed = time.perf_counter() - started
                total = len(latencies)
                result = {
                    "requests": total,
                    "duration_s": round(elapsed, 3),
                    "throughput_rps": round(total / elapsed, 2) if elapsed else 0,
                    "errors": errors,
                    "error_kinds": error_kinds,
                    "status_counts": status_counts,
                    "latency": _stats(latencies),
                }
                return result

            # 2) Steady.
            rss_before_steady = _tree_rss_mb()
            _prime_cpu()
            steady = await rate_phase(40, 8, 8)
            steady["rss_mb"] = _tree_rss_mb()
            steady["cpu_percent"] = _tree_cpu()
            steady["rss_delta_mb"] = round(steady["rss_mb"] - rss_before_steady, 2)
            evidence["steady"] = steady

            # 3) Burst.
            burst_tasks = []
            async def burst_batch():
                return await asyncio.gather(*(one_ingest() for _ in range(120)))
            started = time.perf_counter()
            results = await burst_batch()
            burst_elapsed = time.perf_counter() - started
            burst_lat = [elapsed for _, elapsed, _ in results]
            evidence["burst"] = {
                "requests": len(results),
                "duration_s": round(burst_elapsed, 3),
                "throughput_rps": round(len(results) / burst_elapsed, 2),
                "errors": sum(1 for status, _, _ in results if status not in (200, 201)),
                "error_kinds": {},
                "status_counts": {},
                "latency": _stats(burst_lat),
            }
            for status, _, kind in results:
                key = str(status) if status not in (200, 201) else str(status)
                evidence["burst"]["status_counts"][key] = (
                    evidence["burst"]["status_counts"].get(key, 0) + 1
                )
                if status not in (200, 201):
                    k = kind or str(status)
                    evidence["burst"]["error_kinds"][k] = (
                        evidence["burst"]["error_kinds"].get(k, 0) + 1
                    )

            # 4) Recovery.
            await asyncio.sleep(1.0)
            evidence["recovery"] = await rate_phase(20, 3, 4)

            # 5) Real sensor runner: HTTP + SSH connections -> ingest.
            import asyncssh
            for _ in range(5):
                r2, w2 = await asyncio.open_connection("127.0.0.1", http_port)
                w2.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                await w2.drain()
                try:
                    await asyncio.wait_for(r2.read(2048), timeout=2)
                except asyncio.TimeoutError:
                    pass
                w2.close()
                try:
                    await w2.wait_closed()
                except Exception:
                    pass
            sensor_ssh_ok = 0
            for _ in range(3):
                try:
                    conn_ssh = await asyncssh.connect(
                        "127.0.0.1", ssh_port, username="root", password="benchpw",
                        known_hosts=None, client_keys=None,
                    )
                    await asyncio.sleep(0.05)
                    conn_ssh.close()
                    await conn_ssh.wait_closed()
                    sensor_ssh_ok += 1
                except Exception:
                    pass
            sensor_wait_s = 0.0
            sensor_wait_started = time.perf_counter()
            sensor_counts = {"ssh": 0, "http": 0}
            deadline = sensor_wait_started + 12.0
            while time.perf_counter() < deadline:
                conn = await asyncpg.connect(
                    user="kraken", password="kraken_it_pass", host="127.0.0.1",
                    port=pg_port, database="krakendb",
                )
                try:
                    for kind in ("ssh", "http"):
                        sensor_counts[kind] = await conn.fetchval(
                            "SELECT count(*) FROM attack_events WHERE sensor_type = $1 "
                            "AND attacker_ip = '127.0.0.1' AND session_id NOT LIKE 'bench-%'",
                            kind,
                        )
                finally:
                    await conn.close()
                if sensor_counts["ssh"] >= 3 and sensor_counts["http"] >= 5:
                    break
                await asyncio.sleep(0.3)
            sensor_wait_s = round(time.perf_counter() - sensor_wait_started, 2)
            # Wait for the next runner heartbeat so telemetry reflects the
            # connections just made (heartbeat interval in this run is 2s).
            await asyncio.sleep(2.5)
            telemetry_resp = await client.get("/api/v1/ops/sensors/telemetry", headers=auth)
            telemetry_body = telemetry_resp.json() if telemetry_resp.status_code == 200 else {}
            nodes = telemetry_body.get("nodes", [])
            evidence["sensors"] = {
                "profile": "bench-web (real SSH + HTTP listeners)",
                "ssh_connections_ok": sensor_ssh_ok,
                "http_connections": 5,
                "db_events_by_sensor": sensor_counts,
                "telemetry_status_code": telemetry_resp.status_code,
                "telemetry_nodes": [
                    {
                        "node_id": node.get("node_id"), "profile": node.get("profile"),
                        "status": node.get("status"),
                        "sensors": [
                            {
                                "sensor": s.get("sensor"), "status": s.get("status"),
                                "events_ingested": s.get("events_ingested"),
                                "events_dropped": s.get("events_dropped"),
                                "last_error": s.get("last_error"),
                            }
                            for s in node.get("sensors", [])
                        ],
                    }
                    for node in nodes
                ],
                "wait_s": sensor_wait_s,
            }

            # 6) Real static analysis jobs through the API + worker.
            sample_bytes = CALCULATOR_CPP.encode("utf-8")
            sample_sha = hashlib.sha256(sample_bytes).hexdigest()
            job_results = []
            for index in range(4):
                started = time.perf_counter()
                upload = await client.post(
                    "/api/v1/ops/analysis-jobs", headers=auth,
                    files={"file": ("calculator.cpp", sample_bytes, "text/x-c++src")},
                )
                if upload.status_code != 202:
                    raise RuntimeError(f"analysis upload failed: {upload.status_code} {upload.text[:300]}")
                job_id = upload.json()["job_id"]
                final = upload.json()
                deadline = time.perf_counter() + 30.0
                while time.perf_counter() < deadline and final.get("status") not in ("completed", "failed"):
                    await asyncio.sleep(0.05)
                    poll = await client.get(f"/api/v1/ops/analysis-jobs/{job_id}", headers=auth)
                    final = poll.json()
                elapsed = time.perf_counter() - started
                report = final.get("report") or {}
                triage = report.get("static_triage") or {}
                ok = (
                    final.get("status") == "completed"
                    and final.get("sha256") == sample_sha
                    and triage.get("status") == "complete"
                    and triage.get("verdict") == "no_indicators_in_declared_checks"
                    and report.get("file_type") == "source_cpp"
                )
                job_results.append({
                    "job_id": job_id, "status": final.get("status"),
                    "seconds": round(elapsed, 3), "ok": ok,
                    "analysis_status": triage.get("status"),
                    "verdict": triage.get("verdict"),
                    "sha256_matches": final.get("sha256") == sample_sha,
                })
            all_ok = all(item["ok"] for item in job_results)
            if not all_ok:
                raise RuntimeError(f"analysis benchmark assertion failed: {job_results}")
            evidence["analysis"] = {
                "jobs": job_results,
                "avg_seconds": round(sum(j["seconds"] for j in job_results) / len(job_results), 3),
                "max_seconds": max(j["seconds"] for j in job_results),
                "all_completed_with_expected_triage": all_ok,
                "sample_sha256": sample_sha,
            }

            # 6b) Concurrent uploads: 4 parallel requests with worker limit 2.
            async def concurrent_upload(index: int) -> dict:
                started = time.perf_counter()
                upload = await client.post(
                    "/api/v1/ops/analysis-jobs", headers=auth,
                    files={"file": (f"calculator-{index}.cpp", sample_bytes, "text/x-c++src")},
                )
                if upload.status_code != 202:
                    return {
                        "index": index, "status_code": upload.status_code,
                        "status": "rejected", "ok": False,
                        "seconds": round(time.perf_counter() - started, 3),
                        "error": upload.text[:200],
                    }
                job_id = upload.json()["job_id"]
                final = upload.json()
                deadline = time.perf_counter() + 30.0
                while time.perf_counter() < deadline and final.get("status") not in ("completed", "failed"):
                    await asyncio.sleep(0.05)
                    poll = await client.get(f"/api/v1/ops/analysis-jobs/{job_id}", headers=auth)
                    final = poll.json()
                report = final.get("report") or {}
                triage = report.get("static_triage") or {}
                ok = (
                    final.get("status") == "completed"
                    and final.get("sha256") == sample_sha
                    and triage.get("status") == "complete"
                )
                return {
                    "index": index, "status_code": upload.status_code,
                    "job_id": job_id, "status": final.get("status"),
                    "seconds": round(time.perf_counter() - started, 3), "ok": ok,
                }

            concurrent_started = time.perf_counter()
            concurrent_jobs = await asyncio.gather(*(concurrent_upload(i) for i in range(4)))
            concurrent_wall = time.perf_counter() - concurrent_started
            concurrent_ok = all(item["ok"] for item in concurrent_jobs)
            if not concurrent_ok:
                raise RuntimeError(
                    f"concurrent analysis upload assertion failed: {concurrent_jobs}"
                )
            evidence["analysis_concurrency"] = {
                "jobs": 4,
                "max_concurrent": 2,
                "wall_seconds": round(concurrent_wall, 3),
                "avg_seconds": round(
                    sum(j["seconds"] for j in concurrent_jobs) / len(concurrent_jobs), 3
                ),
                "max_seconds": max(j["seconds"] for j in concurrent_jobs),
                "all_ok": concurrent_ok,
                "results": concurrent_jobs,
            }

            # 7) End-state resource/DB/storage/queue metrics.
            conn = await asyncpg.connect(
                user="kraken", password="kraken_it_pass", host="127.0.0.1",
                port=pg_port, database="krakendb",
            )
            try:
                counts = {}
                for table in ("attack_events", "attack_commands", "credential_attempts",
                              "outbox", "analysis_jobs", "sensor_telemetry"):
                    counts[table] = await conn.fetchval(f"SELECT count(*) FROM {table}")
                outbox_by_status = {
                    str(row["status"]): int(row["n"])
                    for row in await conn.fetch(
                        "SELECT status, count(*) AS n FROM outbox GROUP BY status"
                    )
                }
            finally:
                await conn.close()
            metrics_resp = await client.get("/metrics")
            metrics_lines = len(metrics_resp.text.splitlines()) if metrics_resp.status_code == 200 else 0
            evidence["resources"] = {
                "docker": {
                    "network": env_res.network,
                    "postgres_container": pg_name,
                    "redis_container": redis_name,
                    "images": ["postgres:16-alpine", "redis:7-alpine"],
                    "api_process": "uvicorn app.main:app (single host process, real Postgres + Redis)",
                    "sensor_process": "python -m honeypot.runner (real SSH + HTTP listeners)",
                },
                "api_start_s": round(api_start_s, 3),
                "db_counts_end": counts,
                "outbox_by_status_end": outbox_by_status,
                "storage_samples_bytes_end": _dir_bytes(samples_dir),
                "storage_growth_samples_bytes": _dir_bytes(samples_dir),
                "api_rss_end_mb": _tree_rss_mb(),
                "api_cpu_percent_end": _tree_cpu(),
                "metrics_endpoint_status": metrics_resp.status_code,
                "metrics_lines": metrics_lines,
            }
    finally:
        for proc in (runner_proc, api_proc):
            if proc is not None:
                await _stop_process(proc)
        for handle in ("api_log_handle", "runner_log_handle"):
            obj = locals().get(handle)
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass
        logs = {}
        for name, path in (("api_tail", api_log), ("runner_tail", runner_log)):
            if path.exists():
                logs[name] = path.read_text(encoding="utf-8", errors="replace").splitlines()[-8:]
        evidence["logs"] = logs
        env_res.cleanup()
        after_containers = shared_containers()
        leftovers = env_res.leftovers()
        result = cleanup_evidence(env_res.prefix, before_containers, after_containers, leftovers)
        evidence["shared_stack"] = result["shared_stack"]
        evidence["cleanup"] = result["cleanup"]
        shutil.rmtree(tmp_root, ignore_errors=True)
    evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
    assert evidence["cleanup"]["clean"], evidence["cleanup"]
    return evidence


if __name__ == "__main__":
    try:
        out = asyncio.run(_main())
    except Exception as exc:
        print(f"BENCHMARK_FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise
    print(json.dumps(out, indent=2, default=str))
