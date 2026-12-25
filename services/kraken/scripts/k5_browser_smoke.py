"""K5 browser smoke on an isolated standalone Kraken instance (real browser).

Starts disposable PostgreSQL + Redis (local images, unique token, dedicated
network/volume/loopback ports), applies migrations, seeds admin and viewer
users, starts the Kraken API and an ingest fixture, then runs the real UI
flow in headless Microsoft Edge through the Playwright already installed in
the local workspace. Only resources created by this run are removed and
cleanup is verified.

Run from services/kraken:
    python scripts/k5_browser_smoke.py
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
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
from isolated_docker import IsolatedEnv, docker_available, free_port, shared_containers  # noqa: E402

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
};

int main() {
    Calculator calc;
    std::cout << "Simple calculator" << std::endl;
    std::cout << calc.add(1, 2) << std::endl;
    return 0;
}
"""


def _alembic_cfg():
    cfg = alembic.config.Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    return cfg


def _find_edge() -> str:
    candidates = [
        os.getenv("EDGE_PATH", ""),
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    raise RuntimeError("Microsoft Edge executable not found")


def _find_playwright_node_modules() -> Path:
    candidates = [
        Path(os.getenv("PLAYWRIGHT_NODE_PATH", "")) if os.getenv("PLAYWRIGHT_NODE_PATH") else None,
        ROOT.parents[2] / "aegis-ecosystem" / "frontend" / "node_modules",
    ]
    for candidate in candidates:
        if candidate and (candidate / "playwright" / "package.json").is_file():
            return candidate
    raise RuntimeError("playwright node_modules not found (set PLAYWRIGHT_NODE_PATH)")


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
    raise RuntimeError(f"API did not become ready: {last_error}")


async def _main() -> dict:
    import httpx

    if not docker_available():
        raise RuntimeError("Docker daemon is not available")
    node = shutil.which("node")
    if not node:
        raise RuntimeError("node not found")
    edge = _find_edge()
    node_modules = _find_playwright_node_modules()
    evidence: dict = {"started_at": datetime.now(timezone.utc).isoformat()}
    env_res = IsolatedEnv(prefix="kraken-k5ui")
    tmp_root = Path(tempfile.mkdtemp(prefix="kraken-k5ui-"))
    sample_path = tmp_root / "calculator.cpp"
    sample_path.write_bytes(CALCULATOR_CPP.encode("utf-8"))
    shots_dir = tmp_root / "shots"
    api_log = tmp_root / "api.log"
    api_proc = None
    env_res.create_network()
    before_containers = shared_containers()
    try:
        pg_name, pg_port = env_res.start_postgres()
        redis_name, redis_port = env_res.start_redis()
        api_port = free_port()
        db_url = f"postgresql+asyncpg://kraken:kraken_it_pass@127.0.0.1:{pg_port}/krakendb"
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        app_env = os.environ.copy()
        app_env.update({
            "DATABASE_URL": db_url,
            "REDIS_URL": redis_url,
            "DEBUG": "true",
            "SECRET_KEY": "k5-ui-smoke-secret-key-32-characters-minimum",
            "INTERNAL_API_KEY": "k5-ui-smoke-internal-key-32-characters-minimum",
            "DATA_DIR": str(tmp_root / "appdata"),
            "MALWARE_DIR": str(tmp_root / "appdata" / "malware"),
            "LOGS_DIR": str(tmp_root / "appdata" / "logs"),
            "SIEM_LOG_FILE": str(tmp_root / "appdata" / "logs" / "siem.jsonl"),
            "FILE_ANALYSIS_STORAGE_DIR": str(tmp_root / "samples"),
            "OBJECT_STORE_BACKEND": "local",
            "FILE_ANALYSIS_ENABLED": "true",
            "RETENTION_ENABLED": "false",
            "AEGIS_INGEST_ENABLED": "false",
            "RATE_LIMIT_LOGIN": "1000/minute",
            "RATE_LIMIT_INGEST": "100000/minute",
            "RATE_LIMIT_DEFAULT": "100000/minute",
            "SENSOR_PROFILE": str(ROOT / "profiles" / "web-api.yaml"),
        })
        os.environ.update({k: str(v) for k, v in app_env.items()})
        await asyncio.to_thread(alembic.command.upgrade, _alembic_cfg(), "head")

        from app.core.security import hash_password
        import asyncpg
        conn = await asyncpg.connect(
            user="kraken", password="kraken_it_pass", host="127.0.0.1",
            port=pg_port, database="krakendb",
        )
        try:
            await conn.execute(
                "INSERT INTO users (username, hashed_password, is_active, is_admin, role, token_version) "
                "VALUES ('smoke-admin', $1, true, true, 'admin', 0)",
                hash_password("SmokePass123!"),
            )
            await conn.execute(
                "INSERT INTO users (username, hashed_password, is_active, is_admin, role, token_version) "
                "VALUES ('smoke-viewer', $1, true, false, 'viewer', 0)",
                hash_password("ViewerPass123!"),
            )
        finally:
            await conn.close()

        log_handle = open(api_log, "w", encoding="utf-8")
        api_proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
             "--port", str(api_port), "--log-level", "warning"],
            cwd=str(ROOT), env=app_env, stdout=log_handle, stderr=subprocess.STDOUT,
        )
        base_url = f"http://127.0.0.1:{api_port}"
        api_start_s = await _wait_http(f"{base_url}/api/v1/health")

        # Fixture event with secrets to verify redaction in the UI.
        async with httpx.AsyncClient(base_url=base_url, timeout=10.0) as client:
            ingest = await client.post(
                "/api/v1/events/ingest",
                headers={"X-Internal-API-Key": app_env["INTERNAL_API_KEY"]},
                json={
                    "sensor_type": "ssh", "attacker_ip": "203.0.113.77",
                    "attacker_port": 45555, "sensor_port": 22,
                    "session_id": "smoke-session-01", "username": "root",
                    "password": "smoke-password",
                    "commands": [
                        "id",
                        "export API_TOKEN=smoke-secret-value",
                        "curl -u admin:smoke-password http://198.51.100.20/x",
                    ],
                },
            )
            if ingest.status_code != 201:
                raise RuntimeError(f"fixture ingest failed: {ingest.status_code} {ingest.text}")

        script = ROOT / "scripts" / "k5_browser_smoke.cjs"
        node_env = os.environ.copy()
        node_env["NODE_PATH"] = str(node_modules)
        node_env["EDGE_PATH"] = edge
        proc = await asyncio.to_thread(
            subprocess.run,
            [node, str(script), base_url, str(sample_path), "smoke-admin", "SmokePass123!",
             "smoke-viewer", "ViewerPass123!", str(shots_dir)],
            env=node_env, text=True, capture_output=True, timeout=180,
        )
        payload = None
        for line in proc.stdout.splitlines():
            if line.startswith("SMOKE_RESULT "):
                payload = json.loads(line[len("SMOKE_RESULT "):])
        evidence["browser"] = {
            "engine": "Microsoft Edge headless via Playwright",
            "edge_path": edge,
            "edge_version": (await asyncio.to_thread(
                subprocess.run, [edge, "--version"], text=True, capture_output=True, timeout=20,
            )).stdout.strip(),
            "node_exit": proc.returncode,
            "stderr_tail": proc.stderr.splitlines()[-5:],
        }
        evidence["ui"] = payload
        evidence["api_start_s"] = round(api_start_s, 3)
        evidence["resources"] = {
            "network": env_res.network,
            "postgres": pg_name, "redis": redis_name,
            "image_postgres": "postgres:16-alpine", "image_redis": "redis:7-alpine",
        }
        if payload is None or proc.returncode != 0:
            evidence["api_tail"] = api_log.read_text(encoding="utf-8", errors="replace").splitlines()[-15:]
            raise RuntimeError(
                f"browser smoke failed (exit {proc.returncode}): {payload or proc.stdout[-800:]} | stderr: {proc.stderr[-1500:]}"
            )
    finally:
        if api_proc is not None:
            api_proc.terminate()
            try:
                await asyncio.to_thread(api_proc.wait, 8)
            except Exception:
                api_proc.kill()
        try:
            log_handle.close()
        except Exception:
            pass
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
    out = asyncio.run(_main())
    print(json.dumps(out, indent=2, default=str))
