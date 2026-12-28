"""Disposable standalone Compose install/recreate/uninstall smoke test.

Builds the current worktree's Kraken API and sandbox-broker images, starts an
isolated project (random token, loopback-only port, project-scoped volumes and
network), applies migrations through the app lifespan, creates the first admin
with a one-time setup token, uploads a benign C++ calculator through the real
API, checks the structured static report, recreates the API container to prove
data persistence and idempotent startup migrations, then removes every
resource created by this run. The shared stack is only listed before/after.

This is a standalone Compose lifecycle check, not a packaged .deb/.msi or
aegis-suite join proof.

Run from services/kraken:
    python scripts/k2_compose_lifecycle.py
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILE = ROOT / "docker-compose.yml"
sys.path.insert(0, str(ROOT / "scripts"))
from isolated_docker import cleanup_evidence, shared_containers  # noqa: E402

CALCULATOR_CPP = b"""\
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


def _run(args: list[str], *, env: dict[str, str] | None = None,
         timeout: int = 120, check: bool = True) -> str:
    import subprocess

    proc = subprocess.run(
        args, capture_output=True, text=True, env=env, timeout=timeout,
    )
    if check and proc.returncode != 0:
        tail = "\n".join((proc.stderr or proc.stdout or "").splitlines()[-25:])
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(args[:5])}\n{tail}")
    return proc.stdout.strip()


def _compose(project: str, override: Path, env: dict[str, str], *args: str,
             timeout: int = 120, check: bool = True) -> str:
    return _run(
        [
            "docker", "compose", "-p", project,
            "-f", str(COMPOSE_FILE), "-f", str(override), *args,
        ],
        env=env, timeout=timeout, check=check,
    )


def _docker(*args: str, check: bool = True) -> str:
    return _run(["docker", *args], timeout=60, check=check)


def _free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_health(url: str, timeout: float = 120.0) -> float:
    started = time.perf_counter()
    deadline = started + timeout
    last_error = ""
    while time.perf_counter() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == 200:
                    return time.perf_counter() - started
        except Exception as exc:
            last_error = type(exc).__name__
        time.sleep(0.5)
    raise RuntimeError(f"Kraken health did not become ready: {last_error}")


def _project_resources(project: str) -> dict[str, list[str]]:
    containers = _docker(
        "ps", "-a", "--filter", f"label=com.docker.compose.project={project}",
        "--format", "{{.Names}}",
    ).splitlines()
    volumes = _docker(
        "volume", "ls", "--filter", f"label=com.docker.compose.project={project}",
        "--format", "{{.Name}}",
    ).splitlines()
    networks = _docker(
        "network", "ls", "--filter", f"label=com.docker.compose.project={project}",
        "--format", "{{.Name}}",
    ).splitlines()
    images = [
        name for name in _docker("images", "--format", "{{.Repository}}").splitlines()
        if name.startswith(f"{project}-")
    ]
    return {
        "containers": sorted(item for item in containers if item),
        "volumes": sorted(item for item in volumes if item),
        "networks": sorted(item for item in networks if item),
        "images": sorted(set(item for item in images if item)),
    }


def _force_cleanup(project: str) -> None:
    resources = _project_resources(project)
    for name in resources["containers"]:
        _docker("rm", "-f", name, check=False)
    for volume in resources["volumes"]:
        _docker("volume", "rm", "-f", volume, check=False)
    for network in resources["networks"]:
        _docker("network", "rm", network, check=False)
    for image in resources["images"]:
        _docker("image", "rm", "-f", image, check=False)


def _setup_token(project: str, override: Path, env: dict[str, str]) -> str:
    output = _compose(
        project, override, env, "exec", "-T", "kraken_app",
        "python", "scripts/create_admin.py", "--setup-token", "--ttl-minutes", "30",
        timeout=120,
    )
    match = re.search(r"One-time setup token:\s*(\S+)", output)
    if not match:
        raise RuntimeError("setup token was not printed by create_admin.py")
    return match.group(1)


def _db_revision(project: str, override: Path, env: dict[str, str]) -> str:
    return _compose(
        project, override, env, "exec", "-T", "kraken_db",
        "psql", "-U", "kraken", "-d", "krakendb", "-tAc",
        "SELECT version_num FROM alembic_version", timeout=60,
    ).strip()


def _run_checks(project: str, override: Path, env: dict[str, str], app_port: int) -> dict:
    import httpx

    base_url = f"http://127.0.0.1:{app_port}"
    evidence: dict = {}
    with httpx.Client(base_url=base_url, timeout=30.0, follow_redirects=True) as client:
        setup_token = _setup_token(project, override, env)
        username = f"compose_admin_{secrets.token_hex(4)}"
        password = secrets.token_urlsafe(24)
        setup = client.post("/api/v1/auth/setup", json={
            "token": setup_token,
            "username": username,
            "password": password,
        })
        if setup.status_code != 200:
            raise RuntimeError(f"first-admin setup failed: HTTP {setup.status_code}")
        headers = {"Authorization": f"Bearer {setup.json()['access_token']}"}

        sha = hashlib.sha256(CALCULATOR_CPP).hexdigest()
        upload = client.post(
            "/api/v1/ops/analysis-jobs",
            headers=headers,
            files={"file": ("calculator.cpp", CALCULATOR_CPP, "text/x-c++src")},
        )
        if upload.status_code != 202:
            raise RuntimeError(f"analysis upload failed: HTTP {upload.status_code}")
        job_id = upload.json()["job_id"]
        deadline = time.time() + 45
        job: dict = {}
        while time.time() < deadline:
            response = client.get(f"/api/v1/ops/analysis-jobs/{job_id}", headers=headers)
            if response.status_code != 200:
                raise RuntimeError(f"job read failed: HTTP {response.status_code}")
            job = response.json()
            if job.get("status") in {"completed", "failed", "deleted"}:
                break
            time.sleep(0.5)
        report = job.get("report") or {}
        triage = report.get("static_triage") or {}
        if job.get("status") != "completed":
            raise RuntimeError(f"analysis job did not complete: {job.get('status')}")
        assert report.get("analysis_status") == "complete", report.get("analysis_status")
        assert report.get("verdict") == "no_indicators_in_declared_checks", report.get("verdict")
        assert report.get("sha256") == sha
        assert report.get("file_type") == "source_cpp"
        assert (report.get("engine") or {}).get("name") == "kraken-static"
        assert triage.get("summary", {}).get("not_an_antivirus_verdict") is True
        assert report.get("error") is None
        assert "clean" not in str(report.get("verdict", "")).lower()

        audit = client.get(
            "/api/v1/ops/audit", headers=headers,
            params={"action": "analysis_job.create"},
        )
        if audit.status_code != 200:
            raise RuntimeError(f"audit read failed: HTTP {audit.status_code}")
        audit_rows = audit.json()
        assert any(row.get("target_id") == job_id for row in audit_rows)

        storage = client.get("/api/v1/ops/storage", headers=headers)
        assert storage.status_code == 200, storage.status_code

        evidence.update({
            "api_ready": True,
            "first_admin_setup": True,
            "alembic_version": _db_revision(project, override, env),
            "job_id": job_id,
            "analysis_status": report["analysis_status"],
            "verdict": report["verdict"],
            "file_type": report["file_type"],
            "engine": report["engine"],
            "sha256_match": True,
            "summary_present": bool(triage.get("summary")),
            "audit_row": True,
            "storage_http": storage.status_code,
        })

        # Recreate only the API container (same volumes/database): startup
        # migrations must be idempotent and the admin/job/audit must persist.
        _compose(
            project, override, env, "up", "-d", "--force-recreate", "--no-deps",
            "kraken_app", timeout=180,
        )
        ready_after = _wait_health(f"{base_url}/api/v1/health", timeout=120)
        login = client.post("/api/v1/auth/login", json={
            "username": username, "password": password,
        })
        if login.status_code != 200:
            raise RuntimeError(f"login after recreate failed: HTTP {login.status_code}")
        headers_after = {"Authorization": f"Bearer {login.json()['access_token']}"}
        job_after = client.get(f"/api/v1/ops/analysis-jobs/{job_id}", headers=headers_after)
        assert job_after.status_code == 200
        report_after = job_after.json().get("report") or {}
        assert report_after.get("sha256") == sha
        assert report_after.get("verdict") == "no_indicators_in_declared_checks"
        assert _db_revision(project, override, env) == "0009"
        evidence.update({
            "recreate_ready_seconds": round(ready_after, 3),
            "recreate_login": True,
            "recreate_job_persisted": True,
            "recreate_alembic_version": "0009",
        })
    return evidence


def _main() -> dict:
    token = secrets.token_hex(4)
    prefix = f"kraken-compose-{token}"
    project = prefix
    before_containers = shared_containers()
    tmp_root = Path(tempfile.mkdtemp(prefix=f"{prefix}-"))
    app_data = tmp_root / "appdata"
    broker_data = tmp_root / "brokerdata"
    for directory in (app_data, app_data / "malware", app_data / "logs",
                      app_data / "samples", broker_data):
        directory.mkdir(parents=True, exist_ok=True)
    override = tmp_root / "compose-override.yml"
    app_port = _free_port()
    design_tokens = (ROOT.parents[1] / "frontend" / "src" / "lib" / "design-tokens.json").resolve()
    env = os.environ.copy()
    env.update({
        "POSTGRES_PASSWORD": f"compose-db-{secrets.token_hex(12)}",
        "REDIS_PASSWORD": f"compose-redis-{secrets.token_hex(12)}",
        "SECRET_KEY": f"compose-secret-{secrets.token_hex(16)}",
        "INTERNAL_API_KEY": f"compose-internal-{secrets.token_hex(16)}",
        "SANDBOX_BROKER_TOKEN": f"compose-broker-{secrets.token_hex(16)}",
        "GRAFANA_PASSWORD": f"compose-grafana-{secrets.token_hex(12)}",
    })
    override.write_text(
        "services:\n"
        f"  kraken_app:\n    container_name: {prefix}-app\n"
        f"    ports:\n      - \"127.0.0.1:{app_port}:8000\"\n"
        "    volumes:\n"
        f"      - \"{app_data.as_posix()}:/app/data\"\n"
        f"      - \"{(app_data / 'malware').as_posix()}:/app/data/malware\"\n"
        f"      - \"{(app_data / 'logs').as_posix()}:/app/data/logs\"\n"
        f"      - \"{design_tokens.as_posix()}:/app/design-tokens.json:ro\"\n"
        f"  kraken_db:\n    container_name: {prefix}-db\n"
        f"  kraken_redis:\n    container_name: {prefix}-redis\n"
        f"  kraken_sandbox_broker:\n    container_name: {prefix}-broker\n"
        "    volumes:\n"
        "      - \"/var/run/docker.sock:/var/run/docker.sock\"\n"
        f"      - \"{broker_data.as_posix()}:/app/data\"\n",
        encoding="utf-8",
    )
    evidence: dict = {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "project": project,
        "compose_file": str(COMPOSE_FILE),
        "resources": {
            "app_port": app_port,
            "container_prefix": prefix,
            "network": f"{project}_kraken_internal",
            "volumes": [f"{project}_kraken_pgdata"],
        },
    }
    started = time.perf_counter()
    try:
        _compose(project, override, env, "build", "kraken_app", "kraken_sandbox_broker", timeout=900)
        evidence["build_seconds"] = round(time.perf_counter() - started, 3)
        _compose(
            project, override, env, "up", "-d",
            "kraken_db", "kraken_redis", "kraken_sandbox_broker", "kraken_app",
            timeout=300,
        )
        evidence["health_ready_seconds"] = round(
            _wait_health(f"http://127.0.0.1:{app_port}/api/v1/health", timeout=180), 3
        )
        evidence.update(_run_checks(project, override, env, app_port))
    finally:
        down = _compose(
            project, override, env, "down", "-v", "--remove-orphans", "--rmi", "local",
            check=False, timeout=180,
        )
        _force_cleanup(project)
        leftovers = _project_resources(project)
        after_containers = shared_containers()
        cleanup = cleanup_evidence(prefix, before_containers, after_containers, leftovers)
        evidence["shared_stack"] = cleanup["shared_stack"]
        evidence["cleanup"] = cleanup["cleanup"]
        evidence["compose_down_output"] = down[-500:]
        shutil.rmtree(tmp_root, ignore_errors=True)
    if not evidence["cleanup"]["clean"]:
        raise RuntimeError(f"cleanup left resources: {evidence['cleanup']}")
    evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
    return evidence


if __name__ == "__main__":
    print(json.dumps(_main(), indent=2, default=str))
