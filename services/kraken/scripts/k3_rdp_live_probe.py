"""K3 real RDP live probe on isolated Docker resources.

Starts disposable PostgreSQL, Redis and a Kraken API container (current
worktree mounted read-only over the app image), then a real xrdp decoy built
from the current ``rdp/Dockerfile`` and ``rdp/log_shipper.py``, and a real
FreeRDP client (``xfreerdp3`` under Xvfb) on the same dedicated network. The
client performs one failed and one successful login against the decoy
accounts; the shipper must deliver connection, authentication-failed and
session events into Kraken's ingest API.

Prerequisites (free/local):
    docker image inspect aegis-kraken:local
    docker pull ubuntu:24.04 (base for the disposable RDP and client images)
    network access to Ubuntu archives to build both disposable images

Cleanup removes only resources created by this run (containers, network,
volumes, RDP/client images, temporary files). External shared-stack churn is
recorded before/after but does not fail the probe.

Run from services/kraken:
    python scripts/k3_rdp_live_probe.py
"""
from __future__ import annotations

import asyncio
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
from isolated_docker import IsolatedEnv, cleanup_evidence, docker, docker_available, free_port, image_exists, shared_containers  # noqa: E402

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

APP_IMAGE = "aegis-kraken:local"
CLIENT_BASE = "ubuntu:24.04"


def _alembic_cfg():
    cfg = alembic.config.Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    return cfg


def _docker_capture(args: list[str], timeout: int = 900) -> subprocess.CompletedProcess:
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout)


async def _wait_http(url: str, timeout: float = 60.0) -> float:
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
    import asyncpg
    import httpx

    if not docker_available():
        raise RuntimeError("Docker daemon is not available")
    for image in (APP_IMAGE, CLIENT_BASE):
        if not image_exists(image):
            raise RuntimeError(f"local image not available: {image}")
    design_tokens = ROOT.parents[1] / "frontend" / "src" / "lib" / "design-tokens.json"
    if not design_tokens.is_file():
        raise RuntimeError(f"design tokens not found: {design_tokens}")

    token = secrets.token_hex(4)
    env_res = IsolatedEnv(prefix="kraken-rdpit", token=token)
    tmp_root = Path(tempfile.mkdtemp(prefix="kraken-rdpit-data-"))
    api_name = f"kraken-rdpit-{token}-api"
    rdp_name = f"kraken-rdpit-{token}-rdp"
    rdp_image = f"kraken-rdpit-{token}-rdp:latest"
    client_image = f"kraken-rdpit-{token}-client:latest"
    client_dir = tmp_root / "client"
    client_dir.mkdir(parents=True, exist_ok=True)
    (client_dir / "Dockerfile").write_text(
        "FROM ubuntu:24.04\n"
        "RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive "
        "apt-get install -y -qq --no-install-recommends freerdp3-x11 xvfb xauth ca-certificates "
        ">/dev/null && rm -rf /var/lib/apt/lists/*\n",
        encoding="utf-8",
    )
    before_containers = shared_containers()
    evidence: dict = {"started_at": datetime.now(timezone.utc).isoformat()}
    started_client_image = False
    started_rdp_image = False
    env_res.create_network()
    try:
        pg_name, pg_port = env_res.start_postgres()
        redis_name, redis_port = env_res.start_redis()
        api_port = free_port()
        internal_key = f"k3-rdp-live-{secrets.token_hex(16)}"
        secret_key = f"k3-rdp-live-{secrets.token_hex(24)}"
        env_res.containers.extend([api_name, rdp_name])
        evidence["resources"] = {
            "network": env_res.network,
            "postgres": pg_name,
            "redis": redis_name,
            "api": api_name,
            "rdp": rdp_name,
            "images": {"api": APP_IMAGE, "rdp_source": str(ROOT / 'rdp' / 'Dockerfile'), "client_base": CLIENT_BASE},
        }

        # Host migrations + seeded admin.
        db_host_url = f"postgresql+asyncpg://kraken:kraken_it_pass@127.0.0.1:{pg_port}/krakendb"
        os.environ.update({
            "DATABASE_URL": db_host_url,
            "REDIS_URL": f"redis://127.0.0.1:{redis_port}/0",
            "SECRET_KEY": secret_key,
            "INTERNAL_API_KEY": internal_key,
            "OBJECT_STORE_BACKEND": "local",
            "RETENTION_ENABLED": "false",
            "AEGIS_INGEST_ENABLED": "false",
        })
        await asyncio.to_thread(alembic.command.upgrade, _alembic_cfg(), "head")
        from app.core.security import hash_password

        conn = await asyncpg.connect(
            user="kraken", password="kraken_it_pass", host="127.0.0.1",
            port=pg_port, database="krakendb",
        )
        try:
            await conn.execute(
                "INSERT INTO users (username, hashed_password, is_active, is_admin, role, token_version) "
                "VALUES ('rdp-admin', $1, true, true, 'admin', 0)",
                hash_password("RdpAdmin123!"),
            )
        finally:
            await conn.close()

        # API container runs the current worktree code over the local app image.
        db_internal = f"postgresql+asyncpg://kraken:kraken_it_pass@{pg_name}:5432/krakendb"
        redis_internal = f"redis://{redis_name}:6379/0"
        api_args = [
            "docker", "run", "-d", "--name", api_name, *env_res.label_args(),
            "--network", env_res.network,
            "-p", f"127.0.0.1:{api_port}:8000",
            "-v", f"{ROOT}:/app:ro",
            "-v", f"{design_tokens}:/tmp/design-tokens.json:ro",
            "-e", "DESIGN_TOKENS_PATH=/tmp/design-tokens.json",
            "-e", f"DATABASE_URL={db_internal}",
            "-e", f"REDIS_URL={redis_internal}",
            "-e", "DEBUG=true",
            "-e", f"SECRET_KEY={secret_key}",
            "-e", f"INTERNAL_API_KEY={internal_key}",
            "-e", "DATA_DIR=/tmp/kraken-data",
            "-e", "MALWARE_DIR=/tmp/kraken-data/malware",
            "-e", "LOGS_DIR=/tmp/kraken-data/logs",
            "-e", "SIEM_LOG_FILE=/tmp/kraken-data/logs/siem.jsonl",
            "-e", "FILE_ANALYSIS_STORAGE_DIR=/tmp/kraken-data/samples",
            "-e", "OBJECT_STORE_BACKEND=local",
            "-e", "FILE_ANALYSIS_ENABLED=false",
            "-e", "RETENTION_ENABLED=false",
            "-e", "AEGIS_INGEST_ENABLED=false",
            "-e", "RATE_LIMIT_INGEST=100000/minute",
            "-e", "RATE_LIMIT_DEFAULT=100000/minute",
            APP_IMAGE,
        ]
        run_api = _docker_capture(api_args, timeout=60)
        if run_api.returncode != 0:
            raise RuntimeError(f"API container did not start: {run_api.stderr[-500:]}")
        api_base = f"http://127.0.0.1:{api_port}"
        try:
            evidence["api_start_s"] = round(await _wait_http(f"{api_base}/api/v1/health", timeout=90), 3)
        except Exception:
            logs = _docker_capture(["docker", "logs", api_name], timeout=20)
            raise RuntimeError(
                f"API container not ready: {(logs.stdout + logs.stderr)[-1500:]}"
            )
        evidence["api_image"] = APP_IMAGE
        evidence["api_code_mounted"] = str(ROOT)

        # Real xrdp decoy built from the current rdp/Dockerfile + shipper.
        rdp_build = _docker_capture(
            ["docker", "build", "-q", "-f", str(ROOT / "rdp" / "Dockerfile"), "-t", rdp_image, str(ROOT)],
            timeout=900,
        )
        if rdp_build.returncode != 0:
            raise RuntimeError(f"RDP image build failed: {rdp_build.stderr[-800:]}")
        started_rdp_image = True
        evidence["resources"]["images"]["rdp"] = rdp_image
        rdp_host_port = free_port()
        rdp_args = [
            "docker", "run", "-d", "--name", rdp_name, *env_res.label_args(),
            "--network", env_res.network,
            "-p", f"127.0.0.1:{rdp_host_port}:3389",
            "-e", f"KRAKEN_RDP_INGEST_URL=http://{api_name}:8000",
            "-e", f"INTERNAL_API_KEY={internal_key}",
            "-e", "KRAKEN_RDP_SENSOR_PORT=3389",
            "-e", "KRAKEN_RDP_INGEST_ENABLED=true",
            rdp_image,
        ]
        run_rdp = _docker_capture(rdp_args, timeout=60)
        if run_rdp.returncode != 0:
            raise RuntimeError(f"RDP container did not start: {run_rdp.stderr[-500:]}")
        deadline = time.time() + 60
        rdp_ready = False
        while time.time() < deadline:
            probe = _docker_capture(
                ["docker", "exec", rdp_name, "bash", "-c",
                 "echo > /dev/tcp/127.0.0.1/3389"],
                timeout=10,
            )
            if probe.returncode == 0:
                rdp_ready = True
                break
            running = _docker_capture(
                ["docker", "inspect", "-f", "{{.State.Running}}", rdp_name], timeout=10
            ).stdout.strip()
            if running != "true":
                logs = _docker_capture(["docker", "logs", rdp_name], timeout=20)
                raise RuntimeError(f"RDP container exited: {(logs.stdout + logs.stderr)[-1200:]}")
            time.sleep(1)
        if not rdp_ready:
            logs = _docker_capture(["docker", "logs", rdp_name], timeout=20)
            xrdp_log = _docker_capture(
                ["docker", "exec", rdp_name, "sh", "-c", "tail -20 /var/log/xrdp.log 2>&1"], timeout=10
            )
            raise RuntimeError(
                f"xrdp listener not ready: {(logs.stdout + logs.stderr)[-800:]} "
                f"{(xrdp_log.stdout + xrdp_log.stderr)[-600:]}"
            )

        # Disposable FreeRDP client image (real RDP client + Xvfb).
        build = _docker_capture(["docker", "build", "-q", "-t", client_image, str(client_dir)], timeout=600)
        if build.returncode != 0:
            raise RuntimeError(f"client image build failed: {build.stderr[-800:]}")
        started_client_image = True
        evidence["resources"]["images"]["client"] = client_image

        client_cmd = (
            "FREERDP=$(command -v xfreerdp3 || command -v xfreerdp); test -n \"$FREERDP\"; "
            "echo CLIENT=$FREERDP; "
            f"timeout 15 xvfb-run -a \"$FREERDP\" /v:{rdp_name} /u:administrator /p:'WrongPass123!' "
            "/cert:ignore /size:800x600 >/tmp/wrong.log 2>&1; echo WRONG_RC=$?; "
            f"timeout 18 xvfb-run -a \"$FREERDP\" /v:{rdp_name} /u:administrator /p:'Password123!' "
            "/cert:ignore /size:800x600 >/tmp/right.log 2>&1; echo RIGHT_RC=$?; "
            "grep -E 'Authentication failed|ERRCONNECT|login|connect' /tmp/wrong.log /tmp/right.log | tail -8"
        )
        client = await asyncio.to_thread(
            _docker_capture,
            ["docker", "run", "--rm", *env_res.label_args(), "--network", env_res.network,
             client_image, "bash", "-lc", client_cmd],
            240,
        )
        evidence["client"] = {
            "image": client_image,
            "exit": client.returncode,
            "output_tail": (client.stdout + client.stderr).splitlines()[-12:],
        }
        sesman_tail = _docker_capture(
            ["docker", "exec", rdp_name, "sh", "-c",
             "grep -E 'Session started successfully|Error calling exec|created session|access denied' "
             "/var/log/xrdp-sesman.log 2>/dev/null | tail -8"],
            timeout=20,
        )
        evidence["rdp_sesman_tail"] = sesman_tail.stdout.splitlines()
        assert "Error calling exec" not in sesman_tail.stdout, sesman_tail.stdout

        # Wait for real RDP telemetry to reach Kraken's ingest API/DB.
        expected_commands = {"RDP authentication failed", "RDP session success"}

        def _observed_events(event_rows: list[dict]) -> set[str]:
            observed: set[str] = set()
            for event_row in event_rows:
                for part in (event_row["commands"] or "").split(" | "):
                    for legacy in expected_commands:
                        if part.startswith(f"event[observed] {legacy}"):
                            observed.add(legacy)
            return observed

        def _has_observed(event_row: dict, legacy: str) -> bool:
            return any(
                part.startswith(f"event[observed] {legacy}")
                for part in (event_row["commands"] or "").split(" | ")
            )

        rows: list[dict] = []
        deadline = time.time() + 30
        while time.time() < deadline:
            conn = await asyncpg.connect(
                user="kraken", password="kraken_it_pass", host="127.0.0.1",
                port=pg_port, database="krakendb",
            )
            try:
                raw = await conn.fetch(
                    "SELECT e.id, e.attacker_ip, e.attacker_port, e.session_id, e.sensor_type, "
                    "(SELECT string_agg(c.command, ' | ' ORDER BY c.id) FROM attack_commands c "
                    " WHERE c.event_id = e.id) AS commands, "
                    "(SELECT string_agg(ca.username, ' | ' ORDER BY ca.id) FROM credential_attempts ca "
                    " WHERE ca.event_id = e.id) AS usernames, "
                    "(SELECT coalesce(string_agg(coalesce(ca.password, ''), '' ORDER BY ca.id), '') "
                    " FROM credential_attempts ca WHERE ca.event_id = e.id) AS passwords, "
                    "(SELECT bool_or(ca.success) FROM credential_attempts ca "
                    " WHERE ca.event_id = e.id) AS credential_success "
                    "FROM attack_events e WHERE e.sensor_type = 'rdp' ORDER BY e.id"
                )
                rows = [dict(r) for r in raw]
            finally:
                await conn.close()
            if expected_commands <= _observed_events(rows) and len(rows) >= 3:
                break
            await asyncio.sleep(1)

        got_commands = _observed_events(rows)
        assert expected_commands <= got_commands, (
            f"missing RDP events: rows={rows} client={evidence['client']}"
        )
        assert any(
            _has_observed(row, "RDP session success")
            and "administrator" in (row["usernames"] or "")
            and row["credential_success"] is True
            for row in rows
        ), rows
        assert any(
            _has_observed(row, "RDP authentication failed")
            and "administrator" in (row["usernames"] or "")
            and row["credential_success"] is False
            for row in rows
        ), rows
        assert all(not row["passwords"] for row in rows), rows
        import ipaddress

        for row in rows:
            if not row["commands"]:
                continue
            addr = ipaddress.ip_address(row["attacker_ip"])
            assert not addr.is_loopback and not (
                addr.ipv4_mapped is not None and addr.ipv4_mapped.is_loopback
            ), row
        serialized = json.dumps(rows)
        assert "WrongPass123!" not in serialized and "Password123!" not in serialized, (
            "RDP password leaked into stored events"
        )

        # Read API returns the same RDP events for an admin session.
        async with httpx.AsyncClient(base_url=api_base, timeout=15.0) as client_http:
            login = await client_http.post(
                "/api/v1/auth/login",
                json={"username": "rdp-admin", "password": "RdpAdmin123!"},
            )
            assert login.status_code == 200, login.text
            auth = {"Authorization": f"Bearer {login.json()['access_token']}"}
            listed = (await client_http.get("/api/v1/events/?sensor_type=rdp&limit=50", headers=auth)).json()
            assert len(listed) >= 3, listed
            assert any(item.get("session_id") for item in listed)
        usernames = sorted({
            part.strip()
            for row in rows
            for part in (row["usernames"] or "").split(" | ")
            if part.strip()
        })
        evidence["rdp_events"] = {
            "row_count": len(rows),
            "commands": sorted(got_commands),
            "sessions": sorted({row["session_id"] for row in rows if row["commands"]}),
            "attacker_ips": sorted({row["attacker_ip"] for row in rows if row["commands"]}),
            "usernames": usernames,
            "password_values_in_stored_rows": False,
            "api_read_count": len(listed),
            "real_login_proven": True,
        }
    finally:
        # Remove containers/volumes/network before images that they use;
        # otherwise an image can stay behind after a failed run.
        env_res.cleanup()
        if started_client_image:
            docker("image", "rm", "-f", client_image, check=False, timeout=60)
        if started_rdp_image:
            docker("image", "rm", "-f", rdp_image, check=False, timeout=60)
        images_removed = (
            (not started_client_image or not image_exists(client_image))
            and (not started_rdp_image or not image_exists(rdp_image))
        )
        after_containers = shared_containers()
        leftovers = env_res.leftovers()
        result = cleanup_evidence(env_res.prefix, before_containers, after_containers, leftovers)
        result["cleanup"]["images_removed"] = images_removed
        result["cleanup"]["clean"] = result["cleanup"]["clean"] and images_removed
        evidence["shared_stack"] = result["shared_stack"]
        evidence["cleanup"] = result["cleanup"]
        shutil.rmtree(tmp_root, ignore_errors=True)
    assert evidence["cleanup"]["clean"], evidence["cleanup"]
    evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
    return evidence


if __name__ == "__main__":
    out = asyncio.run(_main())
    print(json.dumps(out, indent=2, default=str))
