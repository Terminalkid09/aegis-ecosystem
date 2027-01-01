#!/usr/bin/env python3
"""Repeatable disposable agent -> Brain -> Postgres/API -> UI flow E2E.

Runs only on its own Compose project (default ``aegis-par-agents-network``),
with its own loopback ports. It builds the Linux agent from the current tree,
starts real Postgres/Redis/Brain/Frontend containers, enrolls the agent,
generates loopback TCP traffic, and verifies the resulting NETWORK_FLOW in
Postgres, ``GET /api/v1/flows`` and the built Firewall UI through Playwright.
No API route is mocked. Cleanup removes containers, networks, volumes, the
temporary state directory and the temporary browser container.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import math
import os
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PROJECT = "aegis-par-agents-network"
BRAIN_PORT = 39100
FRONTEND_PORT = 39101
HOSTNAME = "apn-flow-e2e-host"
AGENT_VERSION = "5.0.0-flow-e2e"
DNS_QNAME = "flow-e2e-dns.example"


class HarnessError(RuntimeError):
    pass


def run(cmd: list[str], *, cwd: Path | None = None, env: dict | None = None,
        input_text: str | None = None, timeout: int = 180, check: bool = True,
        capture: bool = True) -> subprocess.CompletedProcess:
    completed = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        input=input_text,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
        timeout=timeout,
    )
    if check and completed.returncode != 0:
        out = (completed.stdout or "")[-4000:]
        raise HarnessError(f"command failed ({completed.returncode}): {' '.join(cmd[:8])} ...\n{out}")
    return completed


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def make_secrets() -> dict:
    return {
        "postgres_password": secrets.token_urlsafe(32),
        "redis_password": secrets.token_urlsafe(32),
        "aegis_api_key": secrets.token_hex(24),
        "agent_enroll_key": secrets.token_urlsafe(32),
        "jwt_secret": secrets.token_hex(32),
        "master_key_b64": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        "admin_email": "apn-flow-admin@example.test",
        "admin_password": secrets.token_urlsafe(32),
    }


def git(args: list[str]) -> str:
    return run(["git", *args], cwd=ROOT).stdout.strip()


def write_agent_files(runtime: Path, secrets_map: dict) -> None:
    state = runtime / "state"
    state.mkdir(parents=True, exist_ok=True)
    (state / "config.json").write_text(json.dumps({
        "server_url": "http://aegis-brain:8000",
        "device_name": HOSTNAME,
        "heartbeat_interval": 2,
        "telemetry_interval": 3600,
        "retry_max_attempts": 3,
        "retry_base_delay": 1,
        "ebpf_enabled": False,
        "auditd_enabled": False,
    }, indent=2), encoding="utf-8")
    (state / "enroll.token").write_text(secrets_map["agent_enroll_key"], encoding="utf-8")
    (runtime / "probe-secrets.json").write_text(json.dumps({
        "email": secrets_map["admin_email"],
        "password": secrets_map["admin_password"],
    }), encoding="utf-8")

    entrypoint = """#!/bin/sh
set -eu
apt-get update -qq >/dev/null 2>&1
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends iptables >/dev/null 2>&1
iptables -t raw -A OUTPUT -j CT
iptables -t raw -A PREROUTING -j CT
echo 1 > /proc/sys/net/netfilter/nf_conntrack_acct
cp /runtime/aegis-agent /tmp/aegis-agent
chmod 755 /tmp/aegis-agent
touch /state/dnsmasq.log
python - <<'PY'
import time, urllib.request
deadline = time.time() + 120
last = "not started"
while time.time() < deadline:
    try:
        with urllib.request.urlopen("http://aegis-brain:8000/health/live", timeout=3) as response:
            if response.status == 200:
                print("agent entrypoint: Brain live", flush=True)
                raise SystemExit(0)
    except SystemExit:
        raise
    except Exception as exc:
        last = str(exc)
    time.sleep(1)
raise SystemExit("Brain did not become live: " + last)
PY
exec /tmp/aegis-agent -profile sensor -home /state
"""
    (runtime / "agent-entrypoint.sh").write_text(entrypoint, encoding="utf-8", newline="\n")

    traffic = '''#!/usr/bin/env python3
"""Generate one held loopback TCP flow, then close it with RST."""
import json
import socket
import struct
import threading
import time

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 0))
server.listen(1)
dst_port = server.getsockname()[1]
payload = b"aegis-flow-e2e"
reply = b"b" * 32
result = {"dst_port": dst_port}
errors = []


def serve():
    try:
        conn, _ = server.accept()
        with conn:
            data = conn.recv(128)
            if not data:
                errors.append("server read empty")
            conn.sendall(reply)
            conn.settimeout(20)
            try:
                conn.recv(128)
            except Exception:
                pass
    except Exception as exc:
        errors.append(f"server: {exc}")
    finally:
        server.close()


thread = threading.Thread(target=serve, daemon=True)
thread.start()
client = socket.create_connection(("127.0.0.1", dst_port), timeout=5)
client.settimeout(5)
result["src_port"] = client.getsockname()[1]
client.sendall(payload)
result["reply_len"] = len(client.recv(64))
result["hold_s"] = 7.5
result["started_at_epoch"] = time.time()
print(json.dumps({"started": True, "src_port": result["src_port"],
                  "dst_port": result["dst_port"],
                  "started_at_epoch": result["started_at_epoch"]}, sort_keys=True), flush=True)
time.sleep(result["hold_s"])
client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
client.close()
result["closed_at_epoch"] = time.time()
thread.join(timeout=10)
result["errors"] = errors
print(json.dumps(result, sort_keys=True), flush=True)
if errors:
    raise SystemExit(1)
'''
    (runtime / "traffic.py").write_text(traffic, encoding="utf-8", newline="\n")


def write_compose(runtime: Path, brain_image: str, frontend_image: str) -> None:
    compose = textwrap.dedent(f"""\
    services:
      postgres:
        image: postgres:16-alpine
        environment:
          POSTGRES_USER: postgres
          POSTGRES_PASSWORD: "${{POSTGRES_PASSWORD}}"
          POSTGRES_DB: aegis
        command: ["postgres", "-c", "max_connections=100"]
        tmpfs:
          - /var/lib/postgresql/data
        healthcheck:
          test: ["CMD-SHELL", "pg_isready -U postgres -d aegis"]
          interval: 2s
          timeout: 3s
          retries: 30
        networks:
          - aegis-internal

      redis:
        image: redis:7-alpine
        environment:
          REDIS_PASSWORD: "${{REDIS_PASSWORD}}"
        command: ["sh", "-c", "exec redis-server --save '' --appendonly no --requirepass \\"$${{REDIS_PASSWORD}}\\""]
        tmpfs:
          - /data
        healthcheck:
          test: ["CMD-SHELL", "redis-cli -a \\"$${{REDIS_PASSWORD}}\\" ping | grep PONG"]
          interval: 2s
          timeout: 3s
          retries: 30
        networks:
          - aegis-internal

      aegis-brain:
        image: {brain_image}
        user: "0:0"
        environment:
          DEBUG: "false"
          ALLOW_OPEN_REGISTRATION: "false"
          COOKIE_SECURE: "false"
          JWT_EXPIRE_MINUTES: "60"
          JWT_ALGORITHM: "HS256"
          DATABASE_URL: "postgresql+asyncpg://postgres:${{POSTGRES_PASSWORD}}@postgres:5432/aegis"
          REDIS_URL: "redis://:${{REDIS_PASSWORD}}@redis:6379"
          REDIS_HOST: redis
          REDIS_PORT: "6379"
          REDIS_PASSWORD: "${{REDIS_PASSWORD}}"
          AEGIS_API_KEY: "${{AEGIS_API_KEY}}"
          AGENT_ENROLL_KEY: "${{AGENT_ENROLL_KEY}}"
          JWT_SECRET: "${{JWT_SECRET}}"
          MASTER_KEY_B64: "${{MASTER_KEY_B64}}"
          ENROLL_RATE_LIMIT: "10/minute"
          ALLOWED_ORIGINS: "http://aegis-frontend:3000,http://localhost:3000"
          PUBLIC_BASE_URL: "http://aegis-frontend:3000"
          PROMETHEUS_MULTIPROC_DIR: /tmp/prometheus
          MALLOC_ARENA_MAX: "2"
          PKI_DIR: /app/pki
          ARTIFACT_DIR: /app/artifacts
          MTLS_MODE: off
          SYSLOG_ENABLED: "false"
          OLLAMA_URL: "http://127.0.0.1:9/api/generate"
          AI_PROVIDER: auto
          AI_AUTOMATIC_ENRICH: "false"
          GEMINI_API_KEY: ""
          OPENAI_API_KEY: ""
          SHODAN_API_KEY: ""
          ABUSEIPDB_API_KEY: ""
          APP_EVENTS_PER_MIN: "10000"
        volumes:
          - pki_data:/app/pki
          - artifact_data:/app/artifacts
          - dnsmasq_policy:/app/dnsmasq-policy
          - ./flow_e2e_probe.py:/probe/probe.py:ro
          - ./probe-secrets.json:/probe/secrets.json:ro
        depends_on:
          postgres:
            condition: service_healthy
          redis:
            condition: service_healthy
        ports:
          - "127.0.0.1:{BRAIN_PORT}:8000"
        healthcheck:
          test: ["CMD-SHELL", "wget -qO- http://localhost:8000/health/live >/dev/null"]
          interval: 2s
          timeout: 3s
          retries: 45
          start_period: 10s
        networks:
          aegis-internal:
            aliases:
              - aegis-brain

      aegis-frontend:
        image: {frontend_image}
        depends_on:
          aegis-brain:
            condition: service_healthy
        ports:
          - "127.0.0.1:{FRONTEND_PORT}:3000"
        networks:
          - aegis-internal

      aegis-agent:
        image: python:3.12-slim
        user: "0:0"
        privileged: true
        working_dir: /state
        environment:
          AEGIS_AGENT_VERSION: "{AGENT_VERSION}"
          AEGIS_DEVICE_NAME: "{HOSTNAME}"
          AEGIS_ENROLL_TOKEN_FILE: /state/enroll.token
          AEGIS_TOKEN_FILE: /state/token.json
          AEGIS_EBPF: "false"
          AEGIS_AUDITD: "false"
          AEGIS_RESOLVER_LOG: "/state/dnsmasq.log"
          AEGIS_FLOW_OPEN_EMIT_SECONDS: "2"
          AEGIS_FLOW_UPDATE_SECONDS: "2"
          AEGIS_CAPTURE_CONTINUOUS: "true"
          AEGIS_CAPTURE_IFACE: "lo"
          AEGIS_CAPTURE_SEGMENT_SECONDS: "2"
          AEGIS_CAPTURE_SEGMENT_MB: "1"
          AEGIS_CAPTURE_TOTAL_MB: "2"
          AEGIS_CAPTURE_KEEP_SEGMENTS: "3"
        volumes:
          - ./state:/state
          - ./aegis-agent:/runtime/aegis-agent:ro
          - ./agent-entrypoint.sh:/agent-entrypoint.sh:ro
          - ./traffic.py:/runtime/traffic.py:ro
        entrypoint: ["/bin/sh", "/agent-entrypoint.sh"]
        depends_on:
          aegis-brain:
            condition: service_healthy
        networks:
          - aegis-internal

    volumes:
      pki_data:
      artifact_data:
      dnsmasq_policy:

    networks:
      aegis-internal:
    """)
    (runtime / "compose.yml").write_text(compose, encoding="utf-8", newline="\n")


def write_env(runtime: Path, secrets_map: dict) -> None:
    lines = [
        f"POSTGRES_PASSWORD={secrets_map['postgres_password']}",
        f"REDIS_PASSWORD={secrets_map['redis_password']}",
        f"AEGIS_API_KEY={secrets_map['aegis_api_key']}",
        f"AGENT_ENROLL_KEY={secrets_map['agent_enroll_key']}",
        f"JWT_SECRET={secrets_map['jwt_secret']}",
        f"MASTER_KEY_B64={secrets_map['master_key_b64']}",
    ]
    (runtime / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")


def redact(text: str, secret_values: list[str]) -> str:
    for value in sorted(set(v for v in secret_values if len(v) >= 8), key=len, reverse=True):
        text = text.replace(value, "[REDACTED]")
    return text


def copy_if_exists(src: Path, dst: Path) -> None:
    if src.exists() and src.is_file():
        shutil.copy2(src, dst)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None, help="evidence output directory")
    parser.add_argument("--project", default=DEFAULT_PROJECT)
    parser.add_argument("--brain-image", default="fga2-aegis-brain:latest")
    parser.add_argument("--frontend-image", default="fga2-aegis-frontend:latest")
    parser.add_argument("--keep-runtime", action="store_true")
    args = parser.parse_args(argv)

    project = args.project
    checked_at = dt.datetime.now(dt.timezone.utc)
    output_dir = args.output or (ROOT / ".tmp" / f"flow-e2e-evidence-{checked_at.strftime('%Y%m%dT%H%M%SZ')}")
    output_dir = output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        print(f"output directory is not empty: {output_dir}", file=sys.stderr)
        return 2

    root_tmp = ROOT / ".tmp"
    root_tmp.mkdir(parents=True, exist_ok=True)
    runtime = Path(tempfile.mkdtemp(prefix="flow-e2e-", dir=str(root_tmp)))
    secrets_map = make_secrets()
    secret_values = list(secrets_map.values())
    compose_file = runtime / "compose.yml"
    env_file = runtime / ".env"
    ui_container = f"{project}-ui-run"

    def compose(compose_args: list[str], *, check: bool = True, timeout: int = 240,
                input_text: str | None = None) -> subprocess.CompletedProcess:
        return run(
            ["docker", "compose", "--env-file", str(env_file), "-f", str(compose_file),
             "-p", project, *compose_args],
            cwd=runtime,
            timeout=timeout,
            check=check,
            input_text=input_text,
        )

    summary: dict = {
        "kind": "flow-e2e",
        "checked_at_utc": checked_at.isoformat(),
        "project": project,
        "command": "python scripts/flow_e2e.py --output " + str(output_dir),
        "commit": None,
        "branch": None,
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
        },
        "images": {},
        "ports": {"brain": BRAIN_PORT, "frontend": FRONTEND_PORT, "published": True},
        "checks": {},
        "limits": [
            "Linux container (Docker Desktop/WSL2 kernel) only; Windows ETW agent E2E not covered.",
            "Loopback TCP flow with conntrack accounting enabled inside the disposable agent container; no NIC/NAT/offload/multiprotocol workload.",
            "Host port publishing is configured but probes run on the Compose network because this Windows Docker port proxy is not reliable.",
            "Brain and frontend images are built from this worktree; the harness does not patch them at runtime.",
            "On-demand ring upload sends the newest bounded local segment; the continuous ring itself stays local and keeps rotating.",
        ],
    }
    logs: dict[str, str] = {}
    started = False
    failure: str | None = None
    traffic_result: dict = {}
    api_result: dict = {}
    agent_record: dict = {}
    db_flow: dict = {}
    db_columns: list[str] = []
    ui_result: dict = {}
    cleanup_info: dict = {}
    sensitive_log_scan: dict = {}

    try:
        # Preflight: project names, images, ports, Go toolchain.
        if not port_free(BRAIN_PORT) or not port_free(FRONTEND_PORT):
            raise HarnessError(f"required loopback ports {BRAIN_PORT}/{FRONTEND_PORT} are in use")
        existing_containers = run(
            ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"],
            check=True,
        ).stdout.strip()
        existing_networks = run(
            ["docker", "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"],
            check=True,
        ).stdout.strip()
        existing_volumes = run(
            ["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"],
            check=True,
        ).stdout.strip()
        if existing_containers or existing_networks or existing_volumes:
            raise HarnessError(f"project {project} already has resources; collision check failed")
        existing_ui = run(["docker", "ps", "-aq", "--filter", f"name=^{ui_container}$"], check=True).stdout.strip()
        if existing_ui:
            raise HarnessError(f"browser container name collision: {ui_container}")

        repo_commit = git(["rev-parse", "HEAD"])
        summary["commit"] = repo_commit
        summary["branch"] = git(["rev-parse", "--abbrev-ref", "HEAD"])
        summary["host"]["docker_server"] = run(
            ["docker", "version", "--format", "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}"],
            check=True,
        ).stdout.strip()
        summary["host"]["docker_kernel"] = run(
            ["docker", "info", "--format", "{{.KernelVersion}} | {{.OperatingSystem}}"],
            check=True,
        ).stdout.strip()
        summary["host"]["git_status_short"] = git(["status", "--short"])

        for label, image in (("brain", args.brain_image), ("frontend", args.frontend_image)):
            image_id = run(["docker", "image", "inspect", image, "--format", "{{.Id}}"], check=True).stdout.strip()
            created = run(["docker", "image", "inspect", image, "--format", "{{.Created}}"], check=True).stdout.strip()
            summary["images"][label] = {"tag": image, "id": image_id, "created": created}
        local_flows_hash = hashlib.sha256((ROOT / "aegis-brain/app/api/v1/flows.py").read_bytes()).hexdigest()
        image_flows_hash = run(
            ["docker", "run", "--rm", "--entrypoint", "sha256sum", args.brain_image,
             "/app/app/api/v1/flows.py"],
            check=True,
        ).stdout.split()[0]
        summary["images"]["brain"]["flows_py_sha256_local"] = local_flows_hash
        summary["images"]["brain"]["flows_py_sha256_image"] = image_flows_hash
        if local_flows_hash != image_flows_hash:
            raise HarnessError("Brain image flows.py differs from the checked-out source")
        frontend_flow_marker = run(
            ["docker", "run", "--rm", "--entrypoint", "sh", args.frontend_image, "-c",
             "grep -RIl 'records on this page' /usr/share/nginx/html/assets | head -1"],
            check=True,
        ).stdout.strip()
        summary["images"]["frontend"]["flow_table_bundle"] = frontend_flow_marker
        if not frontend_flow_marker:
            raise HarnessError("Frontend image does not contain the flow table bundle")

        # Build the real Linux agent from the current tree.
        agent_bin = runtime / "aegis-agent"
        build = run(
            ["go", "build", "-trimpath", "-ldflags", f"-X main.buildVersion={AGENT_VERSION}",
             "-o", str(agent_bin), "./cmd/aegis-agent"],
            cwd=ROOT / "aegis-agent",
            env={**os.environ, "GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"},
            timeout=240,
        )
        summary["agent_binary"] = {
            "path": "runtime/aegis-agent",
            "size_bytes": agent_bin.stat().st_size,
            "sha256": hashlib.sha256(agent_bin.read_bytes()).hexdigest(),
            "build_version": AGENT_VERSION,
            "goos": "linux",
            "goarch": "amd64",
        }

        shutil.copy2(ROOT / "scripts/flow_e2e_probe.py", runtime / "flow_e2e_probe.py")
        shutil.copy2(ROOT / "scripts/flow_e2e_ui.cjs", runtime / "flow_e2e_ui.cjs")
        write_agent_files(runtime, secrets_map)
        write_env(runtime, secrets_map)
        write_compose(runtime, args.brain_image, args.frontend_image)

        compose(["up", "-d", "--wait", "--wait-timeout", "150"], timeout=240)
        started = True
        summary["checks"]["compose_up"] = True

        # Probe API readiness from inside the Brain container.
        ready = compose(["exec", "-T", "--user", "aegis", "aegis-brain", "python", "/probe/probe.py", "wait-api"])
        summary["checks"]["brain_live"] = json.loads(ready.stdout.strip().splitlines()[-1]).get("ready") is True

        # Bootstrap the disposable admin. Credentials stay in the mounted JSON;
        # the script reads them without putting secrets in argv/logs.
        bootstrap_code = "import asyncio, json\nfrom app.admin import _bootstrap\ns=json.load(open('/probe/secrets.json'))\nraise SystemExit(asyncio.run(_bootstrap(s['email'], s['password'])))\n"
        compose(["exec", "-T", "--user", "aegis", "aegis-brain", "python", "-"], input_text=bootstrap_code)
        summary["checks"]["admin_bootstrap"] = True

        agent_out = compose(["exec", "-T", "--user", "aegis", "aegis-brain", "python", "/probe/probe.py", "wait-agent", HOSTNAME])
        agent_api = json.loads(agent_out.stdout.strip().splitlines()[-1])
        summary["checks"]["agent_enrolled"] = True

        # Query the real DB row for the enrolled agent (no token hash selected).
        agent_sql = (
            "SELECT json_build_object("
            "'agent_id',agent_id::text,'hostname',hostname,'os_type',os_type,"
            "'agent_type',agent_type,'agent_version',agent_version,"
            "'capabilities',capabilities,'last_seen',last_seen)::text "
            f"FROM agents WHERE hostname='{HOSTNAME}' LIMIT 1"
        )
        agent_db_out = compose([
            "exec", "-T", "postgres", "sh", "-c",
            f'PGPASSWORD="$POSTGRES_PASSWORD" psql -U postgres -d aegis -tAc "{agent_sql}"',
        ])
        agent_record = json.loads(agent_db_out.stdout.strip().splitlines()[-1])
        capabilities = agent_record.get("capabilities") or {}
        agent_initial = agent_api.get("agent") or {}
        summary["checks"]["agent_version"] = agent_record.get("agent_version") == AGENT_VERSION
        summary["checks"]["sensor_mode_fallback"] = capabilities.get("sensor_mode") == "fallback"
        summary["checks"]["agent_online_seen"] = bool(agent_record.get("last_seen")) and agent_initial.get("status") == "online"
        summary["checks"]["agent_os_linux"] = agent_initial.get("os_type") == "Linux"
        summary["checks"]["agent_last_event_initial"] = bool(agent_initial.get("last_event_type"))
        summary["agent"] = {
            "api": agent_initial,
            "db": agent_record,
        }

        # Generate one held loopback TCP flow and close it with RST. The
        # traffic process prints its ports as soon as the flow is open, so we
        # verify the near-real-time open and periodic established snapshots
        # through the real API while the flow is still held open.
        traffic_cmd = [
            "docker", "compose", "--env-file", str(env_file), "-f", str(compose_file),
            "-p", project, "exec", "-T", "aegis-agent", "python", "/runtime/traffic.py",
        ]
        traffic_proc = subprocess.Popen(
            traffic_cmd, cwd=str(runtime), stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
        )
        traffic_result = {}
        try:
            started_line = traffic_proc.stdout.readline()
            if not started_line.strip():
                raise HarnessError("traffic generator did not report its open ports")
            traffic_started = json.loads(started_line)
            open_out = compose([
                "exec", "-T", "--user", "aegis", "aegis-brain", "python", "/probe/probe.py",
                "wait-open-flow", str(traffic_started["src_port"]),
                str(traffic_started["dst_port"]), "1",
            ], timeout=30)
            open_result = json.loads(open_out.stdout.strip().splitlines()[-1])
            update_out = compose([
                "exec", "-T", "--user", "aegis", "aegis-brain", "python", "/probe/probe.py",
                "wait-open-flow", str(traffic_started["src_port"]),
                str(traffic_started["dst_port"]), "2",
            ], timeout=30)
            update_result = json.loads(update_out.stdout.strip().splitlines()[-1])
            remaining = traffic_proc.communicate(timeout=60)[0]
            if traffic_proc.returncode != 0:
                raise HarnessError(f"traffic generator failed ({traffic_proc.returncode}): {remaining[-1000:]}")
            traffic_lines = [line for line in remaining.splitlines() if line.strip()]
            traffic_result = json.loads(traffic_lines[-1])
        finally:
            if traffic_proc.poll() is None:
                traffic_proc.kill()
                traffic_proc.wait(timeout=10)
        summary["checks"]["traffic_generated"] = (
            traffic_result.get("dst_port", 0) > 0 and traffic_result.get("src_port", 0) > 0
            and not traffic_result.get("errors")
        )
        if not summary["checks"]["traffic_generated"]:
            raise HarnessError(f"traffic generator failed: {traffic_result}")
        summary["traffic_started"] = traffic_started
        summary["realtime_open"] = open_result
        summary["realtime_update"] = update_result
        summary["checks"]["realtime_open_before_close"] = (
            open_result.get("established_count", 0) >= 1
            and open_result.get("flow", {}).get("flow_state") == "established"
        )
        summary["checks"]["realtime_update_before_close"] = (
            update_result.get("established_count", 0) >= 2
            and update_result.get("flow", {}).get("flow_state") == "established"
        )

        # Wait for real flow persistence and verify /api/v1/flows contract.
        flow_out = compose([
            "exec", "-T", "--user", "aegis", "-e", f"APN_HOSTNAME={HOSTNAME}", "aegis-brain",
            "python", "/probe/probe.py", "wait-flow",
            str(traffic_result["src_port"]), str(traffic_result["dst_port"]),
        ], timeout=120)
        api_result = json.loads(flow_out.stdout.strip().splitlines()[-1])
        flow = api_result["flow"]
        pagination = api_result["pagination_contract"]
        summary["checks"]["focus_flow"] = True
        summary["checks"]["flow_sensor_conntrack"] = flow.get("flow_sensor") == "conntrack"
        summary["checks"]["loopback_direction_unknown"] = flow.get("direction") == "unknown"
        summary["checks"]["flow_closed"] = flow.get("flow_state") == "closed"
        summary["checks"]["counters_nonzero"] = flow.get("flow_bytes", 0) > 0 and flow.get("flow_packets", 0) > 0
        owner_process = flow.get("owner_process")
        summary["checks"]["owner_process_resolved"] = (
            isinstance(owner_process, str) and owner_process.strip() != ""
        )
        summary["checks"]["owner_process_python"] = (
            isinstance(owner_process, str) and "python" in owner_process.lower()
        )
        summary["checks"]["dns_absent"] = flow.get("dns_qname") is None
        open_timestamp = open_result.get("flow", {}).get("timestamp")
        update_timestamp = update_result.get("flow", {}).get("timestamp")
        closed_timestamp = flow.get("timestamp")
        try:
            open_epoch = dt.datetime.fromisoformat(str(open_timestamp).replace("Z", "+00:00")).timestamp()
            update_epoch = dt.datetime.fromisoformat(str(update_timestamp).replace("Z", "+00:00")).timestamp()
            closed_epoch = dt.datetime.fromisoformat(str(closed_timestamp).replace("Z", "+00:00")).timestamp()
        except ValueError:
            open_epoch = update_epoch = closed_epoch = 0.0
        summary["checks"]["realtime_open_flow_id_matches"] = (
            open_result.get("flow", {}).get("flow_id") == flow.get("flow_id")
            and update_result.get("flow", {}).get("flow_id") == flow.get("flow_id")
        )
        summary["checks"]["realtime_open_before_close_timestamp"] = (
            open_epoch > 0 and closed_epoch > 0 and open_epoch < closed_epoch
            and update_epoch > 0 and update_epoch < closed_epoch
        )
        open_seen_at = float(open_result.get("detected_at_epoch") or 0.0)
        started_at = float(traffic_started.get("started_at_epoch") or 0.0)
        summary["realtime_open_visibility_ms"] = (
            round((open_seen_at - started_at) * 1000.0, 3) if open_seen_at > 0 and started_at > 0 else None
        )
        summary["checks"]["metadata_only_keys"] = True
        summary["checks"]["api_pagination_contract_present"] = (
            isinstance(pagination.get("total"), int)
            and pagination.get("total") >= pagination.get("returned", 0)
            and pagination.get("offset") == 0
            and pagination.get("limit") == 100
            and pagination.get("count") == pagination.get("returned")
        )
        summary["api_flow"] = flow
        summary["api_pagination"] = pagination
        summary["api_flows_response"] = api_result["response"]

        # Resolver-log DNS correlation on a real outbound conntrack flow. The
        # agent reads /state/dnsmasq.log via AEGIS_RESOLVER_LOG; the query must
        # be pending before the flow opens because correlation is client+window.
        agent_ip_out = compose([
            "exec", "-T", "aegis-agent", "python", "-c",
            "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
            "s.connect(('aegis-brain',8000)); print(s.getsockname()[0])",
        ])
        agent_ip = agent_ip_out.stdout.strip().splitlines()[-1].strip()
        with (runtime / "state" / "dnsmasq.log").open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(f"Dec 29 00:00:00 agent dnsmasq[1]: query[A] {DNS_QNAME} from {agent_ip}\n")
        time.sleep(6.0)
        dns_script = r"""import json, socket, struct, time
s = socket.create_connection(("aegis-brain", 8000), timeout=5)
s.settimeout(5)
src_ip, src_port = s.getsockname()
dst_ip, dst_port = s.getpeername()
s.sendall(b"GET /health/live HTTP/1.0\r\nHost: aegis-brain\r\n\r\n")
reply = s.recv(128)
time.sleep(4.5)
s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
s.close()
print(json.dumps({"src_ip": src_ip, "src_port": src_port, "dst_ip": dst_ip,
                  "dst_port": dst_port, "reply_len": len(reply)}, sort_keys=True))
"""
        dns_traffic_out = compose(["exec", "-T", "aegis-agent", "python", "-"], input_text=dns_script, timeout=60)
        dns_traffic = json.loads(dns_traffic_out.stdout.strip().splitlines()[-1])
        summary["checks"]["dns_traffic_generated"] = (
            dns_traffic.get("src_port", 0) > 0 and dns_traffic.get("dst_port", 0) > 0
            and dns_traffic.get("reply_len", 0) > 0
        )
        if not summary["checks"]["dns_traffic_generated"]:
            raise HarnessError(f"DNS traffic generator failed: {dns_traffic}")
        dns_flow_out = compose([
            "exec", "-T", "--user", "aegis", "-e", f"APN_HOSTNAME={HOSTNAME}", "aegis-brain",
            "python", "/probe/probe.py", "wait-dns-flow",
            str(dns_traffic["src_port"]), str(dns_traffic["dst_port"]), DNS_QNAME,
        ], timeout=120)
        dns_api = json.loads(dns_flow_out.stdout.strip().splitlines()[-1])
        dns_flow = dns_api["flow"]
        summary["checks"]["dns_flow_found"] = True
        summary["checks"]["dns_qname_correlated"] = dns_flow.get("dns_qname") == DNS_QNAME
        summary["checks"]["dns_direction_outbound"] = dns_flow.get("direction") == "outbound"
        summary["checks"]["dns_flow_closed"] = dns_flow.get("flow_state") == "closed"
        summary["checks"]["dns_sensor_conntrack"] = dns_flow.get("flow_sensor") == "conntrack"
        dns_owner = dns_flow.get("owner_process")
        summary["checks"]["dns_owner_process_resolved"] = isinstance(dns_owner, str) and dns_owner.strip() != ""
        summary["dns_flow"] = dns_flow
        summary["dns_traffic"] = dns_traffic

        # Persisted record and schema columns directly from Postgres.
        src_port = int(traffic_result["src_port"])
        dst_port = int(traffic_result["dst_port"])
        db_sql = (
            "SELECT json_build_object("
            "'id',id,'agent_id',agent_id::text,'exporter',exporter,'flow_id',flow_id,"
            "'timestamp',timestamp,'src_ip',src_ip,'src_port',src_port,"
            "'dst_ip',dst_ip,'dst_port',dst_port,'flow_proto',flow_proto,"
            "'direction',direction,'flow_state',flow_state,'flow_bytes',flow_bytes,"
            "'flow_packets',flow_packets,'owner_process',owner_process,"
            "'dns_qname',dns_qname,'flow_sensor',flow_sensor,"
            "'flow_truncated',flow_truncated)::text "
            f"FROM flow_records WHERE src_port={src_port} AND dst_port={dst_port} "
            "ORDER BY timestamp DESC LIMIT 1"
        )
        db_out = compose([
            "exec", "-T", "postgres", "sh", "-c",
            f'PGPASSWORD="$POSTGRES_PASSWORD" psql -U postgres -d aegis -tAc "{db_sql}"',
        ])
        db_flow = json.loads(db_out.stdout.strip().splitlines()[-1])
        cols_out = compose([
            "exec", "-T", "postgres", "sh", "-c",
            'PGPASSWORD="$POSTGRES_PASSWORD" psql -U postgres -d aegis -tAc '
            '"SELECT string_agg(column_name, \',\' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_name=\'flow_records\'"',
        ])
        db_columns = [c for c in cols_out.stdout.strip().splitlines()[-1].split(",") if c]
        forbidden_cols = [c for c in db_columns if any(x in c.lower() for x in ("payload", "content", "raw", "tls", "body"))]
        summary["checks"]["db_persisted"] = bool(db_flow.get("id"))
        summary["checks"]["db_matches_api"] = (
            db_flow.get("flow_id") == flow.get("flow_id")
            and db_flow.get("flow_bytes") == flow.get("flow_bytes")
            and db_flow.get("flow_packets") == flow.get("flow_packets")
            and db_flow.get("flow_sensor") == "conntrack"
            and db_flow.get("flow_state") == "closed"
            and db_flow.get("agent_id") == flow.get("agent_id")
            and db_flow.get("owner_process") == flow.get("owner_process")
        )
        summary["checks"]["db_no_payload_columns"] = not forbidden_cols
        summary["db_columns"] = db_columns
        summary["db_flow"] = db_flow

        # Real browser UI, no route interception, through the frontend nginx proxy.
        # Capture E2E prerequisites run before the UI check so the browser can
        # verify both capture rows on the real Packet Capture page.
        def psql_exec(sql: str) -> str:
            proc = compose([
                "exec", "-T", "postgres", "sh", "-c",
                f'PGPASSWORD="$POSTGRES_PASSWORD" psql -U postgres -d aegis -tAc "{sql}"',
            ])
            return proc.stdout.strip()

        def capture_probe(probe_args: list[str], timeout: int = 90) -> dict:
            out = compose([
                "exec", "-T", "--user", "aegis", "aegis-brain",
                "python", "/probe/probe.py", *probe_args,
            ], timeout=timeout)
            return json.loads(out.stdout.strip().splitlines()[-1])

        def capture_audit(session_id: str) -> list[dict]:
            sql = (
                "SELECT COALESCE(json_agg(json_build_object("
                "'action',action,'username',username,'details',details) ORDER BY id), '[]'::json)::text "
                f"FROM audit_logs WHERE resource_id='{session_id}'"
            )
            raw = psql_exec(sql)
            return json.loads(raw.splitlines()[-1]) if raw else []

        def audit_source(rows: list[dict], action: str):
            for row in rows:
                if row.get("action") != action:
                    continue
                details = row.get("details")
                if isinstance(details, dict):
                    return details.get("source")
            return None

        # R5 live capture: real CAPTURE_START, local pcap upload and download.
        live_request = capture_probe(["capture-request", HOSTNAME, "live", "262144", "lo"])
        live_session = live_request["session"]
        live_traffic_script = r"""import json, socket, time
deadline = time.time() + 12.0
sent = 0
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
while time.time() < deadline:
    try:
        sock.sendto(b"aegis-live-capture", ("127.0.0.1", 45999))
        sent += 1
    except OSError:
        pass
    time.sleep(0.02)
sock.close()
print(json.dumps({"datagrams_sent": sent}, sort_keys=True))
"""
        live_traffic_out = compose([
            "exec", "-T", "aegis-agent", "python", "-",
        ], input_text=live_traffic_script, timeout=40)
        live_traffic = json.loads(live_traffic_out.stdout.strip().splitlines()[-1])
        live_wait = capture_probe(["capture-wait", live_session["id"], "completed"])
        live_done = live_wait["session"]
        live_download = capture_probe(["capture-download", live_session["id"]])
        live_audit = capture_audit(live_session["id"])
        live_actions = {row.get("action") for row in live_audit}
        summary["capture_live"] = {
            "request": live_session, "traffic": live_traffic,
            "completed": live_done, "download": live_download, "audit": live_audit,
        }
        summary["checks"]["capture_live_requested"] = (
            live_request.get("status") == 201
            and live_session.get("source") == "live"
            and live_session.get("state") == "requested"
        )
        summary["checks"]["capture_live_traffic"] = live_traffic.get("datagrams_sent", 0) > 0
        summary["checks"]["capture_live_completed"] = (
            live_done.get("state") == "completed"
            and live_done.get("file_bytes", 0) > 24
        )
        summary["checks"]["capture_live_download_valid"] = (
            live_download.get("status") == 200
            and live_download.get("magic") == "d4c3b2a1"
            and live_download.get("bytes") == live_done.get("file_bytes")
            and live_download.get("sha256") == live_done.get("file_sha256")
        )
        summary["checks"]["capture_live_audit"] = {
            "capture.request", "capture.upload", "capture.download",
        } <= live_actions

        # R5 ring upload on-demand: upload newest local ring segment to Brain,
        # verify download and that the local ring file is still present.
        ring_request = capture_probe(["capture-request", HOSTNAME, "ring", "4194304", "ring"])
        ring_session = ring_request["session"]
        ring_wait = capture_probe(["capture-wait", ring_session["id"], "completed"])
        ring_done = ring_wait["session"]
        ring_download = capture_probe(["capture-download", ring_session["id"]])
        ring_stop = capture_probe(["capture-stop", ring_session["id"]])
        ring_detail = str(ring_done.get("detail") or "")
        ring_uploaded_name = (
            ring_detail.split("uploaded as ", 1)[1].strip()
            if "uploaded as " in ring_detail else ""
        )
        ring_local_script = """import glob, json, os
base = "/state/capture/continuous"
files = sorted(glob.glob(base + "/ring-*.pcap"))
info = [{"name": os.path.basename(path), "size": os.path.getsize(path)} for path in files]
print(json.dumps({"names": [item["name"] for item in info], "count": len(info),
                  "total_bytes": sum(item["size"] for item in info)}, sort_keys=True))
"""
        ring_local_out = compose([
            "exec", "-T", "aegis-agent", "python", "-",
        ], input_text=ring_local_script, timeout=30)
        ring_local = json.loads(ring_local_out.stdout.strip().splitlines()[-1])
        ring_audit = capture_audit(ring_session["id"])
        ring_actions = {row.get("action") for row in ring_audit}
        try:
            ring_stop_detail = (ring_stop.get("body") or {}).get("detail", "")
        except AttributeError:
            ring_stop_detail = str(ring_stop.get("body"))
        summary["capture_ring"] = {
            "request": ring_session, "completed": ring_done, "download": ring_download,
            "stop": ring_stop, "local_files": ring_local, "audit": ring_audit,
        }
        summary["checks"]["capture_ring_requested"] = (
            ring_request.get("status") == 201
            and ring_session.get("source") == "ring"
            and ring_session.get("iface") == "ring"
            and ring_session.get("duration_s") == 0
            and ring_session.get("max_packets") == 0
            and ring_session.get("state") == "requested"
        )
        summary["checks"]["capture_ring_completed"] = (
            ring_done.get("state") == "completed"
            and ring_uploaded_name.startswith("ring-")
            and ring_uploaded_name.endswith(".pcap")
            and ring_done.get("file_bytes", 0) > 24
        )
        summary["checks"]["capture_ring_download_valid"] = (
            ring_download.get("status") == 200
            and ring_download.get("magic") == "d4c3b2a1"
            and ring_download.get("bytes") == ring_done.get("file_bytes")
            and ring_download.get("sha256") == ring_done.get("file_sha256")
            and ring_download.get("session_source") == "ring"
        )
        summary["checks"]["capture_ring_local_file_kept"] = (
            bool(ring_uploaded_name)
            and ring_uploaded_name in ring_local.get("names", [])
            and ring_local.get("count", 99) <= 3
            and ring_local.get("total_bytes", 0) <= 2 * 1024 * 1024
        )
        summary["checks"]["capture_ring_stop_refused"] = (
            ring_stop.get("status") == 409 and "cannot be stopped" in ring_stop_detail
        )
        summary["checks"]["capture_ring_audit"] = (
            {"capture.request", "capture.upload", "capture.download"} <= ring_actions
            and audit_source(ring_audit, "capture.request") == "ring"
            and audit_source(ring_audit, "capture.upload") == "ring"
            and audit_source(ring_audit, "capture.download") == "ring"
        )

        # Real browser UI, no route interception, through the frontend nginx proxy.
        ui_out = runtime / "ui_out"
        ui_out.mkdir(parents=True, exist_ok=True)
        node_modules = Path(os.environ.get("APN_PLAYWRIGHT_NODE_MODULES", ""))
        if not (node_modules / "playwright").exists():
            candidates = [
                ROOT / "frontend/node_modules",
                ROOT.parent / "aegis-ecosystem/frontend/node_modules",
            ]
            node_modules = next((p for p in candidates if (p / "playwright").exists()), candidates[0])
        if not (node_modules / "playwright").exists():
            raise HarnessError(
                "Playwright node_modules not found; set APN_PLAYWRIGHT_NODE_MODULES to a frontend/node_modules path"
            )
        browser_cmd = [
            "docker", "run", "--rm", "--name", ui_container,
            "--network", f"{project}_aegis-internal",
            "-e", "NODE_PATH=/pw/node_modules",
            "-e", "APN_BASE_URL=http://aegis-frontend:3000",
            "-e", "APN_SECRETS_FILE=/secrets.json",
            "-e", f"APN_HOSTNAME={HOSTNAME}",
            "-e", f"APN_SRC_PORT={src_port}",
            "-e", f"APN_DST_PORT={dst_port}",
            "-e", f"APN_DNS_QNAME={DNS_QNAME}",
            "-e", f"APN_LIVE_CAPTURE_ID={live_session['id']}",
            "-e", f"APN_RING_CAPTURE_ID={ring_session['id']}",
            "-e", "APN_UI_PNG=/out/ui-flows.png",
            "-e", "APN_UI_TEXT=/out/ui-flows.txt",
            "-e", "APN_UI_CAPTURE_PNG=/out/ui-capture.png",
            "-e", "APN_UI_PAGER_PNG=/out/ui-pager.png",
            "-e", "APN_UI_JSON=/out/ui-result.json",
            "-e", "APN_CHROMIUM_PATH=/usr/bin/chromium",
            "-v", f"{(node_modules).as_posix()}:/pw/node_modules:ro",
            "-v", f"{ui_out.as_posix()}:/out",
            "-v", f"{(runtime / 'flow_e2e_ui.cjs').as_posix()}:/ui-check.cjs:ro",
            "-v", f"{(runtime / 'probe-secrets.json').as_posix()}:/secrets.json:ro",
            "node:22", "sh", "-c",
            "apt-get update -qq >/dev/null 2>&1 && "
            "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends chromium fonts-liberation >/dev/null 2>&1 && "
            "node /ui-check.cjs",
        ]
        ui_proc = run(browser_cmd, timeout=240, check=False)
        (ui_out / "ui-run.out").write_text(ui_proc.stdout or "", encoding="utf-8")
        if ui_proc.returncode != 0:
            raise HarnessError(f"UI check failed ({ui_proc.returncode}): {(ui_proc.stdout or '')[-2000:]}")
        ui_result = json.loads((ui_out / "ui-result.json").read_text(encoding="utf-8"))
        summary["checks"]["ui_real_no_mock"] = bool(ui_result.get("passed"))
        summary["checks"]["ui_row_contains_flow"] = bool(ui_result.get("checks", {}).get("row_present"))
        summary["checks"]["ui_no_page_errors"] = bool(ui_result.get("checks", {}).get("no_page_errors"))
        summary["checks"]["ui_screenshot"] = bool(ui_result.get("checks", {}).get("screenshot"))
        summary["checks"]["ui_pager_visible"] = bool(ui_result.get("checks", {}).get("pager_visible"))
        summary["checks"]["ui_pagination_note"] = bool(ui_result.get("checks", {}).get("pagination_note"))
        summary["checks"]["ui_pager_summary"] = bool(ui_result.get("checks", {}).get("pager_summary"))
        summary["checks"]["ui_pager_screenshot"] = bool(ui_result.get("checks", {}).get("pager_screenshot"))
        summary["checks"]["ui_dns_qname_visible"] = bool(ui_result.get("checks", {}).get("dns_qname_visible"))
        summary["checks"]["ui_capture_page"] = bool(ui_result.get("checks", {}).get("capture_page"))
        summary["checks"]["ui_capture_live_row"] = bool(ui_result.get("checks", {}).get("capture_live_row"))
        summary["checks"]["ui_capture_ring_row"] = bool(ui_result.get("checks", {}).get("capture_ring_row"))
        summary["checks"]["ui_capture_ring_badge"] = bool(ui_result.get("checks", {}).get("capture_ring_badge"))
        summary["checks"]["ui_capture_ring_no_stop"] = bool(ui_result.get("checks", {}).get("capture_ring_no_stop"))
        summary["checks"]["ui_capture_download_buttons"] = (
            bool(ui_result.get("checks", {}).get("capture_live_download_button"))
            and bool(ui_result.get("checks", {}).get("capture_ring_download_button"))
        )
        summary["checks"]["ui_capture_screenshot"] = bool(ui_result.get("checks", {}).get("capture_screenshot"))
        summary["ui"] = ui_result

        # Fleet last-event pointer after the flow was accepted, plus the real
        # online/stale/offline buckets (DB edits are confined to disposable DB).
        after_flow_out = compose(["exec", "-T", "--user", "aegis", "aegis-brain", "python",
                                  "/probe/probe.py", "get-agent", HOSTNAME])
        agent_after_flow = json.loads(after_flow_out.stdout.strip().splitlines()[-1]).get("agent") or {}
        summary["agent"]["after_flow"] = agent_after_flow
        summary["checks"]["last_event_network_flow"] = agent_after_flow.get("last_event_type") == "NETWORK_FLOW"
        capture_caps = agent_after_flow.get("capabilities") or {}
        summary["checks"]["continuous_heartbeat_running"] = capture_caps.get("capture_continuous_state") == "running"
        summary["checks"]["continuous_heartbeat_packets"] = int(capture_caps.get("capture_continuous_packets") or 0) > 0
        summary["continuous_heartbeat"] = {
            key: capture_caps.get(key) for key in (
                "capture_continuous", "capture_continuous_state", "capture_continuous_reason",
                "capture_continuous_segments", "capture_continuous_bytes",
                "capture_continuous_packets", "capture_continuous_dropped",
            )
        }
        flow_source_caps = {
            key: capture_caps.get(key) for key in (
                "flow_sensor", "flow_source_health", "flow_source_reason",
                "flow_source_fallback", "flow_counters", "flow_source_dropped",
            )
        }
        summary["flow_source_capabilities"] = flow_source_caps
        summary["checks"]["flow_source_capability_ok"] = (
            flow_source_caps.get("flow_sensor") == "conntrack"
            and flow_source_caps.get("flow_source_health") == "ok"
            and flow_source_caps.get("flow_counters") == "conntrack_dump_refresh"
            and not flow_source_caps.get("flow_source_fallback")
        )

        def get_agent_now() -> dict:
            out = compose(["exec", "-T", "--user", "aegis", "aegis-brain", "python",
                           "/probe/probe.py", "get-agent", HOSTNAME])
            return json.loads(out.stdout.strip().splitlines()[-1]).get("agent") or {}

        dns_db_sql = (
            "SELECT json_build_object('dns_qname',dns_qname,'owner_process',owner_process,"
            "'direction',direction,'flow_state',flow_state,'flow_sensor',flow_sensor)::text "
            f"FROM flow_records WHERE src_port={int(dns_traffic['src_port'])} "
            f"AND dst_port={int(dns_traffic['dst_port'])} ORDER BY timestamp DESC LIMIT 1"
        )
        dns_db_out = psql_exec(dns_db_sql)
        dns_db_flow = json.loads(dns_db_out.splitlines()[-1]) if dns_db_out else {}
        summary["db_dns_flow"] = dns_db_flow
        summary["checks"]["db_dns_persisted"] = dns_db_flow.get("dns_qname") == DNS_QNAME
        summary["checks"]["db_dns_matches_api"] = (
            dns_db_flow.get("dns_qname") == dns_flow.get("dns_qname")
            and dns_db_flow.get("owner_process") == dns_flow.get("owner_process")
            and dns_db_flow.get("direction") == dns_flow.get("direction")
            and dns_db_flow.get("flow_sensor") == "conntrack"
        )

        # Close -> API visibility latency and jitter. A probe process polls the
        # real API every 100 ms and prints READY before traffic opens; each
        # sample records the agent-container close time and the first API read
        # that exposes the closed flow. Raw samples go to latency.json.
        quick_flow_script = r"""import json, os, socket, struct, threading, time
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
dst_port = int(os.environ["APN_LAT_PORT"])
srv.bind(("127.0.0.1", dst_port))
srv.listen(1)

def serve():
    try:
        conn, _ = srv.accept()
        with conn:
            conn.recv(64)
            conn.sendall(b"ok")
            time.sleep(0.2)
    except Exception:
        pass
    finally:
        srv.close()

thread = threading.Thread(target=serve, daemon=True)
thread.start()
client = socket.create_connection(("127.0.0.1", dst_port), timeout=5)
client.settimeout(5)
src_port = client.getsockname()[1]
client.sendall(b"x")
client.recv(16)
time.sleep(0.2)
client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
client.close()
closed_at_epoch = time.time()
thread.join(timeout=5)
print(json.dumps({"src_port": src_port, "dst_port": dst_port,
                  "closed_at_epoch": closed_at_epoch}, sort_keys=True))
"""
        latency_samples = []
        for sample_index in range(5):
            dst_port = 44100 + sample_index
            since_epoch = time.time()
            probe_args = [
                "exec", "-T", "--user", "aegis", "-e", f"APN_HOSTNAME={HOSTNAME}",
                "aegis-brain", "python", "/probe/probe.py", "watch-flow",
                HOSTNAME, f"{since_epoch:.6f}", str(dst_port),
            ]
            probe_cmd = [
                "docker", "compose", "--env-file", str(env_file), "-f", str(compose_file),
                "-p", project, *probe_args,
            ]
            watcher = subprocess.Popen(
                probe_cmd, cwd=str(runtime), stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
            )
            try:
                ready_line = watcher.stdout.readline()
                if '"ready": true' not in ready_line:
                    raise HarnessError(f"latency probe did not become ready: {ready_line.strip()}")
                quick_out = compose(
                    ["exec", "-T", "-e", f"APN_LAT_PORT={dst_port}", "aegis-agent", "python", "-"],
                    input_text=quick_flow_script, timeout=30,
                )
                quick_result = json.loads(quick_out.stdout.strip().splitlines()[-1])
                remaining = watcher.communicate(timeout=60)[0]
                if watcher.returncode != 0:
                    raise HarnessError(f"latency probe failed ({watcher.returncode}): {remaining[-1000:]}")
                final_lines = [line for line in (ready_line + remaining).splitlines() if line.strip()]
                observed = json.loads(final_lines[-1])
                seen_flow = observed.get("flow") or {}
                if (seen_flow.get("src_port") != quick_result["src_port"]
                        or seen_flow.get("dst_port") != quick_result["dst_port"]):
                    raise HarnessError(
                        f"latency probe saw a different flow: {seen_flow.get('src_port')}->"
                        f"{seen_flow.get('dst_port')} vs {quick_result}"
                    )
                latency_ms = max(0.0, (float(observed["detected_at_epoch"]) - float(quick_result["closed_at_epoch"])) * 1000.0)
                latency_samples.append({
                    "latency_ms": round(latency_ms, 3),
                    "closed_at_epoch": quick_result["closed_at_epoch"],
                    "detected_at_epoch": observed["detected_at_epoch"],
                    "flow_id": seen_flow.get("flow_id"),
                    "src_port": quick_result["src_port"],
                    "dst_port": quick_result["dst_port"],
                })
            finally:
                if watcher.poll() is None:
                    watcher.kill()
                    watcher.wait(timeout=10)
        lat_sorted = sorted(sample["latency_ms"] for sample in latency_samples)
        p95_index = min(len(lat_sorted) - 1, max(0, math.ceil(0.95 * len(lat_sorted)) - 1))
        latency_summary = {
            "metric": "flow close in agent container -> first GET /api/v1/flows visibility",
            "poll_interval_ms": 100,
            "sample_count": len(latency_samples),
            "min_ms": lat_sorted[0] if lat_sorted else None,
            "p50_ms": lat_sorted[len(lat_sorted) // 2] if lat_sorted else None,
            "p95_ms": lat_sorted[p95_index] if lat_sorted else None,
            "max_ms": lat_sorted[-1] if lat_sorted else None,
            "spread_ms": round(lat_sorted[-1] - lat_sorted[0], 3) if lat_sorted else None,
            "samples": latency_samples,
        }
        summary["latency"] = latency_summary
        summary["checks"]["latency_samples_collected"] = len(latency_samples) == 5
        summary["checks"]["latency_all_visible"] = len(latency_samples) == 5

        # Bounded continuous pcap ring lives only inside the agent container.
        # Verify the local forensic files are valid pcaps and respect caps.
        ring_inspect_script = """import glob, json, os
base = "/state/capture/continuous"
files = sorted(glob.glob(base + "/ring-*.pcap"))
info = []
for path in files:
    with open(path, "rb") as handle:
        head = handle.read(24)
    info.append({"name": os.path.basename(path), "size": os.path.getsize(path),
                 "magic": head[:4].hex()})
print(json.dumps({"dir": base, "count": len(info), "total_bytes": sum(item["size"] for item in info),
                  "files": info}, sort_keys=True))
"""
        ring_out = compose(["exec", "-T", "aegis-agent", "python", "-"], input_text=ring_inspect_script, timeout=30)
        ring_state = json.loads(ring_out.stdout.strip().splitlines()[-1])
        summary["continuous_capture_files"] = ring_state
        ring_files = ring_state.get("files") or []
        summary["checks"]["continuous_files_present"] = len(ring_files) >= 1
        summary["checks"]["continuous_files_bounded"] = (
            len(ring_files) <= 3 and ring_state.get("total_bytes", 0) <= 2 * 1024 * 1024
        )
        summary["checks"]["continuous_pcap_magic_valid"] = bool(ring_files) and all(
            item.get("magic") == "d4c3b2a1" and item.get("name", "").startswith("ring-")
            and item.get("name", "").endswith(".pcap")
            for item in ring_files
        )
        summary["checks"]["continuous_packets_captured"] = any(
            item.get("size", 0) > 24 for item in ring_files
        )

        # Stop the agent before aging last_seen; a live 2s heartbeat would
        # overwrite the test timestamps before the API read.
        compose(["stop", "aegis-agent"], timeout=60)
        status_transitions = {"online_initial": agent_initial.get("status")}
        for label, expr in (
            ("stale", "now() - interval '20 minutes'"),
            ("offline", "now() - interval '25 hours'"),
        ):
            psql_exec(f"UPDATE agents SET last_seen = {expr} WHERE hostname = '{HOSTNAME}'")
            status_transitions[label] = get_agent_now().get("status")
        psql_exec(f"UPDATE agents SET last_seen = now() WHERE hostname = '{HOSTNAME}'")
        status_transitions["online_restored"] = get_agent_now().get("status")
        summary["status_transitions"] = status_transitions
        summary["checks"]["status_stale_visible"] = status_transitions.get("stale") == "stale"
        summary["checks"]["status_offline_visible"] = status_transitions.get("offline") == "offline"
        summary["checks"]["status_online_restored"] = status_transitions.get("online_restored") == "online"

        # Capture logs before teardown, then verify no secret/payload leak.
        for service in ("aegis-agent", "aegis-brain", "aegis-frontend"):
            proc = compose(["logs", "--no-color", service], check=False, timeout=60)
            logs[service] = proc.stdout or ""

        token_file = runtime / "state" / "token.json"
        if token_file.exists():
            try:
                token_data = json.loads(token_file.read_text(encoding="utf-8"))
                token_value = token_data.get("token")
                if isinstance(token_value, str) and len(token_value) >= 16:
                    secret_values.append(token_value)
            except Exception:
                pass
        all_logs = "\n".join(logs.values())
        secret_leaks = [name for name, value in secrets_map.items() if value and value in all_logs]
        agent_payload_markers = [
            marker for marker in ("flow_bytes", "flow_packets", "dns_qname", "flow_id")
            if marker in logs.get("aegis-agent", "")
        ]
        sensitive_log_scan = {
            "secret_values_in_logs": secret_leaks,
            "agent_log_flow_payload_markers": agent_payload_markers,
            "agent_log_bytes": len(logs.get("aegis-agent", "")),
            "brain_log_bytes": len(logs.get("aegis-brain", "")),
        }
        summary["checks"]["no_secrets_in_logs"] = not secret_leaks
        summary["checks"]["agent_log_no_flow_payload"] = not agent_payload_markers
        summary["sensitive_log_scan"] = sensitive_log_scan
        if secret_leaks:
            raise HarnessError(f"secret values found in logs: {secret_leaks}")
        if agent_payload_markers:
            raise HarnessError(f"agent log contains flow payload markers: {agent_payload_markers}")

    except Exception as exc:  # noqa: BLE001 - captured in evidence
        failure = str(exc)
        print(f"FLOW_E2E_FAIL: {failure}", file=sys.stderr)
        if started:
            for service in ("aegis-agent", "aegis-brain", "aegis-frontend"):
                if service not in logs:
                    proc = compose(["logs", "--no-color", service], check=False, timeout=60)
                    logs[service] = proc.stdout or ""
    finally:
        # Stop the browser container if it survived an interruption.
        run(["docker", "rm", "-f", ui_container], check=False, timeout=30)
        if started:
            down = compose(["down", "-v", "--remove-orphans"], check=False, timeout=180)
            cleanup_info["compose_down_exit"] = down.returncode
            if down.returncode != 0:
                cleanup_info["compose_down_output"] = redact(down.stdout or "", secret_values)[-2000:]
        residual_containers = run(
            ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"],
            check=False,
        ).stdout.strip().split()
        residual_networks = run(
            ["docker", "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"],
            check=False,
        ).stdout.strip().split()
        residual_volumes = run(
            ["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"],
            check=False,
        ).stdout.strip().split()
        residual_ui = run(["docker", "ps", "-aq", "--filter", f"name=^{ui_container}$"], check=False).stdout.strip().split()
        cleanup_info.update({
            "residual_containers": residual_containers,
            "residual_networks": residual_networks,
            "residual_volumes": residual_volumes,
            "residual_ui_containers": residual_ui,
            "images_created": [],
            "ports_released": port_free(BRAIN_PORT) and port_free(FRONTEND_PORT),
        })
        summary["cleanup"] = cleanup_info

        # Save redacted evidence before deleting the runtime directory.
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
            summary["passed"] = failure is None and all(summary.get("checks", {}).values())
            summary["failure"] = failure
            summary["cleanup_ok"] = not (
                residual_containers or residual_networks or residual_volumes or residual_ui
            ) and cleanup_info.get("compose_down_exit", 0) == 0
            (output_dir / "summary.json").write_text(
                redact(json.dumps(summary, indent=2, sort_keys=True), secret_values), encoding="utf-8"
            )
            (output_dir / "runtime.txt").write_text("\n".join([
                f"checked_at_utc={summary['checked_at_utc']}",
                f"commit={summary.get('commit')}",
                f"branch={summary.get('branch')}",
                f"host_platform={summary['host'].get('platform')}",
                f"docker_server={summary['host'].get('docker_server')}",
                f"docker_kernel={summary['host'].get('docker_kernel')}",
                f"python={summary['host'].get('python')}",
                f"cpu_count={summary['host'].get('cpu_count')}",
                f"project={project}",
                f"brain_image={summary.get('images', {}).get('brain')}",
                f"frontend_image={summary.get('images', {}).get('frontend')}",
                f"agent_binary={summary.get('agent_binary')}",
                "command=python scripts/flow_e2e.py --output " + str(output_dir),
            ]) + "\n", encoding="utf-8")
            for service, content in logs.items():
                (output_dir / f"{service}.log").write_text(redact(content, secret_values), encoding="utf-8")
            if compose_file.exists():
                shutil.copy2(compose_file, output_dir / "compose.yml")
            if api_result:
                (output_dir / "flows-response.json").write_text(
                    redact(json.dumps(api_result, indent=2, sort_keys=True), secret_values), encoding="utf-8"
                )
            if summary.get("latency"):
                (output_dir / "latency.json").write_text(
                    redact(json.dumps(summary["latency"], indent=2, sort_keys=True), secret_values),
                    encoding="utf-8",
                )
            if agent_record:
                (output_dir / "agent-record.json").write_text(
                    redact(json.dumps({"api": agent_api if 'agent_api' in locals() else None, "db": agent_record}, indent=2, sort_keys=True), secret_values),
                    encoding="utf-8",
                )
            if db_flow:
                (output_dir / "db-flow-row.json").write_text(
                    redact(json.dumps(db_flow, indent=2, sort_keys=True), secret_values), encoding="utf-8"
                )
                (output_dir / "db-columns.txt").write_text("\n".join(db_columns) + "\n", encoding="utf-8")
            if ui_result:
                (output_dir / "ui-result.json").write_text(
                    redact(json.dumps(ui_result, indent=2, sort_keys=True), secret_values), encoding="utf-8"
                )
            if summary.get("capture_live") or summary.get("capture_ring"):
                (output_dir / "captures.json").write_text(
                    redact(json.dumps({
                        "live": summary.get("capture_live"),
                        "ring": summary.get("capture_ring"),
                    }, indent=2, sort_keys=True), secret_values), encoding="utf-8"
                )
            copy_if_exists(runtime / "ui_out/ui-flows.txt", output_dir / "ui-flows.txt")
            copy_if_exists(runtime / "ui_out/ui-flows.png", output_dir / "ui-flows.png")
            copy_if_exists(runtime / "ui_out/ui-capture.png", output_dir / "ui-capture.png")
            copy_if_exists(runtime / "ui_out/ui-pager.png", output_dir / "ui-pager.png")
            copy_if_exists(runtime / "ui_out/ui-run.out", output_dir / "ui-run.out")
        except Exception as exc:  # noqa: BLE001
            print(f"warning: could not write evidence: {exc}", file=sys.stderr)

        if args.keep_runtime:
            print(f"runtime kept at {runtime}", file=sys.stderr)
        else:
            shutil.rmtree(runtime, ignore_errors=True)

    ok = summary.get("passed") is True and summary.get("cleanup_ok") is True
    print(f"FLOW_E2E_{'PASS' if ok else 'FAIL'} output={output_dir}")
    if ok:
        print(json.dumps({
            "checks": summary.get("checks"),
            "flow": summary.get("api_flow"),
            "pagination": summary.get("api_pagination"),
            "cleanup_ok": summary.get("cleanup_ok"),
        }, sort_keys=True))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
