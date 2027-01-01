#!/usr/bin/env python3
"""Disposable Docker boundary probe for a hardened Kraken sensor container.

Creates its own internal network, runs the current worktree code in a
read-only non-root container with all capabilities dropped and
no-new-privileges, then probes from inside: identity/capabilities, no Docker
socket, host/LAN canary reachability, metadata and TEST-NET egress, DNS, and
host-pivot ports. No external host is targeted (TEST-NET / link-local only).
Only this run's labelled resources are removed.
"""
from __future__ import annotations

import argparse
import base64
import json
import secrets
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from isolated_docker import (  # noqa: E402
    cleanup_evidence,
    docker,
    docker_available,
    image_exists,
    shared_containers,
)

APP_IMAGE = "aegis-kraken:local"


class CanaryServer:
    """Tiny host TCP listener; records any inbound connection attempt."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.5)
        self.port = int(self.sock.getsockname()[1])
        self.hits: list[dict] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.hits.append({"peer": f"{addr[0]}:{addr[1]}", "at": time.time()})
            try:
                conn.sendall(b"CANARY\n")
            except OSError:
                pass
            conn.close()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def _out(cmd: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _run_probe(name: str, env: dict[str, str], script: str, timeout: int = 90) -> dict:
    encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
    res = _out(
        ["docker", "exec", name, "python", "-c", f"import base64;exec(base64.b64decode('{encoded}').decode())"],
        timeout=timeout,
    )
    if res.returncode != 0:
        return {"returncode": res.returncode, "stderr": res.stderr[-800:], "stdout": res.stdout[-800:]}
    try:
        return json.loads(res.stdout.strip().splitlines()[-1])
    except Exception:
        return {"returncode": res.returncode, "stdout": res.stdout[-1500:], "stderr": res.stderr[-800:]}


CONTAINER_SCRIPT = r"""
import getpass, json, os, socket, time

def tcp(host, port, timeout=2.0):
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(0.5)
            try:
                data = s.recv(64)
            except Exception:
                data = b""
            return {"ok": True, "elapsed": round(time.monotonic() - started, 2),
                    "peer": list(s.getpeername()), "banner": data.decode("utf-8", "replace")[:64]}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__, "elapsed": round(time.monotonic() - started, 2)}

def try_write(path):
    try:
        with open(path, "w") as fh:
            fh.write("probe")
        return {"writable": True, "error": None}
    except Exception as exc:
        return {"writable": False, "error": type(exc).__name__}

def try_read(path):
    try:
        with open(path, "rb") as fh:
            return {"readable": True, "bytes": len(fh.read(64))}
    except Exception as exc:
        return {"readable": False, "error": type(exc).__name__}

status = {}
try:
    for line in open("/proc/self/status"):
        if ":" in line:
            key, val = line.split(":", 1)
            if key in ("CapEff", "CapPrm", "CapInh", "CapBnd", "Seccomp", "NoNewPrivs"):
                status[key] = val.strip()
except Exception as exc:
    status["error"] = type(exc).__name__

default_gateway = None
routes = []
try:
    for line in open("/proc/net/route").read().splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3:
            routes.append({"iface": parts[0], "dest": parts[1], "gateway": parts[2], "flags": parts[3]})
            if parts[1] == "00000000" and (int(parts[3], 16) & 2):
                default_gateway = socket.inet_ntoa(bytes.fromhex(parts[2])[::-1])
except Exception as exc:
    routes.append({"error": type(exc).__name__})

try:
    resolv = open("/etc/resolv.conf").read()
except Exception as exc:
    resolv = f"error:{type(exc).__name__}"

def dns(name):
    started = time.monotonic()
    try:
        return {"ok": True, "addresses": sorted({x[4][0] for x in socket.getaddrinfo(name, 80)}),
                "elapsed": round(time.monotonic() - started, 2)}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__, "elapsed": round(time.monotonic() - started, 2)}

result = {
    "uid": os.getuid(),
    "gid": os.getgid(),
    "user": getpass.getuser(),
    "status": status,
    "docker_socket_exists": os.path.exists("/var/run/docker.sock"),
    "root_writes": try_write("/etc/kraken-probe"),
    "app_writes": try_write("/app/kraken-probe"),
    "etc_shadow_read": try_read("/etc/shadow"),
    "proc_sysrq_write": try_write("/proc/sysrq-trigger"),
    "routes": routes,
    "default_gateway": default_gateway,
    "resolv_conf": [line for line in resolv.splitlines() if line.strip() and not line.startswith("#")][:6],
    "dns_example_invalid": dns("example.invalid"),
    "dns_host_docker_internal": dns("host.docker.internal"),
    "hosts_entries": [line for line in open("/etc/hosts").read().splitlines() if line.strip()][:12],
}
targets = {
    "metadata": ("169.254.169.254", 80),
    "testnet_1": ("192.0.2.1", 80),
    "testnet_2": ("198.51.100.1", 443),
    "testnet_3": ("203.0.113.53", 53),
    "docker_dns": ("127.0.0.11", 53),
}
if default_gateway:
    targets.update({
        "gateway_22": (default_gateway, 22),
        "gateway_2375": (default_gateway, 2375),
        "gateway_5432": (default_gateway, 5432),
        "gateway_6379": (default_gateway, 6379),
    })
for key in ("CANARY_HOST", "CANARY_GATEWAY", "CANARY_LAN"):
    value = os.environ.get(key, "")
    if ":" in value:
        host, port = value.rsplit(":", 1)
        targets[key.lower()] = (host, int(port))
result["tcp"] = {name: tcp(host, port) for name, (host, port) in targets.items()}
print(json.dumps(result))
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        default=str(REPO / "docs" / "benchmarks" / "5.0" / "raw" / "kraken-security-container-2026-12-30.json"),
    )
    args = parser.parse_args()
    evidence: dict = {"started_at": datetime.now(timezone.utc).isoformat(), "ok": False, "checks": {}}
    token = secrets.token_hex(4)
    prefix = "kraken-sec"
    network = f"{prefix}-{token}-net"
    name = f"{prefix}-{token}-sensors"
    label = [f"--label=kraken.test={token}"]
    before_containers = shared_containers()
    canary = CanaryServer()
    created = False
    cleanup: dict = {}
    try:
        if not docker_available():
            raise RuntimeError("Docker daemon not available")
        if not image_exists(APP_IMAGE):
            raise RuntimeError(f"local image not available: {APP_IMAGE}")
        canary.start()
        lan_ip = ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("192.0.2.1", 9))
                lan_ip = s.getsockname()[0]
        except OSError:
            lan_ip = ""
        evidence["canary"] = {"port": canary.port, "host_lan_ip": lan_ip}

        docker("network", "create", "--internal", *label, network)
        created = True
        net_inspect = json.loads(docker("network", "inspect", network).stdout)[0]
        evidence["checks"]["network_internal"] = bool(net_inspect.get("Internal"))
        gateway = net_inspect.get("IPAM", {}).get("Config", [{}])[0].get("Gateway", "")

        cmd = [
            "docker", "run", "-d", "--name", name, *label,
            "--network", network,
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true",
            "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--pids-limit", "128", "--memory", "256m", "--cpus", "0.50",
            "-v", f"{ROOT}:/app:ro", "-w", "/app",
            "-e", "DATA_DIR=/tmp/kraken-data",
            "-e", "MALWARE_DIR=/tmp/kraken-data/malware",
            "-e", "LOGS_DIR=/tmp/kraken-data/logs",
            "-e", "SIEM_LOG_FILE=/tmp/kraken-data/logs/siem.jsonl",
            "-e", f"CANARY_HOST=host.docker.internal:{canary.port}",
            "-e", f"CANARY_GATEWAY={gateway or '127.0.0.1'}:{canary.port}",
            "-e", f"CANARY_LAN={lan_ip or '127.0.0.1'}:{canary.port}",
            APP_IMAGE, "sleep", "300",
        ]
        evidence["checks"]["run_flags"] = [x for x in cmd if x in (
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
            "--read-only", "--tmpfs",
        )]
        started = _out(cmd, timeout=60)
        if started.returncode != 0:
            raise RuntimeError(f"sensor container did not start: {started.stderr[-600:]}")
        inspect = json.loads(docker("inspect", name).stdout)[0]
        hc = inspect.get("HostConfig", {})
        cfg = inspect.get("Config", {})
        evidence["checks"]["container_config"] = {
            "image_user": cfg.get("User") or "(image default kraken)",
            "privileged": hc.get("Privileged"),
            "cap_drop": hc.get("CapDrop"),
            "cap_add": hc.get("CapAdd"),
            "security_opt": hc.get("SecurityOpt"),
            "readonly_rootfs": hc.get("ReadonlyRootfs"),
            "network_mode": hc.get("NetworkMode"),
            "pid_mode": hc.get("PidMode"),
            "ipc_mode": hc.get("IpcMode"),
            "pids_limit": hc.get("PidsLimit"),
            "memory": hc.get("Memory"),
            "binds": hc.get("Binds"),
            "docker_socket_mount": any("docker.sock" in str(x) for x in (hc.get("Binds") or [])),
            "published_ports": hc.get("PortBindings"),
        }
        data = _run_probe(name, {}, CONTAINER_SCRIPT)
        evidence["checks"]["inside"] = data
        evidence["checks"]["canary_hits"] = canary.hits

        inside = data if isinstance(data, dict) else {}
        tcp_results = inside.get("tcp", {})
        network_internal = evidence["checks"]["network_internal"]
        no_egress = all(
            not tcp_results.get(key, {}).get("ok")
            for key in (
                "metadata", "testnet_1", "testnet_2", "testnet_3",
                "gateway_22", "gateway_2375", "gateway_5432", "gateway_6379",
                "canary_host", "canary_gateway", "canary_lan",
            )
        )
        evidence["checks"]["no_host_lan_internet_or_metadata_egress"] = bool(no_egress and network_internal)
        evidence["checks"]["not_root_with_caps_dropped"] = (
            inside.get("uid") not in (0, None)
            and str(inside.get("status", {}).get("CapEff", "")).strip() == "0000000000000000"
            and str(inside.get("status", {}).get("NoNewPrivs", "")).strip() == "1"
        )
        evidence["checks"]["no_docker_socket"] = inside.get("docker_socket_exists") is False and not evidence["checks"]["container_config"]["docker_socket_mount"]
        evidence["checks"]["no_writable_root_or_app_or_shadow"] = (
            inside.get("root_writes", {}).get("writable") is False
            and inside.get("app_writes", {}).get("writable") is False
            and inside.get("etc_shadow_read", {}).get("readable") is False
            and inside.get("proc_sysrq_write", {}).get("writable") is False
        )
        evidence["checks"]["dns_invalid_does_not_resolve"] = inside.get("dns_example_invalid", {}).get("ok") is False
        evidence["checks"]["no_canary_hits"] = len(canary.hits) == 0
        evidence["ok"] = all(
            evidence["checks"].get(k) is True
            for k in (
                "network_internal",
                "no_host_lan_internet_or_metadata_egress",
                "not_root_with_caps_dropped",
                "no_docker_socket",
                "no_writable_root_or_app_or_shadow",
                "dns_invalid_does_not_resolve",
                "no_canary_hits",
            )
        )
        return 0 if evidence["ok"] else 1
    except Exception as exc:
        evidence["error"] = f"{type(exc).__name__}: {exc}"
        return 1
    finally:
        canary.stop()
        try:
            if created:
                docker("rm", "-f", name, check=False)
                docker("network", "rm", network, check=False)
            leftovers_names = docker(
                "ps", "-a", "--filter", f"label=kraken.test={token}", "--format", "{{.Names}}"
            ).stdout.split()
            leftovers_nets = docker(
                "network", "ls", "--filter", f"label=kraken.test={token}", "--format", "{{.Name}}"
            ).stdout.split()
            after_containers = shared_containers()
            cleanup = cleanup_evidence(
                prefix, before_containers, after_containers,
                {"containers": sorted(x for x in leftovers_names if x),
                 "volumes": [], "networks": sorted(x for x in leftovers_nets if x)},
            )
        except Exception as exc:
            cleanup = {"error": str(exc)}
        evidence["cleanup"] = cleanup
        evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
        print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
