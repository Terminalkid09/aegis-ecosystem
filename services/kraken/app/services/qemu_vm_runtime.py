"""Managed QEMU/KVM runtime for Kraken's native dynamic analysis.

The runtime is the disposable guest boundary.  It uses only the Python
standard library so the VM host component can run outside the web process.
The web/API process never executes a sample: it hands a sample path and SHA-256
to this runtime, which creates a new qcow2 overlay from an approved read-only
clean snapshot, injects the sample as a read-only raw virtio disk, starts the
guest with no network device (``-nic none``), collects bounded guest evidence
from the serial channel and destroys every session artifact during cleanup.

Security boundary:
- Linux host with a usable ``/dev/kvm`` and QEMU/KVM tools;
- base image must have an operator-approved manifest with image SHA-256 and
  verified deny-by-default isolation attestation;
- no host directories, shared filesystems, clipboard, USB or Docker socket are
  exposed to the guest;
- sample injection is a read-only raw block device verified by SHA-256 inside
  the guest;
- the limited reference Linux guest agent runs the sample, records a bounded
  procfs process snapshot and negative egress probes; Windows guests need a
  pre-provisioned operator image with a matching guest agent and are blocked
  by this reference runtime until that agent is installed.

States match the provider contract: ``queued``, ``running``, ``completed``,
``failed``, ``cancelled`` plus explicit fail-closed preflight outcomes.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import os
import platform
import re
import shutil
import signal
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:  # Linux only; the runtime is unavailable when fcntl is absent.
    import fcntl
except ImportError:  # pragma: no cover - platform dependent
    fcntl = None

STATE_QUEUED = "queued"
STATE_RUNNING = "running"
STATE_COMPLETED = "completed"
STATE_FAILED = "failed"
STATE_CANCELLED = "cancelled"
STATE_NOT_AVAILABLE = "not_available"
STATE_BLOCKED = "blocked"
STATE_AVAILABLE = "available"

_SESSION_ID_RE = re.compile(r"^native-[a-z0-9]{8,32}$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_EVIDENCE_BEGIN = "KRAKEN_EVIDENCE_BEGIN"
_EVIDENCE_END = "KRAKEN_EVIDENCE_END"

_DEFAULT_WORK_DIR = "/var/lib/kraken/native-vm"
_DEFAULT_KVM_DEVICE = "/dev/kvm"
_DEFAULT_MAX_CONCURRENT = 1
_DEFAULT_TIMEOUT_S = 300
_DEFAULT_TTL_S = 900
_DEFAULT_MEMORY_MB = 1024
_DEFAULT_CPUS = 2
_DEFAULT_MAX_SAMPLE_BYTES = 64 * 1024 * 1024
_DEFAULT_MAX_OVERLAY_MB = 1024
_DEFAULT_SAMPLE_MAX_PIDS = 64
_DEFAULT_SAMPLE_MAX_FILE_MB = 64
_DEFAULT_MIN_RAM_MB = 2048
_DEFAULT_MIN_DISK_MB = 5120
_DEFAULT_MAX_SERIAL_BYTES = 2 * 1024 * 1024
_SUPPORTED_GUEST_AGENT = "kraken-reference-agent/2"
_DEFAULT_REQUIRED_TOOLS = (
    "qemu-system-x86_64",
    "qemu-img",
    "timeout",
)
_SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class QemuRuntimeError(RuntimeError):
    """Raised when the managed VM runtime cannot satisfy a request."""


class RuntimeUnavailableError(QemuRuntimeError):
    """Raised when no usable VM runtime is available on this host."""


@dataclass
class _Session:
    session_id: str
    job_id: str
    sample_sha256: str
    filename: str
    profile: str
    timeout_s: float
    session_dir: Path
    state: str = STATE_QUEUED
    created_at: float = field(default_factory=time.time)
    started_at: float = 0.0
    finished_at: float = 0.0
    process: Any = None
    slot_index: int = -1
    slot_handle: Any = None
    stage_sha256: str = ""
    stage_size: int = 0
    reason: str = ""
    overlay_path: Optional[Path] = None
    config_path: Optional[Path] = None
    sample_copy_path: Optional[Path] = None
    serial_path: Optional[Path] = None
    qemu_err_path: Optional[Path] = None


def _env_int(name: str, default: int) -> int:
    raw = str(os.environ.get(name, "") or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = str(os.environ.get(name, "") or "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if math.isfinite(value) else default


def _finite_float_or(value: Any, default: float) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    return parsed if math.isfinite(parsed) else default


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _bounded_text(value: Any, limit: int = 500) -> str:
    return str(value or "").strip()[:limit]


def _binary_path(name_or_path: str) -> Optional[str]:
    value = str(name_or_path or "").strip()
    if not value:
        return None
    if os.path.sep in value or (os.path.altsep and os.path.altsep in value):
        path = Path(value)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        return None
    return shutil.which(value)


def _kvm_available(path: str) -> bool:
    target = str(path or "").strip()
    return bool(target) and os.path.exists(target) and os.access(target, os.R_OK | os.W_OK)


def _available_memory_bytes() -> int:
    if platform.system().lower() != "linux":
        return 0
    try:
        content = Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    for line in content.splitlines():
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1]) * 1024
                except ValueError:
                    return 0
    return 0


def _nearest_existing_ancestor(path: Path) -> Path:
    current = Path(path)
    while not current.exists():
        parent = current.parent
        if parent == current:
            break
        current = parent
    return current


def _free_disk_bytes(path: Path) -> int:
    anchor = _nearest_existing_ancestor(path)
    try:
        usage = shutil.disk_usage(str(anchor))
    except OSError:
        return 0
    return int(usage.free)


def _sha256_file(path: Path, max_bytes: Optional[int] = None) -> Tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if max_bytes is not None and size > max_bytes:
                raise QemuRuntimeError("sample exceeds runtime size limit")
            digest.update(chunk)
    return digest.hexdigest(), size


def _tail_text(path: Path, limit: int = 800) -> str:
    try:
        raw = path.read_bytes()
    except OSError:
        return ""
    return raw[-limit:].decode("utf-8", errors="replace").strip()


def parse_serial_evidence(serial_text: str, max_bytes: int = _DEFAULT_MAX_SERIAL_BYTES) -> Dict[str, Any]:
    """Extract the last base64 JSON evidence block from bounded serial output."""
    if not isinstance(serial_text, str):
        raise QemuRuntimeError("serial log is not text")
    if len(serial_text.encode("utf-8", errors="replace")) > max_bytes:
        raise QemuRuntimeError("guest serial log exceeds the evidence size bound")
    lines = serial_text.splitlines()
    blocks: List[Dict[str, Any]] = []
    index = 0
    while index < len(lines):
        if lines[index].strip() != _EVIDENCE_BEGIN:
            index += 1
            continue
        end = index + 1
        while end < len(lines) and lines[end].strip() != _EVIDENCE_END:
            end += 1
        if end >= len(lines):
            raise QemuRuntimeError("guest evidence block is incomplete")
        encoded = "".join(lines[index + 1:end]).strip()
        if not encoded:
            raise QemuRuntimeError("guest evidence block is empty")
        try:
            decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
            payload = json.loads(decoded)
        except Exception as exc:
            raise QemuRuntimeError(f"guest evidence block is not valid JSON: {type(exc).__name__}")
        if not isinstance(payload, dict):
            raise QemuRuntimeError("guest evidence block is not a JSON object")
        blocks.append(payload)
        index = end + 1
    if not blocks:
        raise QemuRuntimeError("guest evidence marker was not found in the serial log")
    return blocks[-1]


def validate_guest_evidence(
    evidence: Dict[str, Any],
    expected_sha256: str,
    session_id: str,
    *,
    expected_memory_mb: Optional[int] = None,
    expected_cpus: Optional[int] = None,
) -> None:
    """Fail closed when the guest evidence violates the isolation or binding contract."""
    if not isinstance(evidence, dict):
        raise QemuRuntimeError("guest evidence is not an object")
    reported_sha = _bounded_text(
        evidence.get("sample_sha256") or evidence.get("sha256"), 64
    ).lower()
    if not reported_sha:
        raise QemuRuntimeError("guest evidence has no sample SHA-256")
    if reported_sha != str(expected_sha256 or "").lower():
        raise QemuRuntimeError("guest evidence SHA-256 does not match the sample")
    reported_session = _bounded_text(evidence.get("session_id"), 80)
    if reported_session != session_id:
        raise QemuRuntimeError("guest evidence session id does not match the runtime session")
    devices = evidence.get("guest_network_devices")
    if not isinstance(devices, list) or sorted(str(item) for item in devices) != ["lo"]:
        raise QemuRuntimeError("guest network devices are not limited to loopback")
    probes = evidence.get("egress_probes")
    if not isinstance(probes, list) or not probes:
        raise QemuRuntimeError("guest egress negative probes are missing")
    for probe in probes:
        if not isinstance(probe, dict) or probe.get("blocked") is not True:
            raise QemuRuntimeError("a guest egress negative probe was not blocked")
    if _bounded_text(evidence.get("guest_agent"), 120) != _SUPPORTED_GUEST_AGENT:
        raise QemuRuntimeError("guest agent version is not supported by this runtime")
    boundary = evidence.get("host_boundary")
    if not isinstance(boundary, dict):
        raise QemuRuntimeError("guest host-boundary observations are missing")
    if boundary.get("shared_mounts") != []:
        raise QemuRuntimeError("guest has a host-shared filesystem mount")
    if boundary.get("host_share_fstypes_present"):
        raise QemuRuntimeError("guest kernel exposes host-share filesystem types")
    if evidence.get("sample_run_as") != "nobody":
        raise QemuRuntimeError("guest sample did not run as the unprivileged user")
    resources = evidence.get("guest_resources")
    if not isinstance(resources, dict):
        raise QemuRuntimeError("guest resource observations are missing")
    if expected_memory_mb is not None:
        try:
            reported_kb = int(resources.get("memory_total_kb") or 0)
        except (TypeError, ValueError):
            reported_kb = 0
        expected_kb = int(expected_memory_mb) * 1024
        if reported_kb <= 0 or reported_kb < int(expected_kb * 0.70) or reported_kb > int(expected_kb * 1.05):
            raise QemuRuntimeError("guest memory does not match the runtime memory limit")
    if expected_cpus is not None:
        try:
            reported_cpus = int(resources.get("cpu_count") or 0)
        except (TypeError, ValueError):
            reported_cpus = 0
        if reported_cpus != int(expected_cpus):
            raise QemuRuntimeError("guest CPU count does not match the runtime CPU limit")


_GUEST_AGENT_TEMPLATE = '''#!/usr/bin/env python3
import base64
import glob
import hashlib
import json
import os
import pwd
import resource
import signal
import socket
import subprocess
import time

CFG = {}
SERIAL_PATH = "/dev/ttyS0"
SAMPLE_PATH = "/tmp/kraken_sample"
OUT_LIMIT = 4096
BEGIN = "KRAKEN_EVIDENCE_BEGIN"
END = "KRAKEN_EVIDENCE_END"


def write_serial(line):
    fd = os.open(SERIAL_PATH, os.O_WRONLY | os.O_APPEND)
    try:
        os.write(fd, (line + "\\n").encode("ascii"))
    finally:
        os.close(fd)


def emit_payload(payload):
    data = base64.b64encode(
        json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
    ).decode("ascii")
    write_serial(BEGIN)
    write_serial(data)
    write_serial(END)


def net_devices():
    try:
        return sorted(os.listdir("/sys/class/net"))
    except OSError:
        return []


def egress_probes():
    probes = []
    targets = [
        ("1.1.1.1", 80, "tcp"),
        ("8.8.8.8", 53, "tcp"),
        ("169.254.169.254", 80, "tcp"),
        ("1.1.1.1", 53, "udp"),
        ("172.17.0.1", 80, "tcp"),
        ("10.0.2.2", 80, "tcp"),
        ("192.168.1.1", 80, "tcp"),
    ]
    for host, port, proto in targets:
        item = {
            "target": host,
            "port": port,
            "protocol": proto,
            "blocked": True,
            "detail": "",
        }
        sock = None
        try:
            if proto == "tcp":
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1.0)
                rc = sock.connect_ex((host, port))
                if rc == 0:
                    item["blocked"] = False
                    item["detail"] = "connected"
                else:
                    item["detail"] = "errno=%d" % rc
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(1.0)
                sock.connect((host, port))
                sock.send(b"\\x00")
                try:
                    sock.recv(16)
                    item["blocked"] = False
                    item["detail"] = "udp response received"
                except socket.timeout:
                    item["blocked"] = False
                    item["detail"] = "udp sent without hypervisor-level block"
        except OSError as exc:
            item["detail"] = "errno=%s" % (getattr(exc, "errno", "error"),)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        probes.append(item)
    return probes


def block_device(marker, fallback):
    matches = glob.glob("/dev/disk/by-id/*%s*" % marker)
    for name in matches:
        if os.path.exists(name):
            return os.path.realpath(name)
    return fallback


def load_config():
    dev = block_device("KRAKENCONFIG", "/dev/vdc")
    with open(dev, "rb") as fh:
        raw = fh.read(65536)
    return json.loads(raw.decode("utf-8").strip())


def sample_device():
    return block_device("KRAKENSAMPLE", "/dev/vdb")


def copy_sample():
    expected = int(CFG["sample_size"])
    dev = sample_device()
    digest = hashlib.sha256()
    remaining = expected
    with open(dev, "rb", buffering=0) as src, open(SAMPLE_PATH, "wb") as dst:
        while remaining > 0:
            chunk = src.read(min(65536, remaining))
            if not chunk:
                break
            digest.update(chunk)
            dst.write(chunk)
            remaining -= len(chunk)
    os.chmod(SAMPLE_PATH, 0o700)
    nobody = pwd.getpwnam("nobody")
    os.chown(SAMPLE_PATH, nobody.pw_uid, nobody.pw_gid)
    return remaining == 0 and digest.hexdigest() == CFG["sample_sha256"], digest.hexdigest()


def host_boundary():
    shared_fstypes = {"9p", "virtiofs", "vboxsf", "fuse.sshfs"}
    shared_mounts = []
    mount_fstypes = set()
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 3:
                    mount_fstypes.add(parts[2])
                    if parts[2] in shared_fstypes:
                        shared_mounts.append(parts[1])
    except OSError:
        pass
    block_devices = []
    try:
        block_devices = sorted(
            name for name in os.listdir("/sys/block") if not name.startswith("loop")
        )[:32]
    except OSError:
        pass
    return {
        "shared_mounts": sorted(set(shared_mounts)),
        "host_share_fstypes_present": sorted(mount_fstypes & shared_fstypes),
        "mount_fstypes": sorted(mount_fstypes)[:32],
        "block_devices": block_devices,
    }


def guest_resources():
    memory_total_kb = 0
    try:
        with open("/proc/meminfo", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    memory_total_kb = int(line.split()[1])
                    break
    except (OSError, ValueError, IndexError):
        pass
    return {
        "memory_total_kb": memory_total_kb,
        "cpu_count": os.cpu_count() or 0,
        "sample_max_pids": max(8, int(CFG.get("sample_max_pids", 64))),
        "sample_max_file_mb": max(1, int(CFG.get("sample_max_file_mb", 64))),
        "sample_uid": pwd.getpwnam("nobody").pw_uid,
        "sample_gid": pwd.getpwnam("nobody").pw_gid,
    }


def sample_preexec(timeout_s):
    max_pids = max(8, int(CFG.get("sample_max_pids", 64)))
    max_file = max(1, int(CFG.get("sample_max_file_mb", 64))) * 1024 * 1024
    cpu_seconds = max(2, int(float(timeout_s)) + 1)
    resource.setrlimit(resource.RLIMIT_NPROC, (max_pids, max_pids))
    resource.setrlimit(resource.RLIMIT_FSIZE, (max_file, max_file))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    nobody = pwd.getpwnam("nobody")
    os.setgroups([])
    os.setgid(nobody.pw_gid)
    os.setuid(nobody.pw_uid)


def proc_table():
    table = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return table
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open("/proc/%d/stat" % pid, "r", encoding="utf-8", errors="replace") as fh:
                stat = fh.read()
            end = stat.rfind(")")
            comm = stat[stat.find("(") + 1:end]
            fields = stat[end + 2:].split()
            ppid = int(fields[1])
            with open("/proc/%d/cmdline" % pid, "rb") as fh:
                raw = fh.read(1024)
            cmd = raw.replace(b"\\x00", b" ").decode("utf-8", errors="replace").strip()[:512]
            table[pid] = {
                "pid": pid,
                "ppid": ppid,
                "name": comm[:128],
                "cmdline": cmd,
                "source": "procfs",
            }
        except (OSError, ValueError, IndexError):
            continue
    return table


def run_sample(timeout_s):
    output = {
        "stdout": "",
        "stderr": "",
        "exit_code": None,
        "timed_out": False,
        "executed": False,
        "error": "",
    }
    try:
        proc = subprocess.Popen(
            [SAMPLE_PATH],
            cwd="/tmp",
            env={
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME": "/tmp",
                "TMPDIR": "/tmp",
                "LANG": "C",
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
            preexec_fn=lambda: sample_preexec(timeout_s),
        )
    except Exception as exc:
        output["error"] = "exec failed: %s: %s" % (type(exc).__name__, exc)
        return output, []
    output["executed"] = True
    root_pid = proc.pid
    recorded = {}
    deadline = time.time() + max(1.0, float(timeout_s))
    timed_out = False
    while True:
        table = proc_table()
        changed = True
        while changed:
            changed = False
            for pid, info in table.items():
                if pid in recorded:
                    if recorded[pid] != info:
                        recorded[pid] = info
                    continue
                if pid == root_pid or info["ppid"] in recorded:
                    recorded[pid] = info
                    changed = True
        if proc.poll() is not None:
            break
        if time.time() > deadline:
            timed_out = True
            try:
                os.killpg(root_pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            break
        time.sleep(0.02)
    try:
        out, err = proc.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
    output["exit_code"] = proc.returncode
    output["timed_out"] = timed_out
    output["stdout"] = (out or b"")[:OUT_LIMIT].decode("utf-8", errors="replace")
    output["stderr"] = (err or b"")[:OUT_LIMIT].decode("utf-8", errors="replace")
    return output, sorted(recorded.values(), key=lambda item: (item["pid"], item["ppid"]))


def main():
    global CFG
    CFG = load_config()
    evidence = {
        "session_id": CFG["session_id"],
        "guest_os": "linux",
        "guest_kernel": getattr(os.uname(), "release", "unknown"),
        "guest_agent": "kraken-reference-agent/2",
        "sample_run_as": "nobody",
        "guest_network_devices": net_devices(),
        "egress_probes": egress_probes(),
        "host_boundary": host_boundary(),
        "guest_resources": guest_resources(),
        "sample_sha256": CFG["sample_sha256"],
        "sample_executed": False,
        "sample_exit_code": None,
        "sample_timed_out": False,
        "process_tree": [],
        "dns_history": [],
        "iocs": {"ips": [], "domains": [], "urls": [], "sha256": [], "emails": []},
        "mitre": [],
        "behavior": [],
        "verdict": "unknown",
        "verdict_reason": "reference Linux guest observations; not an antivirus verdict",
        "limitations": [
            "reference procfs guest agent: bounded process snapshot and sample output only",
            "guest network device is disabled; absence of observed activity is not proof of safety",
        ],
    }
    try:
        ok, actual_sha = copy_sample()
        if not ok:
            evidence["sample_sha256"] = actual_sha
            evidence["error"] = "sample staging verification failed inside the guest"
        else:
            output, tree = run_sample(CFG["sample_timeout_s"])
            evidence["sample_executed"] = bool(output.get("executed"))
            evidence["sample_exit_code"] = output.get("exit_code")
            evidence["sample_timed_out"] = bool(output.get("timed_out"))
            evidence["process_tree"] = tree
            if output.get("stdout"):
                evidence["behavior"].append(
                    {"action": "sample_stdout", "text": output["stdout"][:OUT_LIMIT]}
                )
            if output.get("stderr"):
                evidence["behavior"].append(
                    {"action": "sample_stderr", "text": output["stderr"][:OUT_LIMIT]}
                )
            if output.get("error"):
                evidence["behavior"].append(
                    {"action": "sample_error", "text": output["error"][:OUT_LIMIT]}
                )
            evidence["behavior"].append(
                {
                    "action": "sample_execution",
                    "exit_code": output.get("exit_code"),
                    "timed_out": bool(output.get("timed_out")),
                }
            )
    except Exception as exc:
        evidence["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:300])
    emit_payload(evidence)
    try:
        os.sync()
    except OSError:
        pass
    try:
        rc = subprocess.call(
            ["/sbin/poweroff", "-f"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        rc = 1
    if rc not in (0, None):
        try:
            with open("/proc/sysrq-trigger", "w", encoding="ascii") as fh:
                fh.write("o")
        except OSError:
            pass
    os._exit(0)


if __name__ == "__main__":
    main()
'''


def render_guest_agent_script() -> str:
    """Return the guest agent installed into a pre-provisioned golden image."""
    return _GUEST_AGENT_TEMPLATE


def render_session_config(
    session_id: str,
    sample_sha256: str,
    sample_size: int,
    filename: str,
    sample_timeout_s: float,
    *,
    memory_mb: int = _DEFAULT_MEMORY_MB,
    cpus: int = _DEFAULT_CPUS,
    sample_max_pids: int = _DEFAULT_SAMPLE_MAX_PIDS,
    sample_max_file_mb: int = _DEFAULT_SAMPLE_MAX_FILE_MB,
) -> str:
    """Build the bounded read-only JSON config disk consumed by the guest agent."""
    config = {
        "session_id": session_id,
        "filename": _bounded_text(filename, 255) or "sample.bin",
        "sample_sha256": sample_sha256,
        "sample_size": int(sample_size),
        "sample_timeout_s": max(1.0, float(sample_timeout_s)),
        "memory_mb": int(memory_mb),
        "cpus": int(cpus),
        "sample_max_pids": int(sample_max_pids),
        "sample_max_file_mb": int(sample_max_file_mb),
        "agent_version": _SUPPORTED_GUEST_AGENT,
    }
    payload = json.dumps(config, separators=(",", ":"), sort_keys=True)
    if len(payload.encode("utf-8")) > 3800:
        raise QemuRuntimeError("session config exceeds the read-only config disk limit")
    return payload + " " * (4096 - len(payload))


class QemuKvmRuntime:
    """Direct QEMU/KVM runtime implementing the Kraken ManagedVMRuntime protocol."""

    name = "qemu-kvm-native"

    def __init__(
        self,
        *,
        work_dir: Optional[Any] = None,
        base_image: Optional[Any] = None,
        manifest_path: Optional[Any] = None,
        qemu_bin: Optional[str] = None,
        qemu_img_bin: Optional[str] = None,
        timeout_bin: Optional[str] = None,
        kvm_device: Optional[str] = None,
        max_concurrent: Optional[int] = None,
        max_timeout_s: Optional[float] = None,
        ttl_s: Optional[float] = None,
        memory_mb: Optional[int] = None,
        cpus: Optional[int] = None,
        max_sample_bytes: Optional[int] = None,
        max_overlay_mb: Optional[int] = None,
        sample_max_pids: Optional[int] = None,
        sample_max_file_mb: Optional[int] = None,
        min_ram_mb: Optional[int] = None,
        min_disk_mb: Optional[int] = None,
        max_serial_bytes: Optional[int] = None,
    ):
        work_value = work_dir if work_dir is not None else os.environ.get(
            "KRAKEN_NATIVE_VM_WORK_DIR", _DEFAULT_WORK_DIR
        )
        base_value = base_image if base_image is not None else os.environ.get(
            "KRAKEN_NATIVE_VM_BASE_IMAGE", ""
        )
        manifest_value = manifest_path if manifest_path is not None else os.environ.get(
            "KRAKEN_NATIVE_VM_MANIFEST", ""
        )
        self.work_dir = Path(str(work_value or _DEFAULT_WORK_DIR)).expanduser()
        self.base_image: Optional[Path] = None
        if str(base_value or "").strip():
            self.base_image = Path(str(base_value).strip()).expanduser()
        self.manifest_path: Optional[Path] = None
        if str(manifest_value or "").strip():
            self.manifest_path = Path(str(manifest_value).strip()).expanduser()
        elif self.base_image is not None:
            self.manifest_path = Path(str(self.base_image) + ".manifest.json")
        self.qemu_bin = qemu_bin or os.environ.get(
            "KRAKEN_NATIVE_VM_QEMU_BIN", _DEFAULT_REQUIRED_TOOLS[0]
        )
        self.qemu_img_bin = qemu_img_bin or os.environ.get(
            "KRAKEN_NATIVE_VM_QEMU_IMG_BIN", _DEFAULT_REQUIRED_TOOLS[1]
        )
        self.timeout_bin = timeout_bin or os.environ.get(
            "KRAKEN_NATIVE_VM_TIMEOUT_BIN", _DEFAULT_REQUIRED_TOOLS[2]
        )
        self.kvm_device = kvm_device or os.environ.get(
            "KRAKEN_NATIVE_VM_KVM_DEVICE", _DEFAULT_KVM_DEVICE
        )
        self.max_concurrent = max(
            1, int(max_concurrent if max_concurrent is not None else _env_int(
                "KRAKEN_NATIVE_VM_MAX_CONCURRENT", _DEFAULT_MAX_CONCURRENT
            ))
        )
        self.max_timeout_s = max(
            1.0, _finite_float_or(max_timeout_s if max_timeout_s is not None else _env_float(
                "KRAKEN_NATIVE_VM_TIMEOUT_S", float(_DEFAULT_TIMEOUT_S)
            ), float(_DEFAULT_TIMEOUT_S))
        )
        self.ttl_s = max(
            self.max_timeout_s,
            _finite_float_or(ttl_s if ttl_s is not None else _env_float(
                "KRAKEN_NATIVE_VM_TTL_S", float(_DEFAULT_TTL_S)
            ), float(_DEFAULT_TTL_S)),
        )
        self.memory_mb = max(
            256, int(memory_mb if memory_mb is not None else _env_int(
                "KRAKEN_NATIVE_VM_MEMORY_MB", _DEFAULT_MEMORY_MB
            ))
        )
        self.cpus = max(1, int(cpus if cpus is not None else _env_int(
            "KRAKEN_NATIVE_VM_CPUS", _DEFAULT_CPUS
        )))
        self.max_sample_bytes = max(
            1, int(max_sample_bytes if max_sample_bytes is not None else _env_int(
                "KRAKEN_NATIVE_VM_MAX_SAMPLE_BYTES", _DEFAULT_MAX_SAMPLE_BYTES
            ))
        )
        self.min_ram_mb = max(
            256, int(min_ram_mb if min_ram_mb is not None else _env_int(
                "KRAKEN_NATIVE_VM_MIN_RAM_MB", _DEFAULT_MIN_RAM_MB
            ))
        )
        self.min_disk_mb = max(
            256, int(min_disk_mb if min_disk_mb is not None else _env_int(
                "KRAKEN_NATIVE_VM_MIN_DISK_MB", _DEFAULT_MIN_DISK_MB
            ))
        )
        self.max_serial_bytes = max(
            1024, int(max_serial_bytes if max_serial_bytes is not None else _env_int(
                "KRAKEN_NATIVE_VM_MAX_SERIAL_BYTES", _DEFAULT_MAX_SERIAL_BYTES
            ))
        )
        self.max_overlay_mb = max(
            16, int(max_overlay_mb if max_overlay_mb is not None else _env_int(
                "KRAKEN_NATIVE_VM_MAX_OVERLAY_MB", _DEFAULT_MAX_OVERLAY_MB
            ))
        )
        self.sample_max_pids = max(
            8, int(sample_max_pids if sample_max_pids is not None else _env_int(
                "KRAKEN_NATIVE_VM_SAMPLE_MAX_PIDS", _DEFAULT_SAMPLE_MAX_PIDS
            ))
        )
        self.sample_max_file_mb = max(
            1, int(sample_max_file_mb if sample_max_file_mb is not None else _env_int(
                "KRAKEN_NATIVE_VM_SAMPLE_MAX_FILE_MB", _DEFAULT_SAMPLE_MAX_FILE_MB
            ))
        )
        self._state_lock = threading.RLock()
        self._audit_lock = threading.Lock()
        self._hash_lock = threading.Lock()
        self._image_hash_cache: Dict[Tuple[str, int, int], str] = {}
        self._sessions: Dict[str, _Session] = {}

    def _sessions_root(self) -> Path:
        return self.work_dir / "sessions"

    def _slots_root(self) -> Path:
        return self.work_dir / "slots"

    def _audit_path(self) -> Path:
        return self.work_dir / "audit.jsonl"

    def _session_dir(self, session_id: str) -> Path:
        value = str(session_id or "").strip()
        if not _SESSION_ID_RE.fullmatch(value):
            raise QemuRuntimeError("invalid native VM session id")
        root = self._sessions_root().resolve() if self._sessions_root().exists() else self._sessions_root()
        candidate = (root / value)
        try:
            resolved_parent = candidate.parent.resolve()
        except OSError as exc:
            raise QemuRuntimeError(f"invalid native VM session path: {exc}") from exc
        if resolved_parent != (self._sessions_root().resolve() if self._sessions_root().exists() else self._sessions_root()):
            raise QemuRuntimeError("native VM session path escapes the work directory")
        return candidate

    def _image_sha256(self, path: Path) -> str:
        stat = path.stat()
        key = (str(path), int(stat.st_size), int(stat.st_mtime_ns))
        with self._hash_lock:
            cached = self._image_hash_cache.get(key)
        if cached:
            return cached
        digest, _ = _sha256_file(path)
        with self._hash_lock:
            self._image_hash_cache[key] = digest
        return digest

    def _snapshot_status(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "ok": False,
            "blocked": False,
            "reason": None,
            "base_sha256": None,
            "manifest": None,
            "snapshot_id": None,
            "guest_os": None,
            "egress_verified": False,
            "egress_mode": "deny_by_default",
            "egress_verified_at": None,
            "egress_evidence": None,
        }
        if self.base_image is None:
            result["reason"] = (
                "KRAKEN_NATIVE_VM_BASE_IMAGE is not configured; an approved clean guest snapshot is required"
            )
            return result
        if not self.base_image.is_file():
            result["reason"] = f"approved clean guest snapshot is missing: {self.base_image}"
            return result
        if self.manifest_path is None or not self.manifest_path.is_file():
            result["blocked"] = True
            result["reason"] = (
                "approved snapshot manifest is missing; approve the base image before enabling native detonation"
            )
            return result
        try:
            manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            result["blocked"] = True
            result["reason"] = f"snapshot manifest is not valid JSON: {type(exc).__name__}"
            return result
        if not isinstance(manifest, dict):
            result["blocked"] = True
            result["reason"] = "snapshot manifest is not an object"
            return result
        result["manifest"] = manifest
        result["snapshot_id"] = _bounded_text(manifest.get("snapshot_id"), 120) or None
        result["guest_os"] = _bounded_text(manifest.get("guest_os"), 32).lower() or None
        if manifest.get("approved") is not True:
            result["blocked"] = True
            result["reason"] = "snapshot manifest is not marked approved=true"
            return result
        expected_sha = _bounded_text(manifest.get("image_sha256"), 64).lower()
        if not _SHA256_RE.fullmatch(expected_sha):
            result["blocked"] = True
            result["reason"] = "snapshot manifest has no valid image_sha256"
            return result
        if result["guest_os"] not in ("linux", "windows"):
            result["blocked"] = True
            result["reason"] = "snapshot manifest guest_os must be linux or windows"
            return result
        if result["guest_os"] == "windows":
            result["blocked"] = True
            result["reason"] = (
                "Windows guest golden image with a matching Kraken guest agent is not configured in this reference runtime; use a pre-provisioned Linux guest for the current gate"
            )
            return result
        if manifest.get("golden_image") is not True:
            result["blocked"] = True
            result["reason"] = (
                "Linux guest snapshot is not marked golden_image=true; build a pre-provisioned golden image with the Kraken guest agent"
            )
            return result
        if _bounded_text(manifest.get("guest_agent"), 120) != _SUPPORTED_GUEST_AGENT:
            result["blocked"] = True
            result["reason"] = (
                f"golden image manifest guest_agent must be {_SUPPORTED_GUEST_AGENT}"
            )
            return result
        try:
            actual_sha = self._image_sha256(self.base_image)
        except OSError as exc:
            result["blocked"] = True
            result["reason"] = f"cannot read approved snapshot: {type(exc).__name__}"
            return result
        result["base_sha256"] = actual_sha
        if actual_sha != expected_sha:
            result["blocked"] = True
            result["reason"] = "snapshot image SHA-256 does not match the approved manifest"
            return result
        isolation = manifest.get("isolation") if isinstance(manifest.get("isolation"), dict) else {}
        mode = str(isolation.get("egress_mode") or "").strip().lower()
        verified = isolation.get("egress_verified") is True and mode in {
            "deny_by_default", "deny-by-default", "deny_default", "deny"
        }
        result["egress_mode"] = mode or "deny_by_default"
        result["egress_verified"] = verified
        result["egress_verified_at"] = _bounded_text(isolation.get("egress_verified_at"), 64) or None
        result["egress_evidence"] = _bounded_text(isolation.get("evidence"), 300) or None
        if not verified:
            result["blocked"] = True
            result["reason"] = (
                "egress deny-by-default is not verified for this snapshot; run negative isolation tests and record the attestation"
            )
            return result
        result["ok"] = True
        return result

    def preflight_report(self) -> Dict[str, Any]:
        checks: List[Dict[str, Any]] = []
        reasons: List[str] = []

        def add_check(name: str, ok: bool, detail: str) -> bool:
            checks.append({"name": name, "ok": bool(ok), "detail": detail[:300]})
            if not ok and detail[:300] not in reasons:
                reasons.append(detail[:300])
            return bool(ok)

        is_linux = platform.system().lower() == "linux"
        add_check(
            "platform",
            is_linux,
            "Linux host required for QEMU/KVM" if not is_linux
            else "Linux host supports QEMU/KVM",
        )
        kvm_ok = bool(is_linux and _kvm_available(self.kvm_device))
        add_check(
            "kvm_device",
            kvm_ok,
            f"{self.kvm_device} is missing or not readable/writable by this process"
            if not kvm_ok
            else f"{self.kvm_device} is readable and writable",
        )
        resolved_tools: Dict[str, Optional[str]] = {}
        for name, binary in (
            ("qemu_binary", self.qemu_bin),
            ("qemu_img_binary", self.qemu_img_bin),
            ("timeout_binary", self.timeout_bin),
        ):
            found = _binary_path(binary)
            resolved_tools[name] = found
            add_check(
                name,
                bool(found),
                f"required executable not found: {binary}" if not found else f"found {binary}",
            )
        tools_ok = all(bool(item) for item in resolved_tools.values())
        memory_bytes = _available_memory_bytes() if is_linux else 0
        memory_ok = memory_bytes >= self.min_ram_mb * 1024 * 1024
        add_check(
            "memory",
            memory_ok,
            f"available {memory_bytes // (1024 * 1024)} MiB, minimum {self.min_ram_mb} MiB"
            if is_linux else "memory check unavailable on non-Linux host",
        )
        disk_bytes = _free_disk_bytes(self.work_dir) if is_linux else 0
        disk_ok = disk_bytes >= self.min_disk_mb * 1024 * 1024
        add_check(
            "disk",
            disk_ok,
            f"free {disk_bytes // (1024 * 1024)} MiB, minimum {self.min_disk_mb} MiB"
            if is_linux else "disk check unavailable on non-Linux host",
        )
        work_anchor = _nearest_existing_ancestor(self.work_dir)
        work_dir_ok = bool(
            is_linux and work_anchor.exists() and os.access(work_anchor, os.W_OK | os.X_OK)
            and (not self.work_dir.exists() or os.access(self.work_dir, os.W_OK | os.X_OK))
        )
        add_check(
            "work_dir",
            work_dir_ok,
            f"work directory is not writable: {work_anchor}" if not work_dir_ok else "work directory is writable",
        )
        host_ready = bool(is_linux and kvm_ok and tools_ok and memory_ok and disk_ok and work_dir_ok)
        snapshot = self._snapshot_status()
        base_ok = bool(self.base_image is not None and self.base_image.is_file())
        add_check(
            "base_image",
            base_ok,
            snapshot.get("reason") or "approved base image is present",
        )
        integrity_ok = bool(snapshot.get("base_sha256") and not snapshot.get("blocked"))
        add_check(
            "snapshot_integrity",
            integrity_ok,
            snapshot.get("reason") or "base image matches the approved manifest",
        )
        egress_policy: Dict[str, Any] = {
            "mode": "deny_by_default",
            "verified": bool(snapshot.get("egress_verified")),
            "verified_at": snapshot.get("egress_verified_at"),
            "evidence": snapshot.get("egress_evidence"),
        }
        if not snapshot.get("egress_verified"):
            egress_policy["reason"] = snapshot.get("reason") or "egress deny-by-default is not verified"
        add_check(
            "egress_policy",
            bool(snapshot.get("egress_verified")),
            "egress deny-by-default is verified"
            if snapshot.get("egress_verified")
            else (snapshot.get("reason") or "egress deny-by-default is not verified"),
        )

        runtime_implemented = bool(host_ready)
        if not host_ready:
            status = STATE_NOT_AVAILABLE
            available = False
            reason = "native QEMU/KVM runtime is not available: " + (
                "; ".join(reasons[:4]) or "host is not ready"
            )
        elif snapshot.get("ok"):
            status = STATE_AVAILABLE
            available = True
            reason = None
        elif snapshot.get("blocked"):
            status = STATE_BLOCKED
            available = False
            reason = _bounded_text(snapshot.get("reason"), 500) or "approved snapshot is blocked"
        else:
            status = STATE_NOT_AVAILABLE
            available = False
            reason = _bounded_text(snapshot.get("reason"), 500) or "approved clean snapshot is not configured"

        profile_reason = None if available else reason
        profiles = {
            "dynamic_analysis": {
                "status": "available" if available else "not available",
                "reason": profile_reason,
            },
            "high_interaction": {
                "status": "not available",
                "reason": "high-interaction desktop profile is not implemented by this native VM runtime; dynamic_analysis is the supported profile",
            },
        }
        report: Dict[str, Any] = {
            "platform": platform.system().lower() or "unknown",
            "status": status,
            "available": available,
            "runtime_implemented": runtime_implemented,
            "host_ready": host_ready,
            "reason": reason,
            "reasons": reasons[:10],
            "checks": checks,
            "limits": {
                "max_concurrent_vms": self.max_concurrent,
                "vm_timeout_seconds": int(self.max_timeout_s),
                "vm_ttl_seconds": int(self.ttl_s),
                "memory_mb": self.memory_mb,
                "cpus": self.cpus,
                "max_sample_bytes": self.max_sample_bytes,
                "max_overlay_mb": self.max_overlay_mb,
                "sample_max_pids": self.sample_max_pids,
                "sample_max_file_mb": self.sample_max_file_mb,
            },
            "profiles": profiles,
            "provisioning": (
                "QEMU/KVM per-session qcow2 overlay from the approved read-only golden guest snapshot with "
                "baked-in Kraken guest agent; no network device (-nic none), read-only raw sample and config disks, "
                "no cloud-init at runtime"
            ),
            "egress_policy": egress_policy,
            "snapshot_id": snapshot.get("snapshot_id"),
            "base_image_sha256": snapshot.get("base_sha256"),
        }
        return report

    async def preflight(self) -> Dict[str, Any]:
        return await asyncio.to_thread(self.preflight_report)

    def _require_session(self, session_id: str) -> _Session:
        value = str(session_id or "").strip()
        if not _SESSION_ID_RE.fullmatch(value):
            raise QemuRuntimeError("invalid native VM session id")
        with self._state_lock:
            session = self._sessions.get(value)
        if session is None:
            raise QemuRuntimeError(f"unknown native VM session: {value}")
        return session

    def _safe_env(self, tmp_dir: Optional[Path] = None) -> Dict[str, str]:
        env = {
            "PATH": _SAFE_PATH,
            "LC_ALL": "C",
            "LANG": "C",
        }
        if tmp_dir is not None:
            env["HOME"] = str(tmp_dir)
            env["TMPDIR"] = str(tmp_dir)
        return env

    async def _run_command(
        self, argv: List[str], *, timeout: float = 30.0, cwd: Optional[Path] = None
    ) -> Tuple[int, bytes, bytes]:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(cwd) if cwd is not None else None,
                env=self._safe_env(),
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            raise QemuRuntimeError(f"required executable not found: {argv[0]}") from exc
        except OSError as exc:
            raise QemuRuntimeError(f"cannot start {argv[0]}: {type(exc).__name__}: {exc}") from exc
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            try:
                await asyncio.wait_for(proc.wait(), timeout=3)
            except Exception:
                pass
            raise QemuRuntimeError(f"command timed out: {Path(argv[0]).name}") from exc
        return int(proc.returncode or 0), out[:64000], err[:64000]

    def _acquire_slot(self) -> Tuple[int, Any]:
        slots = self._slots_root()
        slots.mkdir(parents=True, exist_ok=True, mode=0o700)
        if fcntl is not None:
            for index in range(self.max_concurrent):
                handle = open(slots / f"slot-{index}.lock", "a+", encoding="utf-8")
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return index, handle
                except OSError:
                    handle.close()
            raise QemuRuntimeError(
                f"maximum concurrent VM sessions reached ({self.max_concurrent}); retry later"
            )
        with self._state_lock:
            active = [item for item in self._sessions.values() if item.state not in (STATE_COMPLETED, STATE_FAILED, STATE_CANCELLED)]
            if len(active) >= self.max_concurrent:
                raise QemuRuntimeError(
                    f"maximum concurrent VM sessions reached ({self.max_concurrent}); retry later"
                )
        return 0, None

    def _release_slot(self, session: _Session) -> None:
        handle = session.slot_handle
        session.slot_handle = None
        if handle is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            handle.close()
        except OSError:
            pass

    def _audit(self, event: str, session: Optional[_Session] = None, **fields: Any) -> None:
        record: Dict[str, Any] = {
            "at": _utc_now(),
            "event": event,
        }
        if session is not None:
            record.update(
                {
                    "session_id": session.session_id,
                    "analysis_job_id": session.job_id[:120],
                    "sample_sha256": session.sample_sha256,
                }
            )
        for key, value in fields.items():
            if isinstance(value, (str, int, float, bool)) or value is None:
                record[key] = value[:300] if isinstance(value, str) else value
            else:
                record[key] = _bounded_text(json.dumps(value, default=str), 300)
        try:
            self.work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            line = json.dumps(record, separators=(",", ":"), default=str) + "\n"
            with self._audit_lock:
                fd = os.open(self._audit_path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, line.encode("utf-8"))
                finally:
                    os.close(fd)
        except OSError:
            pass

    def _assert_available(self) -> Dict[str, Any]:
        report = self.preflight_report()
        if report.get("status") != STATE_AVAILABLE:
            raise RuntimeUnavailableError(
                _bounded_text(report.get("reason"), 500) or "native QEMU/KVM runtime is not available"
            )
        return report

    async def create_session(self, request: Any) -> Dict[str, Any]:
        report = await asyncio.to_thread(self._assert_available)
        profile = _bounded_text(getattr(request, "profile", "dynamic_analysis"), 64) or "dynamic_analysis"
        if profile != "dynamic_analysis":
            raise QemuRuntimeError(f"unsupported native VM profile: {profile}")
        job_id = _bounded_text(getattr(request, "job_id", ""), 200)
        sample_sha = _bounded_text(getattr(request, "sample_sha256", ""), 64).lower()
        if not _SHA256_RE.fullmatch(sample_sha):
            raise QemuRuntimeError("create_session requires a valid sample_sha256")
        try:
            timeout_s = float(getattr(request, "timeout_s", self.max_timeout_s))
        except (TypeError, ValueError) as exc:
            raise QemuRuntimeError("create_session timeout_s is invalid") from exc
        if not math.isfinite(timeout_s):
            raise QemuRuntimeError("create_session timeout_s must be a finite number")
        if timeout_s <= 0 or timeout_s > self.max_timeout_s:
            raise QemuRuntimeError(
                f"requested session timeout {timeout_s:g}s is outside the runtime limit 1..{self.max_timeout_s:g}s"
            )
        filename = _bounded_text(getattr(request, "filename", ""), 255) or "sample.bin"
        session_id = f"native-{uuid.uuid4().hex[:16]}"
        session_dir = self._session_dir(session_id)
        slot_index, slot_handle = self._acquire_slot()
        session = _Session(
            session_id=session_id,
            job_id=job_id,
            sample_sha256=sample_sha,
            filename=filename,
            profile=profile,
            timeout_s=timeout_s,
            session_dir=session_dir,
            slot_index=slot_index,
            slot_handle=slot_handle,
        )
        overlay = session_dir / "overlay.qcow2"
        try:
            session_dir.mkdir(parents=True, mode=0o700)
            os.chmod(session_dir, 0o700)
            base_path = self.base_image.resolve() if self.base_image is not None else None
            if base_path is None:
                raise RuntimeUnavailableError("approved base image is not configured")
            resolved_qemu_img = _binary_path(self.qemu_img_bin)
            if not resolved_qemu_img:
                raise RuntimeUnavailableError(f"qemu-img not found: {self.qemu_img_bin}")
            rc, out, err = await self._run_command(
                [
                    resolved_qemu_img,
                    "create",
                    "-f",
                    "qcow2",
                    "-F",
                    "qcow2",
                    "-b",
                    str(base_path),
                    str(overlay),
                ],
                timeout=30.0,
                cwd=session_dir,
            )
            if rc != 0 or not overlay.is_file() or overlay.stat().st_size <= 0:
                raise QemuRuntimeError(
                    "qemu-img could not create the disposable session overlay: "
                    + (err.decode("utf-8", errors="replace").strip()[-300:] or f"exit {rc}")
                )
            os.chmod(overlay, 0o600)
            session.overlay_path = overlay
            meta = {
                "session_id": session_id,
                "job_id": job_id,
                "sample_sha256": sample_sha,
                "filename": filename,
                "profile": profile,
                "timeout_s": timeout_s,
                "snapshot_id": report.get("snapshot_id"),
                "base_image_sha256": report.get("base_image_sha256"),
                "created_at": _utc_now(),
            }
            meta_path = session_dir / "meta.json"
            meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
            os.chmod(meta_path, 0o600)
            with self._state_lock:
                self._sessions[session_id] = session
            self._audit(
                "session_created",
                session,
                snapshot_id=report.get("snapshot_id"),
                base_image_sha256=report.get("base_image_sha256"),
                slot=slot_index,
            )
            return {
                "session_id": session_id,
                "state": STATE_QUEUED,
                "profile": profile,
                "timeout_s": timeout_s,
            }
        except Exception as exc:
            try:
                if overlay.exists():
                    overlay.unlink()
            except OSError:
                pass
            try:
                if session_dir.exists():
                    shutil.rmtree(session_dir)
            except OSError:
                pass
            self._release_slot(session)
            self._audit("session_create_failed", session, reason=f"{type(exc).__name__}: {exc}")
            if isinstance(exc, QemuRuntimeError):
                raise
            raise QemuRuntimeError(f"native VM session creation failed: {type(exc).__name__}: {exc}") from exc

    async def stage_sample(self, session_id: str, sample_path: str, sha256: str) -> Dict[str, Any]:
        session = self._require_session(session_id)
        if session.state != STATE_QUEUED:
            raise QemuRuntimeError(f"session {session_id} is not awaiting staging (state={session.state})")
        expected = _bounded_text(sha256, 64).lower()
        if expected != session.sample_sha256:
            raise QemuRuntimeError("staged sample SHA-256 does not match the session binding")
        source = Path(str(sample_path or ""))
        if not source.exists() or not source.is_file():
            raise QemuRuntimeError("sample path is missing or is not a regular file")
        try:
            source_resolved = source.resolve(strict=True)
        except OSError as exc:
            raise QemuRuntimeError(f"cannot resolve sample path: {exc}") from exc
        if not source_resolved.is_file():
            raise QemuRuntimeError("sample path is not a regular file")
        sample_copy = session.session_dir / "sample.bin"
        digest = hashlib.sha256()
        size = 0
        try:
            with open(source_resolved, "rb") as src, open(sample_copy, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > self.max_sample_bytes:
                        raise QemuRuntimeError("sample exceeds the native VM runtime size limit")
                    digest.update(chunk)
                    dst.write(chunk)
            os.chmod(sample_copy, 0o600)
            if size <= 0:
                raise QemuRuntimeError("empty sample cannot be staged for dynamic analysis")
            actual_sha = digest.hexdigest()
            if actual_sha != expected:
                raise QemuRuntimeError("sample SHA-256 changed before isolated staging")
            sample_timeout = max(5.0, min(30.0, float(session.timeout_s) * 0.4))
            config_payload = render_session_config(
                session_id,
                expected,
                size,
                session.filename,
                sample_timeout,
                memory_mb=self.memory_mb,
                cpus=self.cpus,
                sample_max_pids=self.sample_max_pids,
                sample_max_file_mb=self.sample_max_file_mb,
            )
            config_path = session.session_dir / "config.bin"
            config_path.write_text(config_payload, encoding="utf-8")
            os.chmod(config_path, 0o600)
            session.stage_sha256 = expected
            session.stage_size = size
            session.sample_copy_path = sample_copy
            session.config_path = config_path
            self._audit("sample_staged", session, size=size)
            return {"staged": True, "sha256": expected, "size": size}
        except Exception as exc:
            try:
                if sample_copy.exists():
                    sample_copy.unlink()
            except OSError:
                pass
            self._audit("sample_stage_failed", session, reason=f"{type(exc).__name__}: {exc}")
            if isinstance(exc, QemuRuntimeError):
                raise
            raise QemuRuntimeError(f"sample staging failed: {type(exc).__name__}: {exc}") from exc

    def _qemu_argv(self, session: _Session) -> List[str]:
        qemu = _binary_path(self.qemu_bin)
        timeout_tool = _binary_path(self.timeout_bin)
        if not qemu or not timeout_tool:
            raise RuntimeUnavailableError("QEMU or timeout executable is not available")
        if session.overlay_path is None or session.config_path is None or session.sample_copy_path is None:
            raise QemuRuntimeError("session artifacts are incomplete")
        serial_path = session.session_dir / "serial.log"
        argv = [
            timeout_tool,
            "-k",
            "5",
            str(int(self.ttl_s)),
            qemu,
            "-name",
            f"kraken-{session.session_id}",
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-smp",
            str(self.cpus),
            "-m",
            f"{self.memory_mb}M",
            "-no-user-config",
            "-nodefaults",
            "-no-reboot",
            "-boot",
            "order=c",
            "-drive",
            f"if=none,id=root,file={session.overlay_path},format=qcow2,file.locking=on",
            "-device",
            "virtio-blk-pci,drive=root,serial=KRAKENROOT,bootindex=0",
            "-drive",
            f"if=none,id=sample,file={session.sample_copy_path},format=raw,readonly=on,file.locking=off",
            "-device",
            "virtio-blk-pci,drive=sample,serial=KRAKENSAMPLE",
            "-drive",
            f"if=none,id=config,file={session.config_path},format=raw,readonly=on,file.locking=off",
            "-device",
            "virtio-blk-pci,drive=config,serial=KRAKENCONFIG",
            "-nic",
            "none",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            f"file:{serial_path}",
            "-sandbox",
            "on,obsolete=deny",
        ]
        return argv

    async def start(self, session_id: str) -> Dict[str, Any]:
        session = self._require_session(session_id)
        if session.state != STATE_QUEUED:
            raise QemuRuntimeError(f"session {session_id} cannot start from state {session.state}")
        if session.stage_sha256 != session.sample_sha256 or session.stage_size <= 0:
            raise QemuRuntimeError("session has no verified staged sample")
        await asyncio.to_thread(self._assert_available)
        argv = self._qemu_argv(session)
        serial_path = session.session_dir / "serial.log"
        err_path = session.session_dir / "qemu.err"
        session.serial_path = serial_path
        session.qemu_err_path = err_path
        try:
            err_handle = open(err_path, "wb")
        except OSError as exc:
            raise QemuRuntimeError(f"cannot create QEMU error log: {exc}") from exc
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=err_handle,
                cwd=str(session.session_dir),
                env=self._safe_env(session.session_dir),
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            err_handle.close()
            raise RuntimeUnavailableError("QEMU executable not found") from exc
        except OSError as exc:
            err_handle.close()
            raise QemuRuntimeError(f"cannot start QEMU: {type(exc).__name__}: {exc}") from exc
        finally:
            try:
                err_handle.close()
            except OSError:
                pass
        session.process = proc
        session.started_at = time.time()
        await asyncio.sleep(0.15)
        if proc.returncode is not None:
            session.finished_at = time.time()
            session.state = STATE_FAILED
            session.reason = (
                f"QEMU exited immediately with code {proc.returncode}: "
                + _tail_text(err_path, 300)
            )[:500]
            self._audit("session_start_failed", session, reason=session.reason, returncode=proc.returncode)
            return {"state": STATE_FAILED, "session_id": session_id, "reason": session.reason}
        session.state = STATE_RUNNING
        self._audit(
            "session_started",
            session,
            network="none",
            overlay=session.overlay_path.name if session.overlay_path else None,
            sandbox="on,obsolete=deny",
        )
        return {"state": STATE_RUNNING, "session_id": session_id, "reason": None}

    def _session_processes(self, session_id: str) -> List[int]:
        marker = f"kraken-{session_id}"
        pids: List[int] = []
        proc_root = Path("/proc")
        if not proc_root.is_dir():
            return pids
        try:
            entries = list(proc_root.iterdir())
        except OSError:
            return pids
        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid == os.getpid():
                continue
            try:
                raw = (entry / "cmdline").read_bytes()[:8192]
            except OSError:
                continue
            if marker.encode("ascii") in raw:
                pids.append(pid)
        return pids

    def _overlay_size_bytes(self, session: _Session) -> int:
        if session.overlay_path is None:
            return 0
        try:
            return int(session.overlay_path.stat().st_size)
        except OSError:
            return 0

    def _overlay_limit_exceeded(self, session: _Session) -> Optional[int]:
        size = self._overlay_size_bytes(session)
        limit = int(self.max_overlay_mb) * 1024 * 1024
        if size > limit:
            return size
        return None

    async def poll(self, session_id: str) -> Dict[str, Any]:
        session = self._require_session(session_id)
        now = time.time()
        with self._state_lock:
            state = session.state
        if state in (STATE_COMPLETED, STATE_FAILED, STATE_CANCELLED):
            return {
                "state": state,
                "reason": session.reason or None,
                "elapsed_s": round(max(0.0, (session.finished_at or now) - session.created_at), 2),
            }
        if state == STATE_QUEUED:
            return {"state": STATE_QUEUED, "reason": None, "elapsed_s": round(now - session.created_at, 2)}
        proc = session.process
        if proc is None:
            session.state = STATE_FAILED
            session.reason = "session process is missing"
            session.finished_at = now
            return {"state": STATE_FAILED, "reason": session.reason, "elapsed_s": round(now - session.created_at, 2)}
        if proc.returncode is None:
            elapsed = now - session.started_at if session.started_at else 0.0
            if elapsed > self.ttl_s:
                await self._terminate_session_processes(session, reason="TTL exceeded")
                session.state = STATE_FAILED
                session.reason = f"session exceeded runtime TTL ({int(self.ttl_s)}s)"
                session.finished_at = time.time()
                self._audit("session_failed", session, reason=session.reason)
                return {
                    "state": STATE_FAILED,
                    "reason": session.reason,
                    "elapsed_s": round(session.finished_at - session.created_at, 2),
                }
            overlay_size = self._overlay_limit_exceeded(session)
            if overlay_size is not None:
                await self._terminate_session_processes(session, reason="overlay disk limit exceeded")
                session.state = STATE_FAILED
                session.reason = (
                    f"session overlay exceeded runtime disk limit "
                    f"({overlay_size} bytes > {self.max_overlay_mb} MiB)"
                )
                session.finished_at = time.time()
                self._audit("session_failed", session, reason=session.reason)
                return {
                    "state": STATE_FAILED,
                    "reason": session.reason,
                    "elapsed_s": round(session.finished_at - session.created_at, 2),
                }
            return {"state": STATE_RUNNING, "reason": None, "elapsed_s": round(elapsed, 2)}
        session.finished_at = time.time()
        rc = int(proc.returncode)
        overlay_size = self._overlay_limit_exceeded(session)
        if overlay_size is not None:
            session.state = STATE_FAILED
            session.reason = (
                f"session overlay exceeded runtime disk limit "
                f"({overlay_size} bytes > {self.max_overlay_mb} MiB)"
            )
        elif rc == 0:
            try:
                serial_path = session.serial_path or (session.session_dir / "serial.log")
                serial_text = serial_path.read_text(encoding="utf-8", errors="replace")
                parse_serial_evidence(serial_text, self.max_serial_bytes)
            except Exception as exc:
                session.state = STATE_FAILED
                session.reason = f"guest exited without valid evidence: {_bounded_text(exc, 300)}"
            else:
                session.state = STATE_COMPLETED
                session.reason = ""
        elif rc == 124:
            session.state = STATE_FAILED
            session.reason = f"guest exceeded runtime TTL ({int(self.ttl_s)}s)"
        else:
            session.state = STATE_FAILED
            tail = _tail_text(session.qemu_err_path or (session.session_dir / "qemu.err"), 300)
            session.reason = f"QEMU exited with code {rc}" + (f": {tail}" if tail else "")
        session.reason = _bounded_text(session.reason, 500)
        self._audit(
            "session_finished",
            session,
            state=session.state,
            returncode=rc,
            reason=session.reason or None,
        )
        return {
            "state": session.state,
            "reason": session.reason or None,
            "elapsed_s": round(session.finished_at - session.created_at, 2),
        }

    async def collect_evidence(self, session_id: str) -> Dict[str, Any]:
        session = self._require_session(session_id)
        if session.state != STATE_COMPLETED:
            raise QemuRuntimeError(
                f"evidence is not available for session {session_id} (state={session.state})"
            )
        serial_path = session.serial_path or (session.session_dir / "serial.log")
        try:
            serial_text = serial_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise QemuRuntimeError(f"cannot read guest serial log: {type(exc).__name__}") from exc
        evidence = parse_serial_evidence(serial_text, self.max_serial_bytes)
        validate_guest_evidence(
            evidence,
            session.sample_sha256,
            session_id,
            expected_memory_mb=self.memory_mb,
            expected_cpus=self.cpus,
        )
        if evidence.get("sample_executed") is not True:
            return {
                "status": "partial",
                "sample_sha256": session.sample_sha256,
                "session_id": session_id,
                "reason": _bounded_text(evidence.get("error"), 300)
                or "guest did not confirm sample execution",
            }
        snapshot = self._snapshot_status()
        serial_sha = hashlib.sha256(serial_text.encode("utf-8", errors="replace")).hexdigest()
        runtime_observations = {
            "guest_os": _bounded_text(evidence.get("guest_os"), 32),
            "guest_kernel": _bounded_text(evidence.get("guest_kernel"), 120),
            "guest_agent": _bounded_text(evidence.get("guest_agent"), 120),
            "guest_network_devices": evidence.get("guest_network_devices"),
            "egress_probes": evidence.get("egress_probes"),
            "host_boundary": evidence.get("host_boundary"),
            "guest_resources": evidence.get("guest_resources"),
            "sample_run_as": evidence.get("sample_run_as"),
            "sample_executed": evidence.get("sample_executed"),
            "sample_exit_code": evidence.get("sample_exit_code"),
            "sample_timed_out": evidence.get("sample_timed_out"),
            "qemu_network": "none",
            "overlay_bytes": self._overlay_size_bytes(session),
            "max_overlay_mb": self.max_overlay_mb,
            "snapshot_id": snapshot.get("snapshot_id"),
            "base_image_sha256": snapshot.get("base_sha256"),
            "serial_sha256": serial_sha,
            "executed_in_web_process": False,
        }
        result = dict(evidence)
        result.update(
            {
                "status": "completed",
                "sample_sha256": session.sample_sha256,
                "session_id": session_id,
                "runtime_observations": runtime_observations,
                "verdict": "unknown",
                "verdict_reason": "reference Linux guest observations; not an antivirus verdict",
            }
        )
        self._audit(
            "evidence_collected",
            session,
            serial_sha256=serial_sha,
            evidence_keys=sorted(str(key) for key in evidence.keys())[:40],
        )
        return result

    async def _terminate_session_processes(
        self, session: _Session, *, reason: str = ""
    ) -> bool:
        proc = session.process
        killed_clean = True
        if proc is not None and proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                try:
                    proc.terminate()
                except OSError:
                    pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except Exception:
                    killed_clean = False
        for pid in self._session_processes(session.session_id):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            remaining = self._session_processes(session.session_id)
            if not remaining:
                break
            await asyncio.sleep(0.05)
        if self._session_processes(session.session_id):
            killed_clean = False
        return killed_clean

    async def cancel(self, session_id: str, reason: str) -> Dict[str, Any]:
        session = self._require_session(session_id)
        with self._state_lock:
            state = session.state
        if state == STATE_QUEUED:
            session.state = STATE_CANCELLED
            session.reason = _bounded_text(reason, 300) or "cancelled before start"
            session.finished_at = time.time()
            self._audit("session_cancelled", session, reason=session.reason)
            return {"status": "cancelled", "state": STATE_CANCELLED, "reason": session.reason}
        if state in (STATE_COMPLETED, STATE_FAILED, STATE_CANCELLED):
            return {"status": "ok", "state": state, "reason": session.reason or None}
        await self._terminate_session_processes(session, reason=reason)
        session.state = STATE_CANCELLED
        session.reason = _bounded_text(reason, 300) or "cancelled by caller"
        session.finished_at = time.time()
        self._audit("session_cancelled", session, reason=session.reason)
        return {"status": "cancelled", "state": STATE_CANCELLED, "reason": session.reason}

    async def cleanup(self, session_id: str) -> Dict[str, Any]:
        value = str(session_id or "").strip()
        if not _SESSION_ID_RE.fullmatch(value):
            return {
                "status": "error",
                "verified": False,
                "residuals": ["invalid session id"],
                "reason": "invalid session id",
            }
        with self._state_lock:
            session = self._sessions.get(value)
        residuals: List[str] = []
        if session is not None:
            process_clean = await self._terminate_session_processes(session)
            if not process_clean:
                residuals.append("session process still running after SIGKILL")
            session_dir = session.session_dir
            if session_dir.exists():
                try:
                    shutil.rmtree(session_dir)
                except OSError as exc:
                    residuals.append(f"session directory removal failed: {type(exc).__name__}")
            if session_dir.exists():
                residuals.append("session directory still exists")
            self._release_slot(session)
        else:
            session_dir = self._session_dir(value)
            if session_dir.exists():
                try:
                    shutil.rmtree(session_dir)
                except OSError as exc:
                    residuals.append(f"orphan session directory removal failed: {type(exc).__name__}")
                if session_dir.exists():
                    residuals.append("orphan session directory still exists")
        if self._session_processes(value):
            residuals.append("guest process still visible in host /proc")
        if session is not None:
            self._audit(
                "session_cleaned",
                session,
                verified=not residuals,
                residuals=residuals,
            )
            with self._state_lock:
                self._sessions.pop(value, None)
        return {
            "status": "verified" if not residuals else "error",
            "verified": not residuals,
            "residuals": residuals,
            "reason": None if not residuals else "; ".join(residuals)[:500],
        }


_DEFAULT_RUNTIME: Optional[QemuKvmRuntime] = None
_DEFAULT_RUNTIME_LOCK = threading.Lock()


def get_default_qemu_runtime() -> QemuKvmRuntime:
    global _DEFAULT_RUNTIME
    with _DEFAULT_RUNTIME_LOCK:
        if _DEFAULT_RUNTIME is None:
            _DEFAULT_RUNTIME = QemuKvmRuntime()
        return _DEFAULT_RUNTIME


def reset_default_qemu_runtime() -> None:
    global _DEFAULT_RUNTIME
    with _DEFAULT_RUNTIME_LOCK:
        _DEFAULT_RUNTIME = None
