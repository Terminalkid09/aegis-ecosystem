"""Deception-only high-interaction VM runtime (K3b).

This module manages at most one disposable QEMU/KVM guest for the Deception
``high_interaction`` profile.  It does not implement or unlock the Analysis
``dynamic_analysis`` profile, which remains explicitly unavailable.

Security policy enforced here:

* KVM must be readable/writable by the Kraken process; KVM presence alone
  never enables the runtime.
* The base cloud image is configured by the operator and is never modified:
  every session uses a fresh qcow2 overlay backed by the base image and the
  overlay plus all runtime files are deleted on stop/reset/TTL expiry.
* QEMU user networking runs with ``restrict=on`` (no guest egress to host,
  LAN or Internet).  Only one explicit inbound forward is exposed, bound to
  127.0.0.1, for the configured guest decoy port.
* No host directory sharing, no virtfs/9p, no guest agent and no arbitrary
  command execution channel are configured.  Telemetry is the one-way guest
  serial console log plus read-only QMP hypervisor state.
* Single active VM, bounded vCPU/RAM/disk/TTL, and cleanup at shutdown.
"""
from __future__ import annotations

import atexit
import base64
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.core.redaction import CONSOLE_REDACTION_NOTE, redact_console
from app.services import deception_hardware

PROFILE_HIGH_INTERACTION = "high_interaction"
PROFILE_DYNAMIC_ANALYSIS = "dynamic_analysis"
KVM_DEVICE = Path("/dev/kvm")
QCOW2_MAGIC = b"QFI\xfb"

MAX_CONCURRENT_VMS = 1
VM_TTL_SECONDS = 900
VM_TIMEOUT_SECONDS = 300
MIN_TTL_SECONDS = 10
MAX_TTL_SECONDS = VM_TTL_SECONDS
MIN_MEMORY_MB = 512
MAX_MEMORY_MB = 4096
DEFAULT_MEMORY_MB = 2048
MIN_CPUS = 1
MAX_CPUS = 2
DEFAULT_CPUS = 1
MAX_DISK_BYTES = 80 * 1024 * 1024 * 1024
# A guest with root can fill its overlay; stop the session before the host
# filesystem is exhausted.  The serial console uses a bounded QMP ring buffer
# instead of a host file so the guest cannot grow it without bound either.
MAX_OVERLAY_BYTES = 8 * 1024 * 1024 * 1024
SAFE_SERIAL_TAIL_BYTES = 8192
SERIAL_TAIL_DEFAULT_BYTES = 2048
SERIAL_CHARDEV_ID = "kraken-serial"
SERIAL_RING_BYTES = 262144
WATCHDOG_POLL_SECONDS = 1.0
DEFAULT_GUEST_PORT = 22
ALLOWED_BIND_HOST = "127.0.0.1"
MAX_EXTRA_PORTS = 4
VM_ID_RE = re.compile(r"^vm-[0-9a-f]{8,32}$")
STATE_FILE = "active.json"


class DeceptionVmError(RuntimeError):
    """Domain error with an HTTP status ready for the API layer."""

    def __init__(self, detail: str, status_code: int = 409):
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _path_is_clean(path: Path) -> bool:
    raw = str(path)
    return "," not in raw and "\n" not in raw and "\r" not in raw and "\x00" not in raw


def _base_dir() -> Path:
    configured = (getattr(settings, "DECEPTION_VM_WORK_DIR", "") or "").strip()
    if configured:
        return Path(configured).expanduser()
    return Path(settings.DATA_DIR or ".") / "deception_vm"


def _base_image_path() -> Path | None:
    raw = (getattr(settings, "DECEPTION_VM_BASE_IMAGE", "") or "").strip()
    return Path(raw).expanduser() if raw else None


def _seed_iso_path() -> Path | None:
    raw = (getattr(settings, "DECEPTION_VM_SEED_ISO", "") or "").strip()
    return Path(raw).expanduser() if raw else None


def _qemu_bin() -> str | None:
    return shutil.which("qemu-system-x86_64")


def _qemu_img_bin() -> str | None:
    return shutil.which("qemu-img")


def _qemu_img_info(path: Path) -> dict[str, Any]:
    """Read qcow2 metadata with qemu-img info (read-only)."""
    binary = _qemu_img_bin()
    if not binary:
        raise RuntimeError("qemu-img is missing")
    proc = subprocess.run(
        [binary, "info", "--output=json", str(path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:300]
        raise RuntimeError(f"qemu-img info failed: {detail or 'unknown error'}")
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise RuntimeError("qemu-img info returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise RuntimeError("qemu-img info returned an unexpected payload")
    return data


def _base_image_detail(path: Path | None) -> tuple[bool, str, int | None]:
    if path is None:
        return False, "DECEPTION_VM_BASE_IMAGE is not configured", None
    if not _path_is_clean(path):
        return False, "base image path contains unsupported characters", None
    if not path.exists() or not path.is_file():
        return False, f"base image not found: {path}", None
    if not os.access(path, os.R_OK):
        return False, f"base image is not readable: {path}", None
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
    except OSError as exc:
        return False, f"base image cannot be read: {exc}", None
    if magic != QCOW2_MAGIC:
        return False, "base image is not a qcow2 image", None
    try:
        info = _qemu_img_info(path)
    except Exception as exc:
        return False, f"base image metadata check failed: {exc}", None
    fmt = str(info.get("format") or "")
    if fmt and fmt != "qcow2":
        return False, f"base image format is {fmt}, expected qcow2", None
    virtual_size = info.get("virtual-size")
    if not isinstance(virtual_size, int) or virtual_size <= 0:
        return False, "base image virtual size could not be determined", None
    if virtual_size > MAX_DISK_BYTES:
        return (
            False,
            f"base image virtual disk {virtual_size} bytes exceeds limit {MAX_DISK_BYTES} bytes",
            virtual_size,
        )
    return True, f"qcow2 base image ready ({virtual_size // (1024 * 1024)} MiB virtual disk)", virtual_size


def _seed_iso_detail(path: Path | None) -> tuple[bool, str]:
    if path is None:
        return True, "no cloud-init seed ISO configured (optional)"
    if not _path_is_clean(path):
        return False, "seed ISO path contains unsupported characters"
    if not path.exists() or not path.is_file():
        return False, f"seed ISO not found: {path}"
    if not os.access(path, os.R_OK):
        return False, f"seed ISO is not readable: {path}"
    return True, "cloud-init seed ISO readable"


def _work_dir_detail(path: Path) -> tuple[bool, str]:
    if not _path_is_clean(path):
        return False, "work directory path contains unsupported characters"
    try:
        candidate = path
        while not candidate.exists() and candidate != candidate.parent:
            candidate = candidate.parent
        if not candidate.is_dir():
            return False, f"work directory ancestor is not a directory: {candidate}"
        if not os.access(candidate, os.W_OK | os.X_OK):
            return False, f"work directory ancestor is not writable: {candidate}"
    except OSError as exc:
        return False, f"work directory is not usable: {exc}"
    if os.name == "posix" and len(str(path.resolve() / "instances" / "vm-00000000" / "qmp.sock")) > 100:
        return False, "work directory path is too long for a Unix QMP socket"
    return True, "work directory usable; instance files are created only on start"


def _extra_guest_ports() -> tuple[list[int], str | None]:
    """Parse optional comma-separated extra guest ports published on loopback."""
    raw = (getattr(settings, "DECEPTION_VM_EXTRA_PORTS", "") or "").strip()
    if not raw:
        return [], None
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    if len(parts) > MAX_EXTRA_PORTS:
        return [], f"at most {MAX_EXTRA_PORTS} extra guest ports are allowed"
    ports: list[int] = []
    for part in parts:
        try:
            port = int(part)
        except ValueError:
            return [], f"invalid extra guest port {part!r}"
        if not 1 <= port <= 65535:
            return [], f"extra guest port {port} is out of range"
        if port in ports:
            return [], f"duplicate extra guest port {port}"
        ports.append(port)
    primary = getattr(settings, "DECEPTION_VM_GUEST_PORT", DEFAULT_GUEST_PORT)
    if primary in ports:
        return [], f"extra guest port {primary} duplicates the primary guest port"
    return ports, None


def runtime_checks() -> list[dict[str, Any]]:
    """Side-effect-free checks of the Deception VM runtime requirements."""
    checks: list[dict[str, Any]] = []
    qemu = _qemu_bin()
    checks.append({
        "name": "qemu_system",
        "ok": bool(qemu),
        "detail": qemu or "qemu-system-x86_64 not found in PATH",
    })
    qemu_img = _qemu_img_bin()
    checks.append({
        "name": "qemu_img",
        "ok": bool(qemu_img),
        "detail": qemu_img or "qemu-img not found in PATH",
    })
    base = _base_image_path()
    base_ok, base_detail, virtual_size = _base_image_detail(base)
    checks.append({
        "name": "base_image",
        "ok": base_ok,
        "detail": base_detail,
        "virtual_size_bytes": virtual_size,
    })
    seed = _seed_iso_path()
    seed_ok, seed_detail = _seed_iso_detail(seed)
    checks.append({
        "name": "seed_iso",
        "ok": seed_ok,
        "detail": seed_detail,
    })
    work_dir = _base_dir()
    work_ok, work_detail = _work_dir_detail(work_dir)
    checks.append({
        "name": "work_dir",
        "ok": work_ok,
        "detail": work_detail,
    })
    bind_host = (getattr(settings, "DECEPTION_VM_BIND_HOST", ALLOWED_BIND_HOST) or "").strip()
    checks.append({
        "name": "bind_host",
        "ok": bind_host == ALLOWED_BIND_HOST,
        "detail": (
            f"loopback bind {bind_host or 'unset'}"
            if bind_host == ALLOWED_BIND_HOST
            else f"bind host must be {ALLOWED_BIND_HOST} (got {bind_host or 'unset'})"
        ),
    })
    guest_port = getattr(settings, "DECEPTION_VM_GUEST_PORT", DEFAULT_GUEST_PORT)
    checks.append({
        "name": "guest_port",
        "ok": isinstance(guest_port, int) and 1 <= guest_port <= 65535,
        "detail": f"guest port {guest_port}",
    })
    extra_ports, extra_error = _extra_guest_ports()
    checks.append({
        "name": "extra_ports",
        "ok": extra_error is None,
        "detail": extra_error or (
            "no extra guest ports"
            if not extra_ports
            else "extra guest ports " + ", ".join(str(port) for port in extra_ports) + " on loopback"
        ),
    })
    memory_mb = getattr(settings, "DECEPTION_VM_MEMORY_MB", DEFAULT_MEMORY_MB)
    checks.append({
        "name": "memory_limit",
        "ok": isinstance(memory_mb, int) and MIN_MEMORY_MB <= memory_mb <= MAX_MEMORY_MB,
        "detail": (
            f"{memory_mb} MiB guest RAM; allowed {MIN_MEMORY_MB}-{MAX_MEMORY_MB} MiB"
        ),
    })
    cpus = getattr(settings, "DECEPTION_VM_CPUS", DEFAULT_CPUS)
    checks.append({
        "name": "cpu_limit",
        "ok": isinstance(cpus, int) and MIN_CPUS <= cpus <= MAX_CPUS,
        "detail": f"{cpus} vCPU; allowed {MIN_CPUS}-{MAX_CPUS}",
    })
    ttl = getattr(settings, "DECEPTION_VM_TTL_SECONDS", VM_TTL_SECONDS)
    checks.append({
        "name": "ttl_limit",
        "ok": isinstance(ttl, int) and MIN_TTL_SECONDS <= ttl <= MAX_TTL_SECONDS,
        "detail": f"default TTL {ttl} s; allowed {MIN_TTL_SECONDS}-{MAX_TTL_SECONDS} s",
    })
    return checks


def limits() -> dict[str, Any]:
    return {
        "max_concurrent_vms": MAX_CONCURRENT_VMS,
        "vm_timeout_seconds": VM_TIMEOUT_SECONDS,
        "vm_ttl_seconds": VM_TTL_SECONDS,
        "memory_mb": getattr(settings, "DECEPTION_VM_MEMORY_MB", DEFAULT_MEMORY_MB),
        "cpus": getattr(settings, "DECEPTION_VM_CPUS", DEFAULT_CPUS),
        "disk_limit_bytes": MAX_DISK_BYTES,
        "overlay_limit_bytes": MAX_OVERLAY_BYTES,
        "serial_ring_bytes": SERIAL_RING_BYTES,
        "guest_port": getattr(settings, "DECEPTION_VM_GUEST_PORT", DEFAULT_GUEST_PORT),
        "extra_guest_ports": _extra_guest_ports()[0],
        "bind_host": ALLOWED_BIND_HOST,
    }


def evaluate_profile(host_ready: bool, host_reasons: list[str] | None = None) -> dict[str, Any]:
    """Return the Deception high_interaction profile state.

    ``host_ready`` and ``host_reasons`` come from the shared KVM/memory/disk
    preflight.  Disabled-by-default means a KVM-capable host never starts or
    advertises a VM until the operator enables and configures the runtime.
    """
    host_reasons = list(host_reasons or [])
    enabled = bool(getattr(settings, "DECEPTION_VM_ENABLED", False))
    checks = runtime_checks()
    reasons: list[str] = []
    if not host_ready:
        reasons.extend(host_reasons or ["host VM preflight is not ready"])
    if not enabled:
        reasons.append(
            "Deception VM runtime is disabled (DECEPTION_VM_ENABLED=false); no VM is "
            "created or started until enabled. The managed VM preflight keeps "
            "dynamic_analysis and high_interaction as separate profiles."
        )
    for check in checks:
        if not check["ok"]:
            reasons.append(f"{check['name']}: {check['detail']}")
    available = bool(host_ready and enabled and not [c for c in checks if not c["ok"]])
    implemented = bool(enabled and host_ready and not [c for c in checks if not c["ok"]])
    return {
        "profile": PROFILE_HIGH_INTERACTION,
        "implemented": implemented,
        "enabled": enabled,
        "configured": bool(_base_image_path()),
        "available": available,
        "status": "available" if available else "not available",
        "reason": None if available else "; ".join(dict.fromkeys(reasons)),
        "reasons": list(dict.fromkeys(reasons)),
        "checks": checks,
        "limits": limits(),
        "disk_limit_bytes": MAX_DISK_BYTES,
        "network_policy": (
            "QEMU user network restrict=on (no guest egress to host, LAN or Internet); "
            f"inbound hostfwd bound only to {ALLOWED_BIND_HOST} for the guest decoy port(s)"
        ),
        "hardware_camouflage": deception_hardware.hardware_summary(),
        "telemetry": (
            "one-way guest serial console captured in a bounded QMP ring buffer "
            "plus read-only QMP hypervisor state; no guest agent or host-to-guest "
            "command channel"
        ),
    }


def build_qemu_command(
    *,
    qemu_bin: str,
    vm_id: str,
    overlay: Path,
    seed_iso: Path | None,
    qmp_sock: Path,
    host_port: int,
    guest_port: int,
    memory_mb: int,
    cpus: int,
    bind_host: str = ALLOWED_BIND_HOST,
    extra_forwards: list[tuple[int, int]] | None = None,
) -> list[str]:
    """Build the fixed QEMU launch policy (pure, unit-testable)."""
    name = f"kraken-vm-{vm_id}"
    forwards = [(host_port, guest_port)] + [
        (int(extra_host), int(extra_guest)) for extra_host, extra_guest in (extra_forwards or [])
    ]
    for extra_host, extra_guest in forwards:
        if not (1 <= extra_host <= 65535 and 1 <= extra_guest <= 65535):
            raise ValueError("VM host/guest forward ports must be between 1 and 65535")
    vm_estate = deception_hardware.vm_estate()
    netdev = (
        "user,id=net0,"
        f"net={vm_estate['network_cidr']},"
        f"host={vm_estate['network_host']},"
        f"dhcpstart={vm_estate['guest_ip']},"
        f"dnssearch={vm_estate['dns_search']},restrict=on,"
        + ",".join(
            f"hostfwd=tcp:{bind_host}:{forward_host}-:{forward_guest}"
            for forward_host, forward_guest in forwards
        )
    )
    cmd = [
        qemu_bin,
        "-name", name,
        # Ignore any per-user QEMU config on the host so it cannot inject
        # devices, chardevs or other options into the deception guest.
        "-no-user-config",
        *deception_hardware.machine_args(),
        *deception_hardware.cpu_args(),
        "-smp", str(cpus),
        "-m", str(memory_mb),
        *deception_hardware.smbios_args(),
        "-nodefaults",
        *deception_hardware.storage_args(str(overlay), str(seed_iso) if seed_iso is not None else None),
        *deception_hardware.nic_args(netdev),
        *deception_hardware.display_args(),
        "-display", "none",
        "-monitor", "none",
        "-chardev", f"ringbuf,id={SERIAL_CHARDEV_ID},size={SERIAL_RING_BYTES}",
        "-serial", f"chardev:{SERIAL_CHARDEV_ID}",
        "-qmp", f"unix:{qmp_sock},server=on,wait=off",
        "-no-reboot",
        *deception_hardware.SANDBOX_ARGS,
    ]
    return cmd


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((ALLOWED_BIND_HOST, 0))
        return int(sock.getsockname()[1])


def _qmp_command(
    sock_path: Path,
    command: str,
    timeout: float = 2.0,
    arguments: dict[str, Any] | None = None,
) -> Any:
    """Send one QMP command and return its response (host hypervisor control)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(sock_path))
        stream = sock.makefile("rwb")
        greeting = stream.readline()
        if not greeting:
            raise RuntimeError("QMP closed before greeting")
        stream.write((json.dumps({"execute": "qmp_capabilities"}) + "\n").encode())
        stream.flush()
        while True:
            line = stream.readline()
            if not line:
                raise RuntimeError("QMP closed during capabilities handshake")
            payload = json.loads(line.decode())
            if "return" in payload:
                break
            if "error" in payload:
                raise RuntimeError(f"QMP capabilities error: {payload['error']}")
        request: dict[str, Any] = {"execute": command}
        if arguments is not None:
            request["arguments"] = arguments
        stream.write((json.dumps(request) + "\n").encode())
        stream.flush()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = stream.readline()
            if not line:
                raise RuntimeError("QMP closed while waiting for response")
            payload = json.loads(line.decode())
            if "return" in payload:
                return payload["return"]
            if "error" in payload:
                raise RuntimeError(f"QMP {command} error: {payload['error']}")
    raise RuntimeError(f"QMP {command} timed out")


def _read_serial_ring(sock_path: Path, timeout: float = 1.5) -> bytes:
    """Return the bounded serial ring buffer contents via QMP (read-only)."""
    result = _qmp_command(
        sock_path,
        "ringbuf-read",
        timeout=timeout,
        arguments={
            "device": SERIAL_CHARDEV_ID,
            "size": SERIAL_RING_BYTES,
            "format": "base64",
        },
    )
    if not isinstance(result, str):
        raise RuntimeError("QMP ringbuf-read returned an unexpected payload")
    try:
        return base64.b64decode(result)
    except Exception as exc:
        raise RuntimeError("QMP ringbuf-read returned invalid base64") from exc


def _cmdline_is_our_qemu(
    args: list[str], vm_id: str, instance_dir: Path | None = None
) -> bool:
    """Match the QEMU identity and, when given, the exact managed QMP socket."""
    if not isinstance(vm_id, str) or not VM_ID_RE.match(vm_id):
        return False
    if f"kraken-vm-{vm_id}" not in args:
        return False
    if instance_dir is not None:
        expected = (Path(instance_dir) / "qmp.sock").resolve()
        matched = False
        for arg in args:
            if not arg.startswith("unix:"):
                continue
            candidate = arg[5:].split(",", 1)[0]
            try:
                if Path(candidate).resolve() == expected:
                    matched = True
                    break
            except OSError:
                continue
        if not matched:
            return False
    return True


def _pid_is_our_qemu(
    pid: int, vm_id: str, instance_dir: Path | None = None
) -> bool:
    """Best-effort check to avoid touching an unrelated process during recovery."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return False
    if not isinstance(vm_id, str) or not VM_ID_RE.match(vm_id):
        return False
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    args = [part.decode(errors="ignore") for part in raw.split(b"\x00") if part]
    return _cmdline_is_our_qemu(args, vm_id, instance_dir)


def _managed_instance_dir(work_dir: Path, vm_id: object) -> Path | None:
    """Return the exact managed workspace for ``vm_id``, or None if unsafe."""
    if not isinstance(vm_id, str) or not VM_ID_RE.match(vm_id):
        return None
    try:
        root = (work_dir.resolve() / "instances")
        expected = root / vm_id
        if expected.resolve() != expected:
            return None
        if not expected.resolve().is_relative_to(work_dir.resolve()):
            return None
        return expected
    except OSError:
        return None


class DeceptionVmManager:
    """Single-instance disposable VM lifecycle manager."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._instance: dict[str, Any] | None = None
        self._proc: subprocess.Popen | None = None
        self._watchdog: threading.Thread | None = None
        self._stop_event: threading.Event | None = None
        self._ttl_deadline_monotonic: float | None = None
        self._last_stop_reason: str | None = None

    # ── helpers testable without KVM ───────────────────────────────────────
    def _spawn(self, cmd: list[str], stderr_path: Path) -> subprocess.Popen:
        log = stderr_path.open("ab")
        try:
            return subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=log,
                close_fds=True,
                start_new_session=True,
            )
        finally:
            log.close()

    def _create_overlay(self, base: Path, overlay: Path) -> None:
        binary = _qemu_img_bin()
        if not binary:
            raise DeceptionVmError("qemu-img is not available on this host", 503)
        proc = subprocess.run(
            [binary, "create", "-f", "qcow2", "-F", "qcow2", "-b", str(base.resolve()), str(overlay)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "qemu-img create failed").strip()[:300]
            raise DeceptionVmError(f"Could not create disposable VM overlay: {detail}", 503)

    def _wait_qmp_ready(self, sock_path: Path, proc: subprocess.Popen, timeout: float = 10.0) -> None:
        deadline = time.monotonic() + timeout
        last_error = "QMP socket not ready"
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise DeceptionVmError(
                    f"QEMU exited during startup (exit code {proc.returncode})", 503
                )
            if sock_path.exists():
                try:
                    _qmp_command(sock_path, "query-status", timeout=1.0)
                    return
                except Exception as exc:  # socket may not accept yet
                    last_error = str(exc)
            time.sleep(0.1)
        raise DeceptionVmError(f"QEMU did not become ready: {last_error}", 503)

    def _query_guest_status(self, sock_path: Path) -> str | None:
        try:
            result = _qmp_command(sock_path, "query-status", timeout=1.5)
            if not isinstance(result, dict):
                return None
            status = result.get("status")
            return str(status) if status is not None else None
        except Exception:
            return None

    def _public_instance(self) -> dict[str, Any] | None:
        if not self._instance:
            return None
        inst = dict(self._instance)
        inst.pop("qmp_socket", None)
        inst.pop("instance_dir", None)
        inst.pop("overlay", None)
        inst.pop("base_image", None)
        inst.pop("stderr_log", None)
        try:
            size = len(_read_serial_ring(Path(self._instance["qmp_socket"])))
            self._instance["serial_log_bytes"] = size
        except Exception:
            size = int(self._instance.get("serial_log_bytes") or 0)
        inst["serial_log_bytes"] = size
        return inst

    def _cleanup_instance_dir(self, instance_dir: Path | None) -> None:
        if instance_dir is None:
            return
        work_dir = _base_dir()
        try:
            root = work_dir.resolve() / "instances"
            candidate = Path(instance_dir).resolve()
            if candidate.parent != root or _managed_instance_dir(work_dir, candidate.name) is None:
                return
            shutil.rmtree(candidate, ignore_errors=True)
        except OSError:
            return

    def _remove_state_file(self, work_dir: Path) -> None:
        try:
            (work_dir / STATE_FILE).unlink(missing_ok=True)
        except OSError:
            pass

    def _write_state_file(self, work_dir: Path, instance: dict[str, Any]) -> None:
        state = dict(instance)
        state["pid"] = int(self._proc.pid) if self._proc is not None else None
        path = work_dir / STATE_FILE
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state), encoding="utf-8")
        try:
            tmp.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        tmp.replace(path)

    # ── recovery / reaping ─────────────────────────────────────────────────
    def _recover(self) -> None:
        if self._instance is not None:
            return
        work_dir = _base_dir()
        state_path = work_dir / STATE_FILE
        if not state_path.exists():
            return
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:
            self._remove_state_file(work_dir)
            return
        vm_id = state.get("vm_id") if isinstance(state, dict) else None
        pid = state.get("pid") if isinstance(state, dict) else None
        instance_dir_raw = state.get("instance_dir") if isinstance(state, dict) else None
        expected_dir = _managed_instance_dir(work_dir, vm_id)
        instance_dir: Path | None = None
        if expected_dir is not None and isinstance(instance_dir_raw, str) and instance_dir_raw:
            try:
                if Path(instance_dir_raw).resolve() == expected_dir.resolve():
                    instance_dir = expected_dir
            except OSError:
                instance_dir = None
        if instance_dir is not None:
            if (
                not isinstance(pid, bool)
                and isinstance(pid, int)
                and pid > 1
                and _pid_is_our_qemu(pid, vm_id, instance_dir)
            ):
                try:
                    os.kill(pid, 15)
                    for _ in range(20):
                        if not _pid_is_our_qemu(pid, vm_id, instance_dir):
                            break
                        time.sleep(0.1)
                    if _pid_is_our_qemu(pid, vm_id, instance_dir):
                        os.kill(pid, 9)
                except OSError:
                    pass
            self._cleanup_instance_dir(instance_dir)
            self._last_stop_reason = "recovered_stale_instance"
        else:
            self._last_stop_reason = "rejected_stale_state"
        self._remove_state_file(work_dir)

    def _expired(self) -> bool:
        return (
            self._ttl_deadline_monotonic is not None
            and time.monotonic() >= self._ttl_deadline_monotonic
        )

    def _reap_if_finished_locked(self) -> bool:
        """Clean up an instance whose QEMU process already exited."""
        if self._instance is None or self._proc is None:
            return False
        if self._proc.poll() is None:
            return False
        try:
            self._stop_locked(reason="process_exited")
        except DeceptionVmError:
            pass
        return True

    def _overlay_over_quota_locked(self) -> bool:
        if self._instance is None:
            return False
        raw = self._instance.get("overlay")
        if not raw:
            return False
        try:
            return Path(raw).stat().st_size > MAX_OVERLAY_BYTES
        except OSError:
            return False

    def _watchdog_loop(self, vm_id: str, stop_event: threading.Event) -> None:
        while True:
            if stop_event.is_set():
                return
            with self._lock:
                if not self._instance or self._instance.get("vm_id") != vm_id:
                    return
                if self._reap_if_finished_locked():
                    return
                if self._overlay_over_quota_locked():
                    try:
                        self._stop_locked(reason="disk_quota_exceeded")
                    except DeceptionVmError:
                        pass
                    return
            remaining = (
                (self._ttl_deadline_monotonic or 0) - time.monotonic()
                if self._ttl_deadline_monotonic is not None
                else 1.0
            )
            if remaining <= 0:
                with self._lock:
                    if self._instance and self._instance.get("vm_id") == vm_id and self._expired():
                        try:
                            self._stop_locked(reason="ttl_expired")
                        except DeceptionVmError:
                            pass
                return
            stop_event.wait(min(remaining, WATCHDOG_POLL_SECONDS))

    # ── lifecycle ──────────────────────────────────────────────────────────
    def start(self, ttl_seconds: int | None = None) -> dict[str, Any]:
        with self._lock:
            self._recover()
            return self._start_locked(ttl_seconds=ttl_seconds)

    def _start_locked(
        self,
        *,
        ttl_seconds: int | None = None,
        vm_id: str | None = None,
        generation: int = 1,
        previous_ttl: int | None = None,
    ) -> dict[str, Any]:
        if self._instance is not None:
            raise DeceptionVmError(
                "A Deception VM session is already active (max_concurrent_vms=1)", 409
            )
        from app.services.vm_preflight import run_vm_preflight

        preflight = run_vm_preflight()
        profile = preflight["profiles"][PROFILE_HIGH_INTERACTION]
        if profile["status"] != "available":
            raise DeceptionVmError(
                profile.get("reason") or "Deception VM runtime is not available on this host",
                503,
            )
        configured_ttl = int(getattr(settings, "DECEPTION_VM_TTL_SECONDS", VM_TTL_SECONDS))
        ttl = int(previous_ttl if previous_ttl is not None else (ttl_seconds if ttl_seconds is not None else configured_ttl))
        if ttl < MIN_TTL_SECONDS or ttl > MAX_TTL_SECONDS:
            raise DeceptionVmError(
                f"TTL must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS} seconds", 422
            )
        base = _base_image_path()
        if base is None:
            raise DeceptionVmError("DECEPTION_VM_BASE_IMAGE is not configured", 503)
        base = base.resolve()
        seed = _seed_iso_path()
        seed = seed.resolve() if seed is not None else None
        work_dir = _base_dir()
        if vm_id is None:
            vm_id = f"vm-{uuid.uuid4().hex[:12]}"
        if not VM_ID_RE.match(vm_id):
            raise DeceptionVmError("Invalid VM id", 422)
        instance_dir = work_dir / "instances" / vm_id
        try:
            (work_dir / "instances").mkdir(parents=True, exist_ok=True, mode=0o700)
            instance_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
        except OSError as exc:
            raise DeceptionVmError(f"Could not create VM workspace: {exc}", 503) from exc
        overlay = instance_dir / "overlay.qcow2"
        stderr_log = instance_dir / "qemu.stderr.log"
        qmp_sock = instance_dir / "qmp.sock"
        self._proc = None
        self._instance = None
        self._stop_event = None
        try:
            extra_guest_ports, extra_error = _extra_guest_ports()
            if extra_error:
                raise DeceptionVmError(f"Invalid DECEPTION_VM_EXTRA_PORTS: {extra_error}", 503)
            self._create_overlay(base, overlay)
            host_port = _pick_free_port()
            used_ports = {host_port}
            extra_forwards: list[tuple[int, int]] = []
            for extra_guest in extra_guest_ports:
                extra_host = _pick_free_port()
                while extra_host in used_ports:
                    extra_host = _pick_free_port()
                used_ports.add(extra_host)
                extra_forwards.append((extra_host, extra_guest))
            primary_guest = int(getattr(settings, "DECEPTION_VM_GUEST_PORT", DEFAULT_GUEST_PORT))
            cmd = build_qemu_command(
                qemu_bin=_qemu_bin() or "qemu-system-x86_64",
                vm_id=vm_id,
                overlay=overlay,
                seed_iso=seed,
                qmp_sock=qmp_sock,
                host_port=host_port,
                guest_port=primary_guest,
                memory_mb=int(getattr(settings, "DECEPTION_VM_MEMORY_MB", DEFAULT_MEMORY_MB)),
                cpus=int(getattr(settings, "DECEPTION_VM_CPUS", DEFAULT_CPUS)),
                bind_host=(getattr(settings, "DECEPTION_VM_BIND_HOST", ALLOWED_BIND_HOST) or ALLOWED_BIND_HOST).strip(),
                extra_forwards=extra_forwards,
            )
            proc = self._spawn(cmd, stderr_log)
            self._proc = proc
            deadline = time.monotonic() + ttl
            try:
                self._wait_qmp_ready(qmp_sock, proc)
            except DeceptionVmError as exc:
                tail = ""
                try:
                    tail = stderr_log.read_text(encoding="utf-8", errors="ignore")[-500:]
                except OSError:
                    pass
                raise DeceptionVmError(
                    f"{exc.detail}{': ' + tail.strip() if tail.strip() else ''}", exc.status_code
                ) from exc
            started = _utcnow()
            ends = started + timedelta(seconds=ttl)
            self._ttl_deadline_monotonic = deadline
            self._last_stop_reason = None
            self._instance = {
                "vm_id": vm_id,
                "profile": PROFILE_HIGH_INTERACTION,
                "status": "running",
                "generation": generation,
                "started_at": _iso(started),
                "expires_at": _iso(ends),
                "ttl_seconds": ttl,
                "host": ALLOWED_BIND_HOST,
                "port": host_port,
                "guest_port": primary_guest,
                "forwards": [
                    {"host": ALLOWED_BIND_HOST, "port": host_port, "guest_port": primary_guest},
                    *[
                        {"host": ALLOWED_BIND_HOST, "port": extra_host, "guest_port": extra_guest}
                        for extra_host, extra_guest in extra_forwards
                    ],
                ],
                "memory_mb": int(getattr(settings, "DECEPTION_VM_MEMORY_MB", DEFAULT_MEMORY_MB)),
                "cpus": int(getattr(settings, "DECEPTION_VM_CPUS", DEFAULT_CPUS)),
                "base_image": str(base),
                "overlay": str(overlay),
                "serial_backend": "qmp_ringbuf",
                "serial_ring_bytes": SERIAL_RING_BYTES,
                "serial_log_bytes": 0,
                "qmp_socket": str(qmp_sock),
                "stderr_log": str(stderr_log),
                "instance_dir": str(instance_dir),
                "network_policy": (
                    "user restrict=on; hostfwd bound to 127.0.0.1 only "
                    f"({len(extra_forwards) + 1} forward(s))"
                ),
                "telemetry": (
                    "bounded serial ring buffer + QMP status; no guest command channel"
                ),
            }
            self._write_state_file(work_dir, self._instance)
            self._stop_event = threading.Event()
            self._watchdog = threading.Thread(
                target=self._watchdog_loop,
                args=(vm_id, self._stop_event),
                name=f"deception-vm-ttl-{vm_id}",
                daemon=True,
            )
            self._watchdog.start()
            return self._public_instance() or {}
        except Exception:
            proc = self._proc
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            self._proc = None
            self._instance = None
            self._ttl_deadline_monotonic = None
            self._remove_state_file(work_dir)
            self._cleanup_instance_dir(instance_dir)
            raise

    def _stop_locked(self, *, vm_id: str | None = None, reason: str = "api") -> dict[str, Any]:
        self._recover()
        if self._instance is None:
            if vm_id:
                raise DeceptionVmError("VM session not found", 404)
            return {"stopped": False, "reason": reason, "clean": True}
        if vm_id and self._instance.get("vm_id") != vm_id:
            raise DeceptionVmError("VM session not found", 404)
        inst = dict(self._instance)
        proc = self._proc
        qmp_sock = Path(inst["qmp_socket"])
        if proc is not None and proc.poll() is None:
            try:
                _qmp_command(qmp_sock, "quit", timeout=1.5)
            except Exception:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=3)
                    except Exception:
                        pass
        try:
            if proc is not None:
                proc.poll()
        except Exception:
            pass
        self._cleanup_instance_dir(Path(inst["instance_dir"]))
        self._remove_state_file(_base_dir())
        if self._stop_event is not None:
            self._stop_event.set()
        self._proc = None
        self._instance = None
        self._ttl_deadline_monotonic = None
        self._last_stop_reason = reason
        return {
            "stopped": True,
            "vm_id": inst["vm_id"],
            "reason": reason,
            "clean": not Path(inst["instance_dir"]).exists(),
        }

    def reset(self, vm_id: str) -> dict[str, Any]:
        with self._lock:
            self._recover()
            if self._instance is None or self._instance.get("vm_id") != vm_id:
                raise DeceptionVmError("VM session not found", 404)
            previous = dict(self._instance)
            self._stop_locked(vm_id=vm_id, reason="reset")
            return self._start_locked(
                vm_id=vm_id,
                generation=int(previous.get("generation", 1)) + 1,
                previous_ttl=int(previous.get("ttl_seconds", VM_TTL_SECONDS)),
            )

    def stop(self, vm_id: str | None = None, reason: str = "api") -> dict[str, Any]:
        with self._lock:
            return self._stop_locked(vm_id=vm_id, reason=reason)

    def status(self) -> dict[str, Any]:
        with self._lock:
            self._recover()
            if self._instance is not None and self._expired():
                try:
                    self._stop_locked(reason="ttl_expired")
                except DeceptionVmError:
                    pass
            instance = None
            if self._instance is not None:
                if not self._reap_if_finished_locked():
                    instance = self._public_instance()
                    if instance is not None and self._proc is not None:
                        qmp = self._query_guest_status(Path(self._instance["qmp_socket"]))
                        instance["qemu_status"] = qmp or "running"
        from app.services.vm_preflight import run_vm_preflight

        preflight = run_vm_preflight()
        profile = preflight["profiles"][PROFILE_HIGH_INTERACTION]
        deception_state = preflight.get("deception_vm")
        runtime_implemented = (
            bool(deception_state.get("implemented"))
            if isinstance(deception_state, dict)
            else bool(preflight.get("runtime_implemented"))
        )
        return {
            "profile": PROFILE_HIGH_INTERACTION,
            "runtime_implemented": runtime_implemented,
            "available": profile["status"] == "available",
            "status": profile["status"],
            "reasons": list(profile.get("reasons") or []),
            "limits": preflight["limits"],
            "network_policy": (
                "QEMU user network restrict=on; hostfwd bound to 127.0.0.1 only "
                "for the primary and configured extra guest ports"
            ),
            "telemetry": (
                "one-way guest serial console in a bounded QMP ring buffer plus "
                "read-only QMP hypervisor state; no guest agent or host-to-guest "
                "command channel"
            ),
            "active": instance is not None,
            "instance": instance,
            "last_stop_reason": self._last_stop_reason,
        }

    def serial(self, vm_id: str, max_bytes: int = 4096) -> dict[str, Any]:
        with self._lock:
            self._recover()
            if self._instance is None or self._instance.get("vm_id") != vm_id:
                raise DeceptionVmError("VM session not found", 404)
            limit = max(0, min(int(max_bytes), SERIAL_RING_BYTES))
            try:
                data = _read_serial_ring(Path(self._instance["qmp_socket"]))
            except Exception as exc:
                raise DeceptionVmError(f"Could not read serial ring buffer: {exc}", 503) from exc
            size = len(data)
            self._instance["serial_log_bytes"] = size
            tail = data[-limit:] if limit else b""
            raw_tail = tail.decode("utf-8", errors="replace")
            safe_tail = redact_console(raw_tail, max_chars=max(1, len(raw_tail) or 1))
            return {
                "vm_id": vm_id,
                "bytes": size,
                "returned_bytes": len(tail),
                "tail": safe_tail,
                "redacted": safe_tail != raw_tail,
                "redaction": CONSOLE_REDACTION_NOTE,
            }

    def cleanup_all(self) -> None:
        try:
            with self._lock:
                if self._instance is not None:
                    self._stop_locked(reason="server_shutdown")
        except Exception:
            pass


manager = DeceptionVmManager()
atexit.register(manager.cleanup_all)


def get_status() -> dict[str, Any]:
    return manager.status()


def start_vm(ttl_seconds: int | None = None) -> dict[str, Any]:
    return manager.start(ttl_seconds=ttl_seconds)


def reset_vm(vm_id: str) -> dict[str, Any]:
    return manager.reset(vm_id)


def stop_vm(vm_id: str) -> dict[str, Any]:
    return manager.stop(vm_id=vm_id, reason="api")


def get_serial(vm_id: str, max_bytes: int = 4096) -> dict[str, Any]:
    return manager.serial(vm_id, max_bytes=max_bytes)


def get_telemetry(max_bytes: int = SERIAL_TAIL_DEFAULT_BYTES) -> dict[str, Any]:
    """Read-only, redacted operator view of the high-interaction VM.

    Exposes runtime state plus a bounded, best-effort-redacted excerpt of the
    one-way guest serial ring buffer. Guest desktop actions are not observable:
    no guest agent or host-to-guest command channel exists by design.
    """
    status = get_status()
    instance = status.get("instance") if isinstance(status.get("instance"), dict) else None
    limit = max(0, min(int(max_bytes), SAFE_SERIAL_TAIL_BYTES))
    serial: dict[str, Any]
    if instance and status.get("active"):
        vm_id = str(instance.get("vm_id") or "")
        try:
            tail = get_serial(vm_id, max_bytes=limit)
            serial = {
                "available": True,
                "vm_id": tail.get("vm_id", vm_id),
                "bytes": int(tail.get("bytes") or 0),
                "returned_bytes": int(tail.get("returned_bytes") or 0),
                "tail": tail.get("tail") or "",
                "redacted": bool(tail.get("redacted", False)),
                "redaction": tail.get("redaction") or CONSOLE_REDACTION_NOTE,
            }
        except DeceptionVmError as exc:
            serial = {
                "available": False,
                "vm_id": vm_id,
                "bytes": 0,
                "returned_bytes": 0,
                "tail": "",
                "redacted": False,
                "reason": exc.detail,
            }
        except Exception as exc:  # never expose internals
            serial = {
                "available": False,
                "vm_id": vm_id,
                "bytes": 0,
                "returned_bytes": 0,
                "tail": "",
                "redacted": False,
                "reason": f"serial console unavailable ({type(exc).__name__})",
            }
    else:
        serial = {
            "available": False,
            "vm_id": None,
            "bytes": 0,
            "returned_bytes": 0,
            "tail": "",
            "redacted": False,
            "reason": (
                "no active high-interaction VM"
                if status.get("available")
                else "high-interaction VM not available on this host"
            ),
        }
    return {
        "generated_at": _utcnow().isoformat(),
        "profile": status.get("profile"),
        "runtime_implemented": status.get("runtime_implemented"),
        "available": bool(status.get("available")),
        "status": status.get("status"),
        "reasons": list(status.get("reasons") or []),
        "active": bool(status.get("active")),
        "instance": instance,
        "last_stop_reason": status.get("last_stop_reason"),
        "limits": status.get("limits") or {},
        "network_policy": status.get("network_policy"),
        "telemetry": status.get("telemetry"),
        "serial": serial,
        "provenance": {
            "source": "deception-high-interaction-vm",
            "source_kind": "kvm-guest",
            "observed": [
                "read-only QMP hypervisor status and guest serial ring buffer",
                "active VM metadata exposed by the Kraken runtime",
            ],
            "inferred": [
                "redacted flag from comparing the raw serial tail with the redacted output",
            ],
            "not_observed": [
                "guest desktop actions, keystrokes, files or process execution (no guest agent)",
                "identity-level correlation between guest serial output and container sensor sessions",
                "per-command or per-session guest telemetry",
            ],
            "redaction": CONSOLE_REDACTION_NOTE,
        },
        "correlation": {
            "with_attack_sessions": False,
            "session_timeline_candidate": True,
            "note": (
                "no identity-level link to attack_events sessions; a session timeline attaches "
                "a candidate VM correlation from time-window overlap and guest-port match only, "
                "never from serial content"
            ),
        },
    }


def _parse_utc(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _public_vm_summary(instance: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return only operator-safe VM metadata (no host paths)."""
    if not isinstance(instance, dict):
        return None
    forwards: list[dict[str, Any]] = []
    for item in instance.get("forwards") or []:
        if not isinstance(item, dict):
            continue
        try:
            guest_port = int(item.get("guest_port"))
        except (TypeError, ValueError):
            continue
        forwards.append(
            {
                "host": str(item.get("host") or ALLOWED_BIND_HOST),
                "port": item.get("port"),
                "guest_port": guest_port,
            }
        )
    return {
        "vm_id": instance.get("vm_id"),
        "profile": instance.get("profile"),
        "status": instance.get("status"),
        "generation": instance.get("generation"),
        "started_at": instance.get("started_at"),
        "expires_at": instance.get("expires_at"),
        "ttl_seconds": instance.get("ttl_seconds"),
        "host": instance.get("host"),
        "port": instance.get("port"),
        "guest_port": instance.get("guest_port"),
        "forwards": forwards,
        "memory_mb": instance.get("memory_mb"),
        "cpus": instance.get("cpus"),
        "network_policy": instance.get("network_policy"),
        "telemetry": instance.get("telemetry"),
        "qemu_status": instance.get("qemu_status"),
    }


def build_session_correlation(
    telemetry: dict[str, Any],
    *,
    started_at: str | None,
    ended_at: str | None = None,
    sensor_type: str | None = None,
    sensor_port: int | None = None,
    max_bytes: int = SERIAL_TAIL_DEFAULT_BYTES,
) -> dict[str, Any]:
    """Pure candidate correlation of one captured session with the active VM.

    The guest has no agent and the serial console is one-way, so there is no
    identity link between a container sensor session and the VM guest. A
    candidate link requires both:

    * time-window overlap between the session and the active VM lifetime;
    * a session ``sensor_port`` equal to a configured guest forward port.

    Only a candidate link attaches the redacted serial excerpt. Anything else
    is reported honestly and the serial excerpt is not merged into the session.
    """
    telemetry = telemetry if isinstance(telemetry, dict) else {}
    limit = max(0, min(int(max_bytes), SAFE_SERIAL_TAIL_BYTES))
    serial_src = telemetry.get("serial") if isinstance(telemetry.get("serial"), dict) else {}
    empty_serial: dict[str, Any] = {
        "available": False,
        "bytes": 0,
        "returned_bytes": 0,
        "tail": "",
        "redacted": False,
    }

    def _result(
        *,
        status: str,
        correlated: bool,
        confidence: str,
        match_basis: list[str],
        reason: str | None,
        note: str,
        serial: dict[str, Any],
        vm: dict[str, Any] | None = None,
        matched_forwards: list[dict[str, Any]] | None = None,
        vm_window: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        observed = []
        if vm is not None:
            observed.append(
                "active VM metadata exposed by the Kraken runtime (vm_id, window, forwards)"
            )
        else:
            observed.append(
                "high-interaction VM runtime availability reported by get_telemetry (no active VM)"
            )
        if serial.get("available"):
            observed.append("bounded guest serial console excerpt read via QMP ring buffer")
        inferred = []
        if match_basis:
            inferred.append(
                "candidate link from " + " and ".join(match_basis)
                + "; this is not proof that the same attacker operated the VM"
            )
        return {
            "status": status,
            "correlated": correlated,
            "confidence": confidence,
            "match_basis": match_basis,
            "reason": reason,
            "note": note,
            "session_window": {
                "started_at": _iso(session_start) if session_start else started_at,
                "ended_at": _iso(session_end) if session_end else ended_at,
                "open_ended": ended_at is None,
            },
            "vm_window": vm_window,
            "sensor_type": sensor_type,
            "sensor_port": sensor_port,
            "vm": vm,
            "matched_forwards": matched_forwards or [],
            "serial": serial,
            "provenance": {
                "source": "deception-vm-session-correlation",
                "observed": observed,
                "inferred": inferred,
                "not_observed": [
                    "attacker identity on the VM guest",
                    "guest desktop actions, keystrokes, files or process execution (no guest agent)",
                    "per-session guest telemetry attached inside the sensor session",
                ],
                "redaction": CONSOLE_REDACTION_NOTE,
            },
        }

    session_start = _parse_utc(started_at)
    if session_start is None:
        return _result(
            status="unavailable",
            correlated=False,
            confidence="none",
            match_basis=[],
            reason="session start time unavailable",
            note="session start time is missing, so no VM correlation can be computed",
            serial={**empty_serial, "reason": "session start time unavailable"},
        )
    session_end = _parse_utc(ended_at) or _utcnow()
    if session_end < session_start:
        session_end = session_start

    active = bool(telemetry.get("active"))
    instance = telemetry.get("instance") if isinstance(telemetry.get("instance"), dict) else None
    vm = _public_vm_summary(instance) if active and instance is not None else None
    if not active or vm is None:
        reason = (
            "no active high-interaction VM"
            if telemetry.get("available")
            else "high-interaction VM not available on this host"
        )
        return _result(
            status="unavailable",
            correlated=False,
            confidence="none",
            match_basis=[],
            reason=reason,
            note="no active high-interaction VM correlation is available for this session",
            serial={**empty_serial, "reason": reason},
        )

    vm_start = _parse_utc(vm.get("started_at"))
    vm_end = _parse_utc(vm.get("expires_at"))
    if vm_start is None or vm_end is None:
        return _result(
            status="unavailable",
            correlated=False,
            confidence="none",
            match_basis=[],
            reason="active VM time window unavailable",
            note="the active VM did not report a valid time window",
            serial={**empty_serial, "reason": "active VM time window unavailable"},
            vm=vm,
        )

    overlap = session_start <= vm_end and session_end >= vm_start
    sensor_port_int: int | None
    try:
        sensor_port_int = int(sensor_port) if sensor_port is not None else None
    except (TypeError, ValueError):
        sensor_port_int = None
    matched_forwards = [
        item
        for item in vm.get("forwards") or []
        if sensor_port_int is not None and int(item.get("guest_port", -1)) == sensor_port_int
    ]
    if not matched_forwards and sensor_port_int is not None:
        try:
            if int(vm.get("guest_port")) == sensor_port_int:
                matched_forwards = [
                    {
                        "host": vm.get("host") or ALLOWED_BIND_HOST,
                        "port": vm.get("port"),
                        "guest_port": sensor_port_int,
                    }
                ]
        except (TypeError, ValueError):
            pass
    port_match = bool(matched_forwards)
    vm_window = {"started_at": _iso(vm_start), "ended_at": _iso(vm_end)}

    if overlap and port_match:
        raw_tail = str(serial_src.get("tail") or "")
        safe_tail = redact_console(raw_tail, max_chars=limit) if limit else ""
        comparable_tail = raw_tail[-limit:] if limit else ""
        if serial_src.get("available"):
            serial_out = {
                "available": True,
                "bytes": int(serial_src.get("bytes") or 0),
                "returned_bytes": min(int(serial_src.get("returned_bytes") or 0), limit),
                "tail": safe_tail,
                "redacted": bool(serial_src.get("redacted")) or safe_tail != comparable_tail,
                "redaction": CONSOLE_REDACTION_NOTE,
            }
        else:
            serial_out = {
                **empty_serial,
                "reason": serial_src.get("reason") or "serial console unavailable",
            }
        return _result(
            status="candidate",
            correlated=True,
            confidence="candidate",
            match_basis=["time_window_overlap", "guest_port_match"],
            reason=None,
            note=(
                "candidate correlation only: the session overlaps the active VM window and "
                "its sensor port matches a guest forward; the serial console is one-way and "
                "this does not prove the same attacker operated the VM or guest"
            ),
            serial=serial_out,
            vm=vm,
            matched_forwards=matched_forwards,
            vm_window=vm_window,
        )

    if overlap:
        return _result(
            status="time_window_only",
            correlated=False,
            confidence="none",
            match_basis=["time_window_overlap"],
            reason="guest port does not match any active VM forward",
            note=(
                "time-window overlap only: the sensor port does not match an active VM "
                "forward, so the guest serial excerpt is not attached"
            ),
            serial={**empty_serial, "reason": "guest port does not match any active VM forward"},
            vm=vm,
            vm_window=vm_window,
        )

    return _result(
        status="not_correlated",
        correlated=False,
        confidence="none",
        match_basis=["guest_port_match"] if port_match else [],
        reason="session outside the active VM time window",
        note="session does not overlap the active high-interaction VM session",
        serial={**empty_serial, "reason": "session outside the active VM time window"},
        vm=vm,
        matched_forwards=matched_forwards,
        vm_window=vm_window,
    )


def correlate_session_with_vm(
    *,
    started_at: str | None,
    ended_at: str | None = None,
    sensor_type: str | None = None,
    sensor_port: int | None = None,
    max_bytes: int = SERIAL_TAIL_DEFAULT_BYTES,
) -> dict[str, Any]:
    """Read VM telemetry and return a candidate session correlation."""
    telemetry = get_telemetry(max_bytes=max_bytes)
    return build_session_correlation(
        telemetry,
        started_at=started_at,
        ended_at=ended_at,
        sensor_type=sensor_type,
        sensor_port=sensor_port,
        max_bytes=max_bytes,
    )


def reset_manager_for_tests() -> None:
    """Test hook: stop the global manager without touching unrelated work."""
    manager.cleanup_all()
    manager._last_stop_reason = None
