#!/usr/bin/env python3
"""Disposable live probe for the Deception high-interaction KVM VM runtime.

Run on a Linux host with KVM access and ``qemu-system-x86_64``/``qemu-img``
installed (for example as root in WSL). It starts ONE disposable QEMU guest
from a read-only qcow2 backing image in a temporary work directory, reads the
QMP serial ring buffer, exercises the session/VM candidate correlation, then
stops the VM and removes every runtime file. The base image is never modified.

The probe stubs only ``app.core.config`` (pydantic-settings is not required on
the probe host) and ``psutil`` when missing, so the real runtime module code is
exercised. It prints one JSON document and exits non-zero on any failed check.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASE = "/var/lib/kraken-native-gate/base/ubuntu-24.04-minimal-cloudimg-amd64.img"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _install_stubs(work_dir: Path, base_image: Path, ttl: int) -> None:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    settings = SimpleNamespace(
        DATA_DIR=str(work_dir),
        DECEPTION_VM_ENABLED=True,
        DECEPTION_VM_BASE_IMAGE=str(base_image),
        DECEPTION_VM_SEED_ISO="",
        DECEPTION_VM_WORK_DIR=str(work_dir),
        DECEPTION_VM_MEMORY_MB=1024,
        DECEPTION_VM_CPUS=1,
        DECEPTION_VM_TTL_SECONDS=max(10, min(ttl, 900)),
        DECEPTION_VM_GUEST_PORT=22,
        DECEPTION_VM_EXTRA_PORTS="3389",
        DECEPTION_VM_BIND_HOST="127.0.0.1",
    )
    config_mod = types.ModuleType("app.core.config")
    config_mod.settings = settings
    sys.modules["app.core.config"] = config_mod
    try:
        import psutil  # noqa: F401
    except ImportError:
        psutil_mod = types.ModuleType("psutil")
        psutil_mod.virtual_memory = lambda: SimpleNamespace(available=8 * 1024 ** 3)
        sys.modules["psutil"] = psutil_mod


def _proc_cmdline(pid: int | None) -> str:
    if not isinstance(pid, int):
        return ""
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="ignore").replace("\x00", " ").strip()
    except OSError:
        return ""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-image", default=DEFAULT_BASE)
    parser.add_argument("--ttl", type=int, default=120)
    parser.add_argument("--boot-wait", type=float, default=12.0)
    parser.add_argument("--raw-out", default="")
    args = parser.parse_args()

    base = Path(args.base_image)
    result: dict = {"probe": "kvm_vm_disposable", "checks": [], "passed": False}
    if not base.is_file():
        result["error"] = f"base image not found: {base}"
        print(json.dumps(result, indent=2))
        return 1

    work_dir = Path(tempfile.mkdtemp(prefix="kraken-vm-probe-"))
    os.chmod(work_dir, 0o700)
    _install_stubs(work_dir, base, args.ttl)
    from app.core.redaction import redact_console
    from app.services import deception_vm

    # Keep the watchdog from deleting the instance directory before this probe
    # can read QEMU's stderr if the guest process exits early.
    deception_vm.WATCHDOG_POLL_SECONDS = 60.0
    # Use the module-level manager so get_telemetry()/get_status() observe the
    # same instance; a second manager would try stale-state recovery and stop
    # the live QEMU process.
    manager = deception_vm.manager
    vm_id = None
    base_sha_before = _sha256(base)
    try:
        status_before = deception_vm.get_status()
        result["preflight"] = {
            "available": status_before.get("available"),
            "status": status_before.get("status"),
            "reasons": status_before.get("reasons"),
        }
        result["checks"].append({
            "name": "preflight_enabled_and_available",
            "ok": bool(status_before.get("available")),
        })

        instance = manager.start(ttl_seconds=args.ttl)
        vm_id = instance["vm_id"]
        result["instance"] = {
            "vm_id": vm_id,
            "host": instance.get("host"),
            "port": instance.get("port"),
            "guest_port": instance.get("guest_port"),
            "forwards": instance.get("forwards"),
            "started_at": instance.get("started_at"),
            "expires_at": instance.get("expires_at"),
            "public_keys": sorted(instance.keys()),
        }
        private_keys = ("base_image", "overlay", "instance_dir", "stderr_log", "qmp_socket")
        result["checks"].append({
            "name": "public_instance_hides_host_paths",
            "ok": all(key not in instance for key in private_keys)
            and str(work_dir) not in json.dumps(instance),
        })

        state = json.loads((work_dir / deception_vm.STATE_FILE).read_text(encoding="utf-8"))
        cmdline = _proc_cmdline(state.get("pid"))
        stderr_path = work_dir / "instances" / vm_id / "qemu.stderr.log"
        last_stderr = ""
        time.sleep(1.0)
        if stderr_path.exists():
            last_stderr = stderr_path.read_text(encoding="utf-8", errors="ignore")[-2000:]
        live_flags = {
            "restrict_on": "restrict=on" in cmdline,
            "loopback_hostfwd": "hostfwd=tcp:127.0.0.1:" in cmdline,
            "no_wildcard_bind": "0.0.0.0" not in cmdline,
            "no_user_config": "-no-user-config" in cmdline,
            "sandbox_on": "-sandbox" in cmdline and "spawn=deny" in cmdline and "obsolete=deny" in cmdline,
            "no_virtfs_or_9p": "virtfs" not in cmdline and "9p" not in cmdline,
            "no_guest_agent": "qemu-guest-agent" not in cmdline,
        }
        result["qemu_flags"] = live_flags
        result["checks"].append({
            "name": "qemu_security_flags_live",
            "ok": all(live_flags.values()),
        })

        # Poll the serial ring buffer for a short while; an empty buffer is a
        # valid observation if the guest image does not log to ttyS0.
        deadline = time.monotonic() + max(0.0, args.boot_wait)
        telemetry = {"active": False, "available": False, "serial": {}}
        while time.monotonic() < deadline:
            if stderr_path.exists():
                last_stderr = stderr_path.read_text(encoding="utf-8", errors="ignore")[-2000:]
            if manager._proc is not None and manager._proc.poll() is not None:
                result["qemu_early_exit"] = manager._proc.returncode
                result["qemu_stderr_size"] = stderr_path.stat().st_size if stderr_path.exists() else -1
                break
            telemetry = deception_vm.get_telemetry(max_bytes=2048)
            if telemetry["serial"].get("available") and telemetry["serial"].get("bytes", 0) > 0:
                break
            time.sleep(1.0)
        serial = telemetry["serial"]
        live_status = deception_vm.get_status()
        result["qemu_stderr_excerpt"] = last_stderr[-1200:]
        result["live"] = {
            "active": telemetry.get("active"),
            "available": telemetry.get("available"),
            "qemu_status": (live_status.get("instance") or {}).get("qemu_status"),
            "serial_available": serial.get("available"),
            "serial_bytes": serial.get("bytes"),
            "serial_returned_bytes": serial.get("returned_bytes"),
            "serial_redacted": serial.get("redacted"),
            "serial_excerpt": (serial.get("tail") or "")[:400],
        }
        result["checks"].append({
            "name": "telemetry_active_serial_readable",
            "ok": bool(telemetry.get("active"))
            and bool(serial.get("available"))
            and isinstance(serial.get("tail"), str),
        })

        now = datetime.now(timezone.utc)
        candidate = deception_vm.build_session_correlation(
            telemetry,
            started_at=instance["started_at"],
            ended_at=now.isoformat(),
            sensor_type="rdp",
            sensor_port=3389,
        )
        wrong_port = deception_vm.build_session_correlation(
            telemetry,
            started_at=instance["started_at"],
            ended_at=now.isoformat(),
            sensor_type="ssh",
            sensor_port=2222,
        )
        old = now - timedelta(hours=3)
        outside = deception_vm.build_session_correlation(
            telemetry,
            started_at=old.isoformat(),
            ended_at=(old + timedelta(minutes=5)).isoformat(),
            sensor_type="rdp",
            sensor_port=3389,
        )
        candidate_text = json.dumps(candidate)
        result["correlation"] = {
            "candidate_status": candidate.get("status"),
            "candidate_correlated": candidate.get("correlated"),
            "candidate_confidence": candidate.get("confidence"),
            "candidate_match_basis": candidate.get("match_basis"),
            "candidate_serial_available": (candidate.get("serial") or {}).get("available"),
            "candidate_matched_guest_ports": [
                item.get("guest_port") for item in candidate.get("matched_forwards") or []
            ],
            "wrong_port_status": wrong_port.get("status"),
            "wrong_port_serial_attached": (wrong_port.get("serial") or {}).get("available"),
            "outside_status": outside.get("status"),
            "outside_serial_attached": (outside.get("serial") or {}).get("available"),
        }
        result["checks"].append({
            "name": "candidate_correlation_with_live_vm",
            "ok": candidate.get("status") == "candidate"
            and candidate.get("correlated") is True
            and candidate.get("confidence") == "candidate"
            and candidate.get("match_basis") == ["time_window_overlap", "guest_port_match"]
            and (candidate.get("serial") or {}).get("available") is True
            and 3389 in result["correlation"]["candidate_matched_guest_ports"]
            and str(work_dir) not in candidate_text
            and "base_image" not in candidate_text,
        })
        result["checks"].append({
            "name": "non_matching_port_and_window_do_not_attach_serial",
            "ok": wrong_port.get("status") == "time_window_only"
            and wrong_port.get("correlated") is False
            and (wrong_port.get("serial") or {}).get("available") is False
            and outside.get("status") == "not_correlated"
            and outside.get("correlated") is False
            and (outside.get("serial") or {}).get("available") is False,
        })

        redaction_sample = "\x1b[31mpass\x1b[0mword=probe-secret\x1b[0m mysql -uroot -pdbsecret"
        safe = redact_console(redaction_sample, max_chars=512)
        result["redaction"] = {
            "masked": "probe-secret" not in safe and "dbsecret" not in safe,
            "no_ansi": "\x1b[" not in safe,
            "has_marker": "password=***" in safe,
        }
        result["checks"].append({
            "name": "console_redaction_strips_ansi_and_secrets",
            "ok": all(result["redaction"].values()),
        })
    except Exception as exc:  # report failure honestly, still clean up
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if vm_id:
            try:
                stopped = manager.stop(vm_id=vm_id, reason="probe")
                result["stop"] = stopped
                result["checks"].append({
                    "name": "stop_cleans_instance_and_state",
                    "ok": bool(stopped.get("stopped"))
                    and bool(stopped.get("clean"))
                    and not (work_dir / "instances" / vm_id).exists()
                    and not (work_dir / deception_vm.STATE_FILE).exists(),
                })
            except Exception as exc:
                result["checks"].append({
                    "name": "stop_cleans_instance_and_state",
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}",
                })
        if manager is not None:
            try:
                manager.cleanup_all()
            except Exception:
                pass
        shutil.rmtree(work_dir, ignore_errors=True)
        base_sha_after = _sha256(base) if base.exists() else ""
        result["cleanup"] = {
            "work_dir_removed": not work_dir.exists(),
            "base_sha256_unchanged": base_sha_before == base_sha_after,
            "base_sha256": base_sha_after,
        }
        result["checks"].append({
            "name": "cleanup_removes_workdir_and_leaves_base_unchanged",
            "ok": result["cleanup"]["work_dir_removed"]
            and result["cleanup"]["base_sha256_unchanged"],
        })
        result["passed"] = bool(result["checks"]) and all(
            check["ok"] for check in result["checks"]
        ) and "error" not in result

    text = json.dumps(result, indent=2)
    if args.raw_out:
        Path(args.raw_out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
