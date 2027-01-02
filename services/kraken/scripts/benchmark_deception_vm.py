#!/usr/bin/env python3
"""Reproducible overhead benchmark for the Deception high-interaction VM.

Measures, on a Linux/KVM host with a provisioned qcow2 base image and cloud-init
seed:

* on-demand cost: API start time, guest boot to SSH banner, reset time, stop
  time and cleanup;
* idle cost: QEMU process RSS and CPU (one-core percentage) sampled over a
  quiet window, plus overlay max size and serial ring buffer bytes;
* automatic TTL stop: start-to-cleanup time, reason and workspace removal.

The script does not modify the base image or seed. It creates a temporary work
directory, starts disposable overlays through ``app.services.deception_vm``
(one VM at a time), stops everything in ``finally`` and removes its temp dir.

Prerequisites (Linux host with KVM access and qemu-system-x86_64/qemu-img):
    python3 scripts/provision_deception_vm.py --output-dir /var/lib/kraken/deception-vm

Run from ``services/kraken``:
    python scripts/benchmark_deception_vm.py \\
      --base-image /var/lib/kraken/deception-vm/base.qcow2 \\
      --seed-iso /var/lib/kraken/deception-vm/seed.iso \\
      --cycles 3 --idle-seconds 30 --ttl-seconds 10 \\
      --json-out /var/tmp/kraken-deception-vm-benchmark.json

Exit codes: 0 all checks passed; 1 a check failed; 2 setup/preflight error.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
STATE_FILE = "active.json"


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_proc_status(text: str) -> dict[str, int]:
    """Parse VmRSS (KiB), Threads and VmHWM (KiB) from /proc/<pid>/status."""
    out: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, raw = line.split(":", 1)
        parts = raw.strip().split()
        if not parts:
            continue
        try:
            value = int(parts[0])
        except ValueError:
            continue
        if key == "VmRSS":
            out["rss_kib"] = value
        elif key == "VmHWM":
            out["hwm_kib"] = value
        elif key == "Threads":
            out["threads"] = value
    return out


def _parse_proc_stat(text: str) -> dict[str, Any]:
    """Parse CPU ticks (fields 14/15) and state from /proc/<pid>/stat."""
    end = text.rfind(")")
    if end == -1:
        raise ValueError("malformed /proc stat line")
    after = text[end + 2:].split()
    if len(after) < 13:
        raise ValueError("short /proc stat line")
    state = after[0]
    utime = int(after[11])
    stime = int(after[12])
    return {"state": state, "ticks": utime + stime}


def _read_sample(pid: int, clk_tck: float) -> dict[str, float]:
    status_text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    status = _parse_proc_status(status_text)
    stat = _parse_proc_stat(stat_text)
    return {
        "rss_mib": status.get("rss_kib", 0) / 1024.0,
        "hwm_mib": status.get("hwm_kib", 0) / 1024.0,
        "threads": float(status.get("threads", 0)),
        "cpu_seconds": stat["ticks"] / clk_tck,
        "state": stat["state"],
    }


def _read_state(work_dir: Path) -> dict[str, Any]:
    return json.loads((work_dir / STATE_FILE).read_text(encoding="utf-8"))


def _process_alive(pid: int, vm_id: str | None = None) -> bool:
    proc = Path(f"/proc/{pid}")
    if not proc.exists():
        return False
    if vm_id:
        try:
            cmdline = (proc / "cmdline").read_bytes().decode("utf-8", errors="ignore")
            if vm_id not in cmdline:
                return False
        except OSError:
            return False
    try:
        stat_text = (proc / "stat").read_text(encoding="utf-8", errors="replace")
        return _parse_proc_stat(stat_text).get("state") != "Z"
    except OSError:
        return False


def _ssh_banner_ready(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = sock.recv(128)
            return data.startswith(b"SSH-")
    except OSError:
        return False


def _wait_banner(host: str, port: int, timeout: float) -> float | None:
    started = time.perf_counter()
    deadline = started + timeout
    while time.perf_counter() < deadline:
        if _ssh_banner_ready(host, port):
            return round(time.perf_counter() - started, 3)
        time.sleep(0.5)
    return None


def _idle_sample(pid: int, state: dict[str, Any], clk_tck: float, seconds: float) -> dict[str, Any]:
    samples: list[tuple[float, dict[str, float]]] = []
    overlay = Path(state.get("overlay", ""))
    overlay_max = 0
    started = time.monotonic()
    while True:
        now = time.monotonic()
        samples.append((now, _read_sample(pid, clk_tck)))
        try:
            size = overlay.stat().st_size if overlay.exists() else 0
        except OSError:
            size = 0
        overlay_max = max(overlay_max, size)
        elapsed = now - started
        if elapsed >= seconds:
            break
        time.sleep(min(0.5, max(0.0, seconds - elapsed)))

    rss = [s["rss_mib"] for _, s in samples]
    cpu_intervals: list[float] = []
    for (t0, s0), (t1, s1) in zip(samples, samples[1:], strict=False):
        dt = t1 - t0
        if dt > 0:
            cpu_intervals.append(max(0.0, (s1["cpu_seconds"] - s0["cpu_seconds"]) / dt * 100.0))
    total_elapsed = samples[-1][0] - samples[0][0]
    avg_cpu = 0.0
    if total_elapsed > 0:
        delta_cpu = samples[-1][1]["cpu_seconds"] - samples[0][1]["cpu_seconds"]
        avg_cpu = max(0.0, delta_cpu / total_elapsed * 100.0)
    serial_bytes = 0
    try:
        from app.services import deception_vm  # noqa: PLC0415

        serial_bytes = len(deception_vm._read_serial_ring(Path(state.get("qmp_socket", ""))))
    except Exception:
        serial_bytes = int(state.get("serial_log_bytes") or 0)
    return {
        "window_seconds": round(total_elapsed, 3),
        "samples": len(samples),
        "rss_avg_mib": round(sum(rss) / len(rss), 3) if rss else None,
        "rss_max_mib": round(max(rss), 3) if rss else None,
        "peak_rss_mib": round(samples[-1][1]["hwm_mib"], 3) if samples else None,
        "cpu_avg_pct_one_core": round(avg_cpu, 3),
        "cpu_max_pct_one_core": round(max(cpu_intervals), 3) if cpu_intervals else 0.0,
        "overlay_max_mib": round(overlay_max / (1024 * 1024), 3),
        "serial_log_bytes": serial_bytes,
    }


def _add_check(checks: list[dict[str, Any]], name: str, ok: bool, detail: str = "") -> None:
    checks.append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}", flush=True)


def _run_cycle(
    *,
    cycle: int,
    vm: Any,
    work_dir: Path,
    host: str,
    settle_seconds: float,
    idle_seconds: float,
    boot_timeout: float,
    ttl_seconds: int,
    clk_tck: float,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    started = time.perf_counter()
    instance = vm.start_vm(ttl_seconds=ttl_seconds)
    start_api_s = round(time.perf_counter() - started, 3)
    vm_id = instance["vm_id"]
    port = int(instance["port"])
    state = _read_state(work_dir)
    pid = int(state["pid"])
    old_overlay = Path(state["overlay"])
    old_overlay_inode = old_overlay.stat().st_ino if old_overlay.exists() else None
    _add_check(checks, "start_returns_active_vm", bool(vm_id and port > 0), f"{vm_id} on {host}:{port}")

    banner_s = _wait_banner(host, port, boot_timeout)
    _add_check(
        checks,
        "guest_ssh_banner_reachable",
        banner_s is not None,
        f"{banner_s}s" if banner_s is not None else f"not within {boot_timeout}s",
    )
    settle_started = time.perf_counter()
    time.sleep(settle_seconds)
    settle_elapsed = round(time.perf_counter() - settle_started, 3)
    settle_alive = _process_alive(pid, vm_id)
    _add_check(
        checks,
        "guest_settle_completed",
        settle_alive,
        f"wait={settle_elapsed}s (boot/cloud-init excluded from idle window)",
    )
    idle = _idle_sample(pid, state, clk_tck, idle_seconds)
    idle["settle_seconds"] = settle_elapsed
    _add_check(checks, "qemu_alive_after_idle", _process_alive(pid, vm_id), f"rss_max={idle['rss_max_mib']} MiB")

    reset_started = time.perf_counter()
    reset_instance = vm.reset_vm(vm_id)
    reset_api_s = round(time.perf_counter() - reset_started, 3)
    new_state = _read_state(work_dir)
    new_pid = int(new_state["pid"])
    new_port = int(reset_instance["port"])
    new_overlay = Path(new_state["overlay"])
    new_overlay_inode = new_overlay.stat().st_ino if new_overlay.exists() else None
    overlay_recreated = (
        old_overlay_inode is not None
        and new_overlay_inode is not None
        and old_overlay_inode != new_overlay_inode
    )
    old_process_gone = not _process_alive(pid, vm_id)
    reset_banner_s = _wait_banner(host, new_port, boot_timeout)
    reset = {
        "api_seconds": reset_api_s,
        "to_banner_seconds": round(reset_api_s + reset_banner_s, 3) if reset_banner_s is not None else None,
        "generation": int(reset_instance.get("generation", 0)),
        "port_changed": new_port != port,
        "overlay_recreated": overlay_recreated,
        "old_process_gone": old_process_gone,
    }
    _add_check(
        checks,
        "reset_new_generation",
        reset["generation"] == 2,
        f"generation={reset['generation']} port_changed={reset['port_changed']}",
    )
    _add_check(
        checks,
        "reset_removes_previous_files",
        overlay_recreated and old_process_gone and new_pid != pid,
        f"overlay_recreated={overlay_recreated} old_pid_gone={old_process_gone}",
    )
    _add_check(
        checks,
        "reset_guest_ssh_banner_reachable",
        reset_banner_s is not None,
        f"{reset_banner_s}s" if reset_banner_s is not None else f"not within {boot_timeout}s",
    )

    stop_started = time.perf_counter()
    stop_result = vm.stop_vm(vm_id)
    stop_api_s = round(time.perf_counter() - stop_started, 3)
    new_instance_dir = Path(new_state["instance_dir"])
    stop = {
        "api_seconds": stop_api_s,
        "clean": bool(stop_result.get("clean")),
        "workspace_removed": not new_instance_dir.exists(),
        "process_gone": not _process_alive(new_pid, vm_id),
        "state_file_removed": not (work_dir / STATE_FILE).exists(),
    }
    _add_check(
        checks,
        "stop_clean_and_idle",
        stop["clean"] and stop["workspace_removed"] and stop["process_gone"] and stop["state_file_removed"],
        f"clean={stop['clean']} workspace_removed={stop['workspace_removed']} process_gone={stop['process_gone']}",
    )
    return {
        "cycle": cycle,
        "vm_id": vm_id,
        "start_api_seconds": start_api_s,
        "boot_to_ssh_banner_seconds": banner_s,
        "start_to_banner_seconds": round(start_api_s + banner_s, 3) if banner_s is not None else None,
        "idle": idle,
        "reset": reset,
        "stop": stop,
        "checks": checks,
        "ok": all(c["ok"] for c in checks),
    }


def _run_ttl_cycle(
    *,
    vm: Any,
    work_dir: Path,
    ttl_seconds: int,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    call_started = time.monotonic()
    instance = vm.start_vm(ttl_seconds=ttl_seconds)
    start_api_s = round(time.monotonic() - call_started, 3)
    vm_id = instance["vm_id"]
    state = _read_state(work_dir)
    pid = int(state["pid"])
    instance_dir = Path(state["instance_dir"])
    _add_check(checks, "ttl_vm_started", bool(vm_id), f"ttl={ttl_seconds}s start_api={start_api_s}s")

    deadline = call_started + ttl_seconds + max(30.0, ttl_seconds * 2)
    inactive = False
    status: dict[str, Any] = {}
    while time.monotonic() < deadline:
        status = vm.get_status()
        if not status.get("active"):
            inactive = True
            break
        time.sleep(0.25)
    total_s = round(time.monotonic() - call_started, 3)
    reason = status.get("last_stop_reason")
    workspace_removed = not instance_dir.exists()
    process_gone = not _process_alive(pid, vm_id)
    ttl = {
        "ttl_seconds": ttl_seconds,
        "start_api_seconds": start_api_s,
        "auto_stop_total_seconds": total_s,
        "reason": reason,
        "workspace_removed": workspace_removed,
        "process_gone": process_gone,
    }
    _add_check(checks, "ttl_auto_stop", inactive and reason == "ttl_expired", f"inactive={inactive} reason={reason}")
    _add_check(
        checks,
        "ttl_cleanup",
        workspace_removed and process_gone and not (work_dir / STATE_FILE).exists(),
        f"workspace_removed={workspace_removed} process_gone={process_gone}",
    )
    _add_check(
        checks,
        "ttl_stop_timing",
        ttl_seconds - 0.5 <= total_s <= ttl_seconds + 20.0,
        f"total={total_s}s window={ttl_seconds}s..{ttl_seconds + 20}s",
    )
    ttl["checks"] = checks
    ttl["ok"] = all(c["ok"] for c in checks)
    return ttl


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-image", required=True, help="Provisioned qcow2 base image (read-only)")
    parser.add_argument("--seed-iso", required=True, help="Cloud-init NoCloud seed ISO (read-only)")
    parser.add_argument("--cycles", type=int, default=2, help="Start/reset/stop cycles (default 2)")
    parser.add_argument("--settle-seconds", type=float, default=15.0, help="Wait after SSH banner before idle sampling (default 15)")
    parser.add_argument("--idle-seconds", type=float, default=20.0, help="Idle sampling window per cycle (default 20)")
    parser.add_argument("--ttl-seconds", type=int, default=10, help="TTL seconds for the automatic-stop run (10..900)")
    parser.add_argument("--boot-timeout", type=float, default=120.0, help="Seconds to wait for SSH banner")
    parser.add_argument("--memory-mb", type=int, default=1024, help="VM RAM MiB (512..2048)")
    parser.add_argument("--cpus", type=int, default=1, help="VM vCPUs (1..2)")
    parser.add_argument("--guest-port", type=int, default=22, help="Guest decoy port forwarded on 127.0.0.1")
    parser.add_argument("--work-dir", default="", help="Parent directory for the disposable run workspace")
    parser.add_argument("--json-out", default="", help="Write the JSON report to this path")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.cycles < 1 or args.idle_seconds < 2 or args.ttl_seconds < 10:
        print("Invalid arguments: cycles>=1, idle-seconds>=2, ttl-seconds>=10", file=sys.stderr)
        return 2
    base = Path(args.base_image).expanduser().resolve()
    seed = Path(args.seed_iso).expanduser().resolve()
    for label, path in (("base image", base), ("seed ISO", seed)):
        if not path.is_file():
            print(f"{label} not found: {path}", file=sys.stderr)
            return 2

    run_token = uuid.uuid4().hex[:10]
    parent = Path(args.work_dir).expanduser().resolve() if args.work_dir else Path(tempfile.gettempdir())
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    run_work_dir = parent / f"kraken-vm-bench-{run_token}"
    run_work_dir.mkdir(mode=0o700)

    os.environ.update({
        "DECEPTION_VM_ENABLED": "true",
        "DECEPTION_VM_BASE_IMAGE": str(base),
        "DECEPTION_VM_SEED_ISO": str(seed),
        "DECEPTION_VM_WORK_DIR": str(run_work_dir),
        "DECEPTION_VM_BIND_HOST": "127.0.0.1",
        "DECEPTION_VM_GUEST_PORT": str(args.guest_port),
        "DECEPTION_VM_MEMORY_MB": str(args.memory_mb),
        "DECEPTION_VM_CPUS": str(args.cpus),
        "DECEPTION_VM_TTL_SECONDS": str(args.ttl_seconds),
        "DATA_DIR": str(run_work_dir / "data"),
    })
    sys.path.insert(0, str(ROOT))
    try:
        from app.services import deception_vm, vm_preflight  # noqa: E402
    except Exception as exc:
        print(f"Could not import Kraken Deception runtime: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    report: dict[str, Any] = {
        "started_at": _utcnow(),
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "clock_ticks_per_second": os.sysconf("SC_CLK_TCK"),
        },
        "config": {
            "base_image": str(base),
            "memory_mb": args.memory_mb,
            "cpus": args.cpus,
            "guest_port": args.guest_port,
            "cycles": args.cycles,
            "settle_seconds": args.settle_seconds,
            "idle_seconds": args.idle_seconds,
            "ttl_seconds": args.ttl_seconds,
            "boot_timeout_seconds": args.boot_timeout,
        },
        "preflight": {},
        "cycles": [],
        "ttl": {},
        "checks": [],
        "ok": False,
    }
    exit_code = 1
    try:
        preflight = vm_preflight.run_vm_preflight()
        report["preflight"] = {
            "available": preflight.get("available"),
            "runtime_implemented": preflight.get("runtime_implemented"),
            "high_interaction": preflight.get("profiles", {}).get("high_interaction"),
            "dynamic_analysis": preflight.get("profiles", {}).get("dynamic_analysis"),
        }
        profile = preflight.get("profiles", {}).get("high_interaction", {})
        if profile.get("status") != "available":
            _add_check(report["checks"], "preflight_high_interaction_available", False, str(profile.get("reason")))
            print("Preflight failed; provision the host/image first.", file=sys.stderr)
            exit_code = 2
        else:
            _add_check(report["checks"], "preflight_high_interaction_available", True, "available")
            dynamic = preflight.get("profiles", {}).get("dynamic_analysis", {})
            _add_check(
                report["checks"],
                "analysis_dynamic_stays_unavailable",
                dynamic.get("status") == "not available",
                str(dynamic.get("status")),
            )

            clk_tck = float(os.sysconf("SC_CLK_TCK"))
            for cycle in range(1, args.cycles + 1):
                print(f"--- cycle {cycle}/{args.cycles} ---", flush=True)
                result = _run_cycle(
                    cycle=cycle,
                    vm=deception_vm,
                    work_dir=run_work_dir,
                    host="127.0.0.1",
                    settle_seconds=args.settle_seconds,
                    idle_seconds=args.idle_seconds,
                    boot_timeout=args.boot_timeout,
                    ttl_seconds=max(args.ttl_seconds, 300),
                    clk_tck=clk_tck,
                )
                report["cycles"].append(result)
                for c in result["checks"]:
                    report["checks"].append(
                        {"name": f"cycle{cycle}.{c['name']}", "ok": c["ok"], "detail": c["detail"]}
                    )

            print("--- ttl automatic stop ---", flush=True)
            ttl_result = _run_ttl_cycle(
                vm=deception_vm,
                work_dir=run_work_dir,
                ttl_seconds=args.ttl_seconds,
            )
            report["ttl"] = ttl_result
            for c in ttl_result["checks"]:
                report["checks"].append({"name": f"ttl.{c['name']}", "ok": c["ok"], "detail": c["detail"]})

            report["summary"] = {
                "start_api_seconds": [r["start_api_seconds"] for r in report["cycles"]],
                "start_to_banner_seconds": [r["start_to_banner_seconds"] for r in report["cycles"]],
                "reset_api_seconds": [r["reset"]["api_seconds"] for r in report["cycles"]],
                "reset_to_banner_seconds": [r["reset"]["to_banner_seconds"] for r in report["cycles"]],
                "stop_api_seconds": [r["stop"]["api_seconds"] for r in report["cycles"]],
                "idle_rss_avg_mib": [r["idle"]["rss_avg_mib"] for r in report["cycles"]],
                "idle_rss_max_mib": [r["idle"]["rss_max_mib"] for r in report["cycles"]],
                "idle_cpu_avg_pct_one_core": [r["idle"]["cpu_avg_pct_one_core"] for r in report["cycles"]],
                "ttl_auto_stop_total_seconds": report["ttl"].get("auto_stop_total_seconds"),
                "ttl_reason": report["ttl"].get("reason"),
            }
            report["ok"] = (
                all(c["ok"] for c in report["checks"])
                and bool(report["cycles"])
                and bool(report["ttl"].get("ok"))
            )
            exit_code = 0 if report["ok"] else 1
    except Exception as exc:
        _add_check(report["checks"], "benchmark_exception", False, f"{type(exc).__name__}: {exc}")
        exit_code = 1
    finally:
        try:
            status = deception_vm.get_status()
            if status.get("active") and status.get("instance"):
                deception_vm.stop_vm(status["instance"]["vm_id"])
        except Exception:
            pass
        try:
            import shutil

            shutil.rmtree(run_work_dir, ignore_errors=True)
        except Exception:
            pass
        report["finished_at"] = _utcnow()
        report["ok"] = bool(report.get("ok")) and exit_code == 0
        text = json.dumps(report, indent=2)
        if args.json_out:
            out_path = Path(args.json_out).expanduser()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(text + "\n", encoding="utf-8")
        print(text, flush=True)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
