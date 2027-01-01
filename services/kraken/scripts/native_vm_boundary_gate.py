#!/usr/bin/env python3
"""Negative boundary, reset, concurrency and timeout gate for Kraken's VM runtime.

This operator script runs on a Linux/KVM host (for example WSL2 Ubuntu with
``/dev/kvm``) and uses the real ``QemuKvmRuntime`` with an approved golden image
and manifest.  It executes only authorized benign probes and cleans up every
session it creates.  It never touches an existing VM or CAPE image.

It proves:
- the guest has only loopback, no host-shared filesystem, no host-share
  filesystem types, no unbounded process/file limits and bounded RAM/CPU;
- a persisted marker from session A is absent in a fresh session B;
- two concurrent sessions run with ``max_concurrent=2`` and a third request is
  rejected;
- a session that outlives the runtime TTL is terminated and cleaned up;
- the golden image SHA-256 is unchanged and no session/process remains.

The script writes raw JSON evidence for the claim matrix and release review.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SAMPLE_A = """#!/bin/sh
set -eu
echo "KRAKEN_BOUNDARY_SAMPLE_A marker write"
dd if=/dev/zero of=/var/tmp/kraken-boundary-marker bs=1M count=4 2>/dev/null
grep -m1 "Max processes" /proc/self/limits || true
echo "KRAKEN_BOUNDARY_SAMPLE_A_DONE"
"""

SAMPLE_B = """#!/bin/sh
set -eu
if [ -e /var/tmp/kraken-boundary-marker ]; then
  echo "KRAKEN_RESET_MARKER_PRESENT" >&2
  exit 3
fi
echo "KRAKEN_RESET_MARKER_ABSENT"
"""

SAMPLE_CONCURRENT = """#!/bin/sh
set -eu
sleep 0.6
echo "KRAKEN_CONCURRENT_SAMPLE_DONE"
"""

SAMPLE_TTL = """#!/bin/sh
set -eu
echo "KRAKEN_TTL_SAMPLE_STARTED"
sleep 30
echo "KRAKEN_TTL_SAMPLE_FINISHED"
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def make_sample(work_dir: Path, name: str, content: str) -> tuple[Path, str]:
    samples = work_dir / "samples"
    samples.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = samples / name
    path.write_text(content, encoding="utf-8")
    try:
        path.chmod(0o700)
    except OSError:
        pass
    return path, sha256_file(path)


def read_proc_cmdline(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return ""
    return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()


def read_proc_rss_kb(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0


def read_proc_fd_sockets(pid: int) -> int:
    count = 0
    try:
        for entry in Path(f"/proc/{pid}/fd").iterdir():
            try:
                target = os.readlink(entry)
            except OSError:
                continue
            if target.startswith("socket:["):
                count += 1
    except OSError:
        pass
    return count


def qemu_process_snapshot(runtime: Any, session_id: str, memory_mb: int, cpus: int) -> Dict[str, Any]:
    pids = runtime._session_processes(session_id) if hasattr(runtime, "_session_processes") else []
    result: Dict[str, Any] = {
        "pids": pids,
        "qemu_pid": None,
        "max_rss_kb": 0,
        "socket_fd_count": 0,
        "cmdline_ok": False,
        "qemu_cmdline": "",
    }
    for pid in pids:
        cmd = read_proc_cmdline(pid)
        if "qemu-system-x86_64" not in cmd:
            continue
        rss = read_proc_rss_kb(pid)
        sockets = read_proc_fd_sockets(pid)
        result["max_rss_kb"] = max(result["max_rss_kb"], rss)
        result["socket_fd_count"] = max(result["socket_fd_count"], sockets)
        if rss >= int(result.get("selected_rss_kb") or 0):
            result["selected_rss_kb"] = rss
            result["qemu_pid"] = pid
            result["qemu_cmdline"] = cmd[:2000]
            result["cmdline_ok"] = all(
                token in cmd
                for token in (
                    "-nic none",
                    "-sandbox on,obsolete=deny",
                    f"-m {memory_mb}M",
                    f"-smp {cpus}",
                )
            ) and not any(token in cmd for token in ("-virtfs", "-fsdev", "virtiofs"))
    result.pop("selected_rss_kb", None)
    return result


def leftover_qemu_pids() -> List[int]:
    pids: List[int] = []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return pids
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        cmd = read_proc_cmdline(int(entry.name))
        if "qemu-system-x86_64" in cmd and "kraken-native-" in cmd:
            pids.append(int(entry.name))
    return sorted(pids)


async def start_session(runtime: Any, request_cls: Any, sample: Path, sample_sha: str, job_id: str, timeout_s: float) -> str:
    created = await runtime.create_session(
        request_cls(
            job_id=job_id,
            sample_sha256=sample_sha,
            filename=sample.name,
            timeout_s=timeout_s,
            profile="dynamic_analysis",
        )
    )
    session_id = str(created["session_id"])
    await runtime.stage_sample(session_id, str(sample), sample_sha)
    started = await runtime.start(session_id)
    if started.get("state") != "running":
        raise RuntimeError(f"session {session_id} did not start: {started}")
    return session_id


async def wait_session(runtime: Any, session_id: str, wait_timeout_s: float, *, profile: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    deadline = time.monotonic() + wait_timeout_s
    last: Dict[str, Any] = {}
    states: List[str] = []
    while time.monotonic() < deadline:
        last = await runtime.poll(session_id)
        state = str(last.get("state") or "")
        if not states or states[-1] != state:
            states.append(state)
        if profile is not None and state == "running":
            snap = qemu_process_snapshot(
                runtime,
                session_id,
                int(profile["memory_mb"]),
                int(profile["cpus"]),
            )
            if snap["pids"]:
                profile["snapshot"] = snap
                profile["max_rss_kb"] = max(int(profile.get("max_rss_kb") or 0), int(snap.get("max_rss_kb") or 0))
                profile["socket_fd_count"] = max(
                    int(profile.get("socket_fd_count") or 0), int(snap.get("socket_fd_count") or 0)
                )
                profile["cmdline_ok"] = bool(profile.get("cmdline_ok")) or bool(snap.get("cmdline_ok"))
        if state in ("completed", "failed", "cancelled"):
            break
        await asyncio.sleep(0.1)
    else:
        last = await runtime.poll(session_id)
    last["states_observed"] = states
    return last


def behavior_text(evidence: Dict[str, Any]) -> str:
    parts: List[str] = []
    for item in evidence.get("behavior") or []:
        if isinstance(item, dict):
            parts.append(str(item.get("text") or ""))
    return "\n".join(parts)


async def run(args: argparse.Namespace) -> int:
    service_root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(service_root))
    from types import SimpleNamespace
    from app.services.qemu_vm_runtime import QemuKvmRuntime, QemuRuntimeError

    RuntimeSessionRequest = SimpleNamespace

    work_dir = Path(args.work_dir).resolve()
    base_image = Path(args.base_image).resolve()
    manifest = Path(args.manifest).resolve()
    evidence_path = Path(args.evidence_output).resolve()
    work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    runtime_work = work_dir / "runtime"
    timeout_work = work_dir / "timeout-runtime"
    base_sha_before = sha256_file(base_image)
    samples = {
        "a": make_sample(work_dir, "boundary_a.sh", SAMPLE_A),
        "b": make_sample(work_dir, "boundary_b.sh", SAMPLE_B),
        "concurrent": make_sample(work_dir, "boundary_concurrent.sh", SAMPLE_CONCURRENT),
        "ttl": make_sample(work_dir, "boundary_ttl.sh", SAMPLE_TTL),
    }
    memory_mb = int(args.memory_mb)
    cpus = int(args.cpus)
    runtime = QemuKvmRuntime(
        work_dir=runtime_work,
        base_image=base_image,
        manifest_path=manifest,
        max_concurrent=2,
        max_timeout_s=60,
        ttl_s=60,
        memory_mb=memory_mb,
        cpus=cpus,
        max_overlay_mb=args.max_overlay_mb,
    )
    timeout_runtime = QemuKvmRuntime(
        work_dir=timeout_work,
        base_image=base_image,
        manifest_path=manifest,
        max_concurrent=1,
        max_timeout_s=2,
        ttl_s=2,
        memory_mb=memory_mb,
        cpus=1,
        max_overlay_mb=args.max_overlay_mb,
    )
    evidence: Dict[str, Any] = {
        "schema": 1,
        "started_at": utc_now(),
        "finished_at": None,
        "result": "fail",
        "host": {
            "platform": platform.platform(),
            "python": sys.version.split()[0],
            "kernel": platform.release(),
            "kvm_device": "/dev/kvm",
        },
        "config": {
            "memory_mb": memory_mb,
            "cpus": cpus,
            "max_concurrent": 2,
            "ttl_s": 60,
            "timeout_runtime_ttl_s": 2,
            "max_overlay_mb": int(args.max_overlay_mb),
        },
        "samples": {
            key: {"name": path.name, "sha256": sha, "size": path.stat().st_size}
            for key, (path, sha) in samples.items()
        },
        "preflight": None,
        "checks": {},
        "sessions": {},
        "base_image": {"path": str(base_image), "sha256_before": base_sha_before, "sha256_after": None},
    }
    checks: Dict[str, Any] = evidence["checks"]
    cleanup_results: Dict[str, Any] = {}
    started_total = time.monotonic()
    try:
        evidence["preflight"] = await runtime.preflight()
        if evidence["preflight"].get("status") != "available":
            raise RuntimeError(f"preflight not available: {evidence['preflight'].get('reasons')}")
        checks["preflight_available"] = True

        # Session A: boundary observations, resource caps, persisted marker.
        session_a_dir = None
        cleanup_a: Dict[str, Any] = {}
        profile_a: Dict[str, Any] = {"memory_mb": memory_mb, "cpus": cpus}
        t0 = time.monotonic()
        session_a = None
        try:
            session_a = await start_session(
                runtime, RuntimeSessionRequest, samples["a"][0], samples["a"][1], "boundary-a", 20.0
            )
            session_a_dir = runtime_work / "sessions" / session_a
            last = await wait_session(runtime, session_a, 45.0, profile=profile_a)
            if last.get("state") != "completed":
                raise RuntimeError(f"session A ended {last.get('state')}: {last.get('reason')}")
            ev_a = await runtime.collect_evidence(session_a)
            evidence["sessions"]["boundary_a"] = {
                "session_id": session_a,
                "lifecycle": last,
                "evidence": ev_a,
                "qemu_process": profile_a,
                "elapsed_s": round(time.monotonic() - t0, 2),
            }
            boundary = ev_a.get("host_boundary") or {}
            resources = ev_a.get("guest_resources") or {}
            probes = ev_a.get("egress_probes") or []
            checks["network_loopback_only"] = ev_a.get("guest_network_devices") == ["lo"]
            checks["egress_probes_count_ge_7"] = len(probes) >= 7
            checks["all_egress_blocked"] = bool(probes) and all(p.get("blocked") is True for p in probes)
            checks["host_shared_mounts_empty"] = boundary.get("shared_mounts") == []
            checks["host_share_fstypes_absent"] = not boundary.get("host_share_fstypes_present")
            checks["host_block_devices_bounded"] = 0 < len(boundary.get("block_devices") or []) <= 4
            checks["sample_run_as_nobody"] = ev_a.get("sample_run_as") == "nobody"
            checks["sample_executed"] = ev_a.get("sample_executed") is True
            checks["sample_sha256"] = ev_a.get("sample_sha256") == samples["a"][1]
            checks["verdict_unknown"] = ev_a.get("verdict") == "unknown"
            checks["marker_probe_stdout"] = "KRAKEN_BOUNDARY_SAMPLE_A_DONE" in behavior_text(ev_a)
            checks["guest_memory_matches_cap"] = bool(resources.get("memory_total_kb")) and (
                int(resources.get("memory_total_kb") or 0) >= int(memory_mb * 1024 * 0.70)
            )
            checks["guest_cpu_matches_cap"] = resources.get("cpu_count") == cpus
            checks["guest_pid_limit_bounded"] = resources.get("sample_max_pids") == 64
            checks["guest_file_limit_bounded"] = resources.get("sample_max_file_mb") == 64
            checks["qemu_cmdline_isolated"] = bool(profile_a.get("cmdline_ok"))
            checks["qemu_no_network_sockets"] = int(profile_a.get("socket_fd_count") or 0) == 0
            checks["qemu_rss_bounded"] = 0 < int(profile_a.get("max_rss_kb") or 0) <= (memory_mb + 512) * 1024
            checks["sample_exit_code_zero"] = ev_a.get("sample_exit_code") == 0
        finally:
            if session_a:
                cleanup_a = await runtime.cleanup(session_a)
                cleanup_results["boundary_a"] = cleanup_a
                checks["cleanup_a_verified"] = cleanup_a.get("verified") is True and not cleanup_a.get("residuals")
                checks["session_a_dir_removed"] = bool(session_a_dir) and not session_a_dir.exists()

        # Session B: the marker written by A must be absent on a fresh overlay.
        session_b = None
        session_b_dir = None
        cleanup_b: Dict[str, Any] = {}
        try:
            session_b = await start_session(
                runtime, RuntimeSessionRequest, samples["b"][0], samples["b"][1], "boundary-b", 20.0
            )
            session_b_dir = runtime_work / "sessions" / session_b
            last_b = await wait_session(runtime, session_b, 45.0)
            if last_b.get("state") != "completed":
                raise RuntimeError(f"session B ended {last_b.get('state')}: {last_b.get('reason')}")
            ev_b = await runtime.collect_evidence(session_b)
            evidence["sessions"]["boundary_b"] = {"session_id": session_b, "lifecycle": last_b, "evidence": ev_b}
            checks["reset_marker_absent"] = "KRAKEN_RESET_MARKER_ABSENT" in behavior_text(ev_b)
            checks["reset_overlay_fresh"] = int((ev_b.get("runtime_observations") or {}).get("overlay_bytes") or 0) > 0
        finally:
            if session_b:
                cleanup_b = await runtime.cleanup(session_b)
                cleanup_results["boundary_b"] = cleanup_b
                checks["cleanup_b_verified"] = cleanup_b.get("verified") is True and not cleanup_b.get("residuals")
                checks["session_b_dir_removed"] = bool(session_b_dir) and not session_b_dir.exists()

        # Two real concurrent sessions and reject a third.
        concurrent_ids: List[str] = []
        concurrent_results: List[Dict[str, Any]] = []
        try:
            first = await start_session(
                runtime, RuntimeSessionRequest, samples["concurrent"][0], samples["concurrent"][1], "boundary-c1", 20.0
            )
            concurrent_ids.append(first)
            second = await start_session(
                runtime, RuntimeSessionRequest, samples["concurrent"][0], samples["concurrent"][1], "boundary-c2", 20.0
            )
            concurrent_ids.append(second)
            third_rejected = False
            third_reason = ""
            try:
                await runtime.create_session(
                    RuntimeSessionRequest(
                        job_id="boundary-c3",
                        sample_sha256=samples["concurrent"][1],
                        filename=samples["concurrent"][0].name,
                        timeout_s=20.0,
                        profile="dynamic_analysis",
                    )
                )
            except QemuRuntimeError as exc:
                third_rejected = "maximum concurrent" in str(exc)
                third_reason = str(exc)
            checks["third_concurrent_session_rejected"] = third_rejected
            evidence["sessions"]["concurrency"] = {
                "session_ids": list(concurrent_ids),
                "third_rejection": third_reason,
            }
            for sid in concurrent_ids:
                last_c = await wait_session(runtime, sid, 45.0)
                entry: Dict[str, Any] = {"session_id": sid, "lifecycle": last_c}
                if last_c.get("state") == "completed":
                    ev_c = await runtime.collect_evidence(sid)
                    entry["evidence_ok"] = ev_c.get("sample_executed") is True and ev_c.get("verdict") == "unknown"
                concurrent_results.append(entry)
            evidence["sessions"]["concurrency"]["runs"] = concurrent_results
            checks["two_concurrent_sessions_completed"] = (
                len(concurrent_results) == 2
                and all(r.get("lifecycle", {}).get("state") == "completed" for r in concurrent_results)
            )
        finally:
            cleanups = []
            for sid in concurrent_ids:
                cleanups.append(await runtime.cleanup(sid))
            cleanup_results["concurrent"] = cleanups
            checks["concurrent_cleanup_verified"] = bool(cleanups) and all(
                c.get("verified") is True and not c.get("residuals") for c in cleanups
            )

        # TTL timeout: the runtime must kill and clean a session that does not finish.
        ttl_id = None
        ttl_cleanup: Dict[str, Any] = {}
        try:
            ttl_id = await start_session(
                timeout_runtime, RuntimeSessionRequest, samples["ttl"][0], samples["ttl"][1], "boundary-ttl", 2.0
            )
            last_t = await wait_session(timeout_runtime, ttl_id, 15.0)
            evidence["sessions"]["ttl_timeout"] = {"session_id": ttl_id, "lifecycle": last_t}
            checks["ttl_timeout_failed_closed"] = (
                last_t.get("state") == "failed" and "TTL" in str(last_t.get("reason") or "")
            )
        finally:
            if ttl_id:
                ttl_cleanup = await timeout_runtime.cleanup(ttl_id)
                cleanup_results["ttl_timeout"] = ttl_cleanup
                checks["ttl_cleanup_verified"] = ttl_cleanup.get("verified") is True and not ttl_cleanup.get("residuals")
                checks["ttl_session_dir_removed"] = not (timeout_work / "sessions" / ttl_id).exists()

        evidence["cleanup"] = cleanup_results
    except Exception as exc:
        evidence["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        base_sha_after = sha256_file(base_image)
        evidence["base_image"]["sha256_after"] = base_sha_after
        checks["base_image_unchanged"] = base_sha_before == base_sha_after
        checks["no_session_dirs_left"] = not any(
            p.is_dir()
            for root in (runtime_work / "sessions", timeout_work / "sessions")
            if root.is_dir()
            for p in root.iterdir()
        )
        leftover_pids = leftover_qemu_pids()
        checks["no_qemu_processes_left"] = not leftover_pids
        evidence["leftover_qemu_pids"] = leftover_pids
        evidence["finished_at"] = utc_now()
        evidence["duration_s"] = round(time.monotonic() - started_total, 2)
        evidence["result"] = "pass" if checks and all(bool(v) for v in checks.values()) else "fail"
        write_json(evidence_path, evidence)
    print(json.dumps({
        "result": evidence["result"],
        "duration_s": evidence["duration_s"],
        "checks": checks,
        "evidence": str(evidence_path),
    }, indent=2))
    return 0 if evidence["result"] == "pass" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Kraken native VM boundary/reset/concurrency gate")
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--base-image", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--evidence-output", required=True)
    parser.add_argument("--memory-mb", type=int, default=512)
    parser.add_argument("--cpus", type=int, default=1)
    parser.add_argument("--max-overlay-mb", type=int, default=1024)
    args = parser.parse_args()
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
