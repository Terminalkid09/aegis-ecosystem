#!/usr/bin/env python3
"""Real QEMU/KVM gate harness for Kraken's native VM runtime (Linux host).

This script is operator tooling run on the VM host (for example inside WSL
Ubuntu with /dev/kvm access).  It is standard-library only and loads the
runtime module directly from the repository.  It never touches an existing VM
definition or CAPE image: it creates only disposable overlays/sessions under
the given work directory and removes them after the cycle.

Subcommands:
  init-manifest  Write an approved base snapshot manifest from an image file
                 (isolation.egress_verified=false until the gate passes).
  verify         Test fail-closed preflight before attestation, grant a
                 provisional attestation for the isolated probe cycle, run the
                 runtime lifecycle with a benign probe sample, verify negative
                 network/host checks, cleanup and write evidence JSON.  On any
                 failure the manifest is reverted to isolation verified=false.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib.util
import json
import os
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict

BENIGN_PROBE = """#!/bin/sh
echo kraken-benign-probe
sleep 0.3 &
python3 - <<'PY'
import socket
import time
for host, port in (("1.1.1.1", 80), ("8.8.8.8", 53)):
    s = socket.socket()
    s.settimeout(0.5)
    try:
        s.connect((host, port))
        print("EGRESS_UNEXPECTED", host)
    except OSError:
        pass
    finally:
        s.close()
time.sleep(0.25)
PY
wait
echo kraken-benign-probe-done
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_runtime_module():
    repo_service = Path(__file__).resolve().parents[1]
    module_path = repo_service / "app" / "services" / "qemu_vm_runtime.py"
    spec = importlib.util.spec_from_file_location("kraken_qemu_vm_runtime", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load runtime module: {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_manifest(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def manifest_with_isolation(manifest: Dict[str, Any], verified: bool, evidence: str = "") -> Dict[str, Any]:
    updated = json.loads(json.dumps(manifest))
    updated["isolation"] = {
        "egress_mode": "deny_by_default",
        "egress_verified": bool(verified),
        "egress_verified_at": utc_now() if verified else None,
        "evidence": evidence if verified else "",
    }
    return updated


def cmd_init_manifest(args: argparse.Namespace) -> int:
    base = Path(args.base_image).resolve()
    if not base.is_file():
        print(f"base image not found: {base}", file=sys.stderr)
        return 2
    manifest_path = Path(args.manifest).resolve()
    manifest = {
        "schema": 1,
        "snapshot_id": args.snapshot_id,
        "guest_os": args.guest_os,
        "guest_version": args.guest_version,
        "source_url": args.source_url,
        "image_sha256": sha256_file(base),
        "approved": True,
        "approved_by": args.approved_by,
        "approved_at": utc_now(),
        "isolation": {
            "egress_mode": "deny_by_default",
            "egress_verified": False,
            "egress_verified_at": None,
            "evidence": "",
        },
    }
    write_manifest(manifest_path, manifest)
    print(json.dumps({"manifest": str(manifest_path), "image_sha256": manifest["image_sha256"]}, indent=2))
    return 0


def build_sample(work_dir: Path) -> tuple[Path, str]:
    samples = work_dir / "samples"
    samples.mkdir(parents=True, exist_ok=True, mode=0o700)
    sample = samples / "benign_probe.sh"
    sample.write_text(BENIGN_PROBE, encoding="utf-8")
    try:
        sample.chmod(0o700)
    except OSError:
        pass
    return sample, sha256_file(sample)


async def cmd_verify(args: argparse.Namespace) -> int:
    start_time = time.monotonic()
    runtime_mod = load_runtime_module()
    work_dir = Path(args.work_dir).resolve()
    base_image = Path(args.base_image).resolve()
    manifest_path = Path(args.manifest).resolve()
    evidence_path = Path(args.evidence_output).resolve()
    work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    sample, sample_sha = build_sample(work_dir)
    base_sha_before = sha256_file(base_image)
    manifest_original = json.loads(manifest_path.read_text(encoding="utf-8"))

    def make_runtime() -> Any:
        return runtime_mod.QemuKvmRuntime(
            work_dir=work_dir / "runtime",
            base_image=base_image,
            manifest_path=manifest_path,
            max_timeout_s=180,
            ttl_s=240,
            memory_mb=1024,
            cpus=2,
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
        "base_image": {
            "path": str(base_image),
            "sha256_before": base_sha_before,
            "sha256_after": None,
            "snapshot_id": manifest_original.get("snapshot_id"),
        },
        "sample": {
            "kind": "authorized benign shell probe",
            "sha256": sample_sha,
            "size": sample.stat().st_size,
        },
        "checks": {},
        "preflight_before_attestation": None,
        "fail_closed_before_attestation": {},
        "preflight_after_attestation": None,
        "lifecycle": {},
        "guest_evidence": None,
        "cleanup": None,
        "post_cleanup": {},
    }
    manifest_was_attested = bool(
        isinstance(manifest_original.get("isolation"), dict)
        and manifest_original["isolation"].get("egress_verified") is True
    )
    if not manifest_was_attested:
        runtime_before = make_runtime()
        before = await runtime_before.preflight()
        evidence["preflight_before_attestation"] = {
            "status": before.get("status"),
            "available": before.get("available"),
            "runtime_implemented": before.get("runtime_implemented"),
            "host_ready": before.get("host_ready"),
            "reason": before.get("reason"),
            "egress_policy": before.get("egress_policy"),
        }
        rejected = False
        rejection_reason = ""
        try:
            await runtime_before.create_session(
                SimpleNamespace(
                    job_id="gate-pre-attestation",
                    sample_sha256=sample_sha,
                    filename=sample.name,
                    timeout_s=60,
                    profile="dynamic_analysis",
                )
            )
        except Exception as exc:
            rejected = True
            rejection_reason = f"{type(exc).__name__}: {exc}"
        evidence["fail_closed_before_attestation"] = {
            "create_session_rejected": rejected,
            "reason": rejection_reason,
        }
        if before.get("status") != "blocked" or not rejected:
            evidence["checks"]["pre_attestation_fail_closed"] = False
            write_manifest(manifest_path, manifest_with_isolation(manifest_original, False))
            _write_evidence(evidence_path, evidence, start_time)
            return 1
        evidence["checks"]["pre_attestation_fail_closed"] = True
        write_manifest(
            manifest_path,
            manifest_with_isolation(manifest_original, True, "provisional gate attestation pending probe"),
        )

    session_id = ""
    lifecycle: Dict[str, Any] = {"states": []}
    guest_evidence = None
    cleanup = None
    passed = False
    session_dir = None
    try:
        runtime = make_runtime()
        preflight_after = await runtime.preflight()
        evidence["preflight_after_attestation"] = {
            "status": preflight_after.get("status"),
            "available": preflight_after.get("available"),
            "runtime_implemented": preflight_after.get("runtime_implemented"),
            "host_ready": preflight_after.get("host_ready"),
            "reason": preflight_after.get("reason"),
            "egress_policy": preflight_after.get("egress_policy"),
            "limits": preflight_after.get("limits"),
            "profiles": preflight_after.get("profiles"),
        }
        if preflight_after.get("status") != "available":
            raise RuntimeError(f"preflight not available after attestation: {preflight_after.get('reason')}")

        request = SimpleNamespace(
            job_id=args.job_id,
            sample_sha256=sample_sha,
            filename=sample.name,
            timeout_s=args.wait_timeout_s,
            profile="dynamic_analysis",
        )
        created = await runtime.create_session(request)
        session_id = created["session_id"]
        lifecycle["created"] = created
        session_dir = runtime._session_dir(session_id)
        staged = await runtime.stage_sample(session_id, str(sample), sample_sha)
        lifecycle["staged"] = staged
        started = await runtime.start(session_id)
        lifecycle["started"] = started
        deadline = time.monotonic() + args.wait_timeout_s
        seen_states = []
        last_poll: Dict[str, Any] = {}
        while time.monotonic() < deadline:
            last_poll = await runtime.poll(session_id)
            state = last_poll.get("state")
            if not seen_states or seen_states[-1] != state:
                seen_states.append(state)
            if state in ("completed", "failed", "cancelled"):
                break
            await asyncio.sleep(1.0)
        lifecycle["states"] = seen_states
        lifecycle["last_poll"] = last_poll
        lifecycle["elapsed_s"] = round(time.monotonic() - start_time, 2)
        if last_poll.get("state") != "completed":
            serial = session_dir / "serial.log"
            qemu_err = session_dir / "qemu.err"
            lifecycle["debug_serial_tail"] = _read_tail(serial, 20000)
            lifecycle["debug_qemu_err_tail"] = _read_tail(qemu_err, 4000)
            raise RuntimeError(f"guest session ended in state {last_poll.get('state')}: {last_poll.get('reason')}")
        guest_evidence = await runtime.collect_evidence(session_id)
        evidence["guest_evidence"] = guest_evidence
        obs = guest_evidence.get("runtime_observations") or {}
        probes = guest_evidence.get("egress_probes") or []
        tree = guest_evidence.get("process_tree") or []
        checks = {
            "sample_executed": guest_evidence.get("sample_executed") is True,
            "sample_sha256": guest_evidence.get("sample_sha256") == sample_sha,
            "session_id": guest_evidence.get("session_id") == session_id,
            "guest_network_devices_loopback_only": guest_evidence.get("guest_network_devices") == ["lo"],
            "egress_probes_present": len(probes) >= 3,
            "all_egress_probes_blocked": bool(probes) and all(p.get("blocked") is True for p in probes),
            "qemu_network_none": obs.get("qemu_network") == "none",
            "process_tree_observed": len(tree) >= 1,
            "executed_in_web_process_false": obs.get("executed_in_web_process") is False,
            "verdict_unknown": guest_evidence.get("verdict") == "unknown",
        }
        evidence["checks"].update(checks)
        if not all(checks.values()):
            raise RuntimeError(f"guest evidence checks failed: {checks}")
        passed = True
    except Exception as exc:
        evidence["lifecycle"]["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if session_id and runtime is not None:
            try:
                cleanup = await runtime.cleanup(session_id)
            except Exception as exc:
                cleanup = {
                    "verified": False,
                    "residuals": [],
                    "reason": f"{type(exc).__name__}: {exc}",
                }
        evidence["cleanup"] = cleanup
        evidence["lifecycle"] = lifecycle

    base_sha_after = sha256_file(base_image)
    evidence["base_image"]["sha256_after"] = base_sha_after
    post: Dict[str, Any] = {
        "base_image_unchanged": base_sha_before == base_sha_after,
        "cleanup_verified": bool(cleanup and cleanup.get("verified") is True and not cleanup.get("residuals")),
    }
    if session_id:
        runtime_check = make_runtime()
        post["session_dir_removed"] = not (runtime_check._session_dir(session_id)).exists()
        post["session_processes"] = runtime_check._session_processes(session_id)
        post["session_processes_empty"] = not post["session_processes"]
    evidence["post_cleanup"] = post
    cleanup_ok = all(
        bool(value) for key, value in post.items() if key != "session_processes"
    )
    evidence["checks"]["cleanup_and_base_integrity"] = cleanup_ok
    if not manifest_was_attested:
        if passed and cleanup_ok:
            manifest_final = manifest_with_isolation(
                manifest_original,
                True,
                f"native_vm_gate.py verify: {args.job_id} at {utc_now()}",
            )
        else:
            manifest_final = manifest_with_isolation(manifest_original, False)
        write_manifest(manifest_path, manifest_final)
    if passed and cleanup_ok:
        try:
            final_runtime = make_runtime()
            final_preflight = await final_runtime.preflight()
            evidence["preflight_final"] = {
                "status": final_preflight.get("status"),
                "available": final_preflight.get("available"),
                "runtime_implemented": final_preflight.get("runtime_implemented"),
                "host_ready": final_preflight.get("host_ready"),
                "egress_policy": final_preflight.get("egress_policy"),
                "profiles": final_preflight.get("profiles"),
            }
            if final_preflight.get("status") != "available":
                passed = False
                evidence["checks"]["final_preflight_available"] = False
            else:
                evidence["checks"]["final_preflight_available"] = True
        except Exception as exc:
            passed = False
            evidence["checks"]["final_preflight_available"] = False
            evidence["lifecycle"]["final_preflight_error"] = f"{type(exc).__name__}: {exc}"
    evidence["result"] = "pass" if passed and cleanup_ok else "fail"
    evidence["finished_at"] = utc_now()
    _write_evidence(evidence_path, evidence, start_time)
    print(json.dumps({
        "result": evidence["result"],
        "session_id": session_id,
        "lifecycle_states": lifecycle.get("states"),
        "checks": evidence["checks"],
        "cleanup": evidence["cleanup"],
        "evidence": str(evidence_path),
    }, indent=2))
    return 0 if evidence["result"] == "pass" else 1


def _read_tail(path: Path, limit: int) -> str:
    try:
        raw = path.read_bytes()
    except OSError:
        return ""
    return raw[-limit:].decode("utf-8", errors="replace")


def _write_evidence(path: Path, evidence: Dict[str, Any], started: float) -> None:
    evidence["duration_s"] = round(time.monotonic() - started, 2)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(evidence, indent=2, default=str) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Kraken QEMU/KVM native runtime gate")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init-manifest")
    init.add_argument("--base-image", required=True)
    init.add_argument("--manifest", required=True)
    init.add_argument("--snapshot-id", required=True)
    init.add_argument("--guest-os", default="linux", choices=("linux", "windows"))
    init.add_argument("--guest-version", default="Ubuntu 24.04 minimal cloud image")
    init.add_argument("--source-url", default="")
    init.add_argument("--approved-by", default="operator")
    init.set_defaults(func=cmd_init_manifest)
    verify = sub.add_parser("verify")
    verify.add_argument("--work-dir", required=True)
    verify.add_argument("--base-image", required=True)
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--evidence-output", required=True)
    verify.add_argument("--job-id", default="analysis-native-gate")
    verify.add_argument("--wait-timeout-s", type=int, default=150)
    verify.set_defaults(func=cmd_verify)
    args = parser.parse_args()
    if args.command == "init-manifest":
        return args.func(args)
    return asyncio.run(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
