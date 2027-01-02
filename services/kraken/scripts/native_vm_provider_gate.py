#!/usr/bin/env python3
"""Run the real Kraken native provider against an approved QEMU/KVM runtime.

This complements ``native_vm_gate.py``: the runtime gate proves the QEMU/KVM
boundary, this script proves the provider/orchestration path (preflight adapter
and ``run_native_detonation`` with the real runtime) using a benign authorized
probe and an already attested golden image manifest.

Run as root on the Linux/KVM host with the Kraken Python dependencies available:

    python scripts/native_vm_provider_gate.py \
      --work-dir /var/lib/kraken-native-gate/work \
      --base-image /var/lib/kraken-native-gate/base/kraken-ubuntu-24.04-golden.qcow2 \
      --manifest /var/lib/kraken-native-gate/base/kraken-ubuntu-24.04-golden.qcow2.manifest.json \
      --evidence-output /var/lib/kraken-native-gate/evidence/provider-gate.json
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

BENIGN_PROBE = """#!/bin/sh
# Authorized benign probe for the Kraken native provider gate.
sleep 0.25
echo kraken-provider-probe-ok
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_evidence(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Kraken native provider real-runtime gate")
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--base-image", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--evidence-output", required=True)
    parser.add_argument("--job-id", default="analysis-native-provider-gate")
    parser.add_argument("--timeout-s", type=float, default=60.0)
    args = parser.parse_args()

    base_image = Path(args.base_image).resolve()
    manifest = Path(args.manifest).resolve()
    work_dir = Path(args.work_dir).resolve()
    evidence_path = Path(args.evidence_output).resolve()
    service_root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(service_root))

    os.environ["KRAKEN_NATIVE_VM_WORK_DIR"] = str(work_dir)
    os.environ["KRAKEN_NATIVE_VM_BASE_IMAGE"] = str(base_image)
    os.environ["KRAKEN_NATIVE_VM_MANIFEST"] = str(manifest)
    os.environ["KRAKEN_NATIVE_VM_MAX_CONCURRENT"] = "1"
    os.environ["DETONATION_ENABLED"] = "true"
    os.environ["DETONATION_PROVIDER"] = "native"

    started = utc_now()
    start_monotonic = time.monotonic()
    evidence: Dict[str, Any] = {
        "schema": 1,
        "started_at": started,
        "finished_at": None,
        "result": "fail",
        "host": {
            "platform": sys.platform,
            "python": sys.version.split()[0],
            "kernel": os.uname().release if hasattr(os, "uname") else "unknown",
        },
        "preflight_before": None,
        "provider_result": None,
        "checks": {},
        "duration_s": None,
    }

    sample_dir = work_dir / "samples"
    sample_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    sample = sample_dir / "benign_provider_probe.sh"
    sample.write_text(BENIGN_PROBE, encoding="utf-8")
    sample.chmod(sample.stat().st_mode | stat.S_IXUSR | stat.S_IRUSR)
    sample_sha = sha256_file(sample)
    evidence["sample"] = {"kind": "authorized benign shell probe", "sha256": sample_sha, "size": sample.stat().st_size}

    try:
        from app.services.native_detonation import run_native_detonation
        from app.services.vm_preflight import run_vm_preflight

        preflight_before = run_vm_preflight()
        evidence["preflight_before"] = preflight_before
        result = asyncio.run(
            run_native_detonation(
                str(sample),
                sample.name,
                sample_sha,
                job_id=args.job_id,
                timeout_s=args.timeout_s,
                poll_interval_s=0.1,
            )
        )
        evidence["provider_result"] = result

        runtime_obs = result.get("runtime_observations") if isinstance(result.get("runtime_observations"), dict) else {}
        isolation = result.get("isolation") if isinstance(result.get("isolation"), dict) else {}
        cleanup = result.get("cleanup") if isinstance(result.get("cleanup"), dict) else {}
        artifacts = result.get("artifacts") if isinstance(result.get("artifacts"), list) else []
        artifact_kinds = sorted({str(item.get("kind")) for item in artifacts if isinstance(item, dict) and item.get("kind")})
        probes = isolation.get("egress_probes") if isinstance(isolation.get("egress_probes"), list) else []
        session_root = work_dir / "sessions"
        session_dirs = sorted(p.name for p in session_root.iterdir()) if session_root.is_dir() else []

        checks = {
            "preflight_available": (
                preflight_before.get("status") == "available"
                and preflight_before.get("runtime_implemented") is True
                and preflight_before.get("available") is True
            ),
            "provider_status_completed": result.get("status") == "completed",
            "provider_kraken_native": result.get("provider") == "kraken-native",
            "sample_sha256": result.get("sample_sha256") == sample_sha,
            "verdict_unknown": result.get("verdict") == "unknown",
            "executed_in_web_process_false": (
                result.get("executed_in_web_process") is False
                and runtime_obs.get("executed_in_web_process") is False
            ),
            "guest_loopback_only": isolation.get("guest_network_devices") == ["lo"],
            "qemu_network_none": runtime_obs.get("qemu_network") == "none",
            "all_egress_probes_blocked": bool(probes) and all(
                isinstance(p, dict) and p.get("blocked") is True for p in probes
            ),
            "isolation_deny_by_default": isolation.get("deny_by_default") is True,
            "process_tree_observed": isinstance(result.get("process_tree"), list) and len(result["process_tree"]) > 0,
            "cleanup_verified": (
                cleanup.get("status") == "verified"
                and cleanup.get("verified") is True
                and cleanup.get("residuals") == []
            ),
            "artifacts_recorded": (
                "native_session" in artifact_kinds
                and "native_evidence" in artifact_kinds
                and "native_cleanup" in artifact_kinds
            ),
            "session_dir_removed": not session_dirs,
        }
        evidence["checks"] = checks
        evidence["artifacts_kinds"] = artifact_kinds
        evidence["remaining_session_dirs"] = session_dirs
        evidence["preflight_after"] = run_vm_preflight()
        evidence["result"] = "pass" if all(checks.values()) else "fail"
    except Exception as exc:
        evidence["error"] = f"{type(exc).__name__}: {exc}"
        evidence["result"] = "fail"
    finally:
        evidence["finished_at"] = utc_now()
        evidence["duration_s"] = round(time.monotonic() - start_monotonic, 2)
        write_evidence(evidence_path, evidence)

    print(json.dumps({"result": evidence["result"], "evidence": str(evidence_path), "duration_s": evidence["duration_s"]}))
    return 0 if evidence["result"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
