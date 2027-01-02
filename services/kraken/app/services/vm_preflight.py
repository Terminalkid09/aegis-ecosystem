"""Read-only VM/hypervisor preflight for Kraken managed VM profiles.

The dynamic-analysis profile delegates to the fail-closed QEMU/KVM runtime
preflight (``qemu_vm_runtime.QemuKvmRuntime.preflight_report``). The
high-interaction deception profile is evaluated by
``deception_vm.evaluate_profile`` using the same host readiness but its own
opt-in runtime, base image and loopback-only network policy. This module never
provisions, starts or changes a VM and never creates DATA_DIR. A profile is
available only when its runtime, image and isolation attestation are verified.
"""
from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path

from app.core.config import settings

MIN_FREE_DISK_BYTES = 5 * 1024 * 1024 * 1024
MIN_AVAILABLE_MEMORY_BYTES = 2 * 1024 * 1024 * 1024
MAX_CONCURRENT_VMS = 1
VM_TTL_SECONDS = 900
VM_TIMEOUT_SECONDS = 300

PROFILE_HIGH_INTERACTION = "high_interaction"
PROFILE_DYNAMIC_ANALYSIS = "dynamic_analysis"
KVM_DEVICE = Path("/dev/kvm")


def _kvm_present() -> bool:
    return KVM_DEVICE.exists() and os.access(KVM_DEVICE, os.R_OK | os.W_OK)


def _kvm_detail(kvm_ok: bool) -> str:
    if kvm_ok:
        return "/dev/kvm present and accessible"
    if KVM_DEVICE.exists():
        return (
            "/dev/kvm exists but is not readable/writable by this process "
            "(check kvm group/permissions)"
        )
    return "/dev/kvm missing: KVM acceleration is not available"


def _available_memory_bytes() -> int | None:
    try:
        import psutil

        return int(psutil.virtual_memory().available)
    except Exception:
        return None


def _free_disk_bytes() -> int | None:
    try:
        directory = Path(settings.DATA_DIR or ".")
        # Read-only preflight: never create DATA_DIR. Measure the nearest
        # existing ancestor so a missing target directory is still reported.
        while not directory.exists() and directory != directory.parent:
            directory = directory.parent
        return int(shutil.disk_usage(directory).free)
    except Exception:
        return None


def _deception_state(host_ready: bool, host_reasons: list[str]) -> dict:
    try:
        from app.services import deception_vm

        return deception_vm.evaluate_profile(host_ready, host_reasons)
    except Exception as exc:  # pragma: no cover - defensive fail-closed
        reason = f"deception VM preflight failed: {type(exc).__name__}: {exc}"[:500]
        return {
            "profile": PROFILE_HIGH_INTERACTION,
            "implemented": False,
            "enabled": False,
            "configured": False,
            "available": False,
            "status": "not available",
            "reason": reason,
            "reasons": [reason],
        }


def _high_profile_from_state(state: dict) -> dict:
    available = bool(state.get("available"))
    reason = state.get("reason")
    reasons = [str(item)[:300] for item in (state.get("reasons") or []) if str(item or "").strip()]
    if not available and not reasons:
        reasons = [str(reason or "high-interaction profile is not available")[:300]]
    return {
        "status": "available" if available else "not available",
        "reason": None if available else (str(reason) if reason else None),
        "reasons": reasons[:10],
        "runtime_implemented": bool(state.get("implemented")),
        "enabled": bool(state.get("enabled")),
        "configured": bool(state.get("configured")),
    }


def _unavailable_report(reason: str) -> dict:
    deception = _deception_state(False, [reason])
    return {
        "platform": platform.system().lower() or "unknown",
        "status": "not_available",
        "available": False,
        "host_ready": False,
        "runtime_implemented": False,
        "reasons": [reason],
        "checks": [{"name": "native_runtime", "ok": False, "detail": reason}],
        "limits": {
            "max_concurrent_vms": MAX_CONCURRENT_VMS,
            "vm_timeout_seconds": VM_TIMEOUT_SECONDS,
            "vm_ttl_seconds": VM_TTL_SECONDS,
        },
        "profiles": {
            PROFILE_HIGH_INTERACTION: _high_profile_from_state(deception),
            PROFILE_DYNAMIC_ANALYSIS: {
                "status": "not available",
                "reason": reason,
                "runtime_implemented": False,
            },
        },
        "deception_vm": deception,
        "provisioning": "native QEMU/KVM runtime preflight failed",
        "egress_policy": {"mode": "deny_by_default", "verified": False, "reason": reason},
        "snapshot_id": None,
        "base_image_sha256": None,
    }


def run_vm_preflight() -> dict:
    """Return host/runtime readiness without side effects."""
    try:
        from app.services.qemu_vm_runtime import get_default_qemu_runtime

        raw = get_default_qemu_runtime().preflight_report()
    except Exception as exc:  # pragma: no cover - defensive fail-closed
        return _unavailable_report(
            f"native QEMU/KVM runtime preflight failed: {type(exc).__name__}: {exc}"[:500]
        )
    if not isinstance(raw, dict):
        return _unavailable_report("native QEMU/KVM runtime preflight returned a non-object response")
    profiles = raw.get("profiles") if isinstance(raw.get("profiles"), dict) else {}
    dynamic = profiles.get(PROFILE_DYNAMIC_ANALYSIS) if isinstance(profiles.get(PROFILE_DYNAMIC_ANALYSIS), dict) else {}
    available = raw.get("available") is True and raw.get("status") == "available"
    host_ready = raw.get("host_ready") is True
    runtime_implemented = raw.get("runtime_implemented") is True
    reasons = [str(item)[:300] for item in (raw.get("reasons") or []) if str(item or "").strip()]
    profile_reason = str(dynamic.get("reason") or raw.get("reason") or "").strip() or None
    dynamic_status = "available" if available and str(dynamic.get("status") or "").strip().lower() == "available" else "not available"
    if not available and profile_reason and profile_reason not in reasons:
        reasons = [profile_reason] + reasons
    deception = _deception_state(host_ready, reasons)
    return {
        "platform": raw.get("platform") or platform.system().lower() or "unknown",
        "status": raw.get("status") or "not_available",
        "available": available,
        "host_ready": host_ready,
        "runtime_implemented": runtime_implemented,
        "reasons": reasons[:10],
        "checks": raw.get("checks") if isinstance(raw.get("checks"), list) else [],
        "limits": raw.get("limits") if isinstance(raw.get("limits"), dict) else {},
        "profiles": {
            PROFILE_HIGH_INTERACTION: _high_profile_from_state(deception),
            PROFILE_DYNAMIC_ANALYSIS: {
                "status": dynamic_status,
                "reason": None if dynamic_status == "available" else profile_reason,
                "runtime_implemented": runtime_implemented,
            },
        },
        "deception_vm": deception,
        "provisioning": raw.get("provisioning"),
        "egress_policy": raw.get("egress_policy"),
        "snapshot_id": raw.get("snapshot_id"),
        "base_image_sha256": raw.get("base_image_sha256"),
    }
