"""Read-only VM/hypervisor preflight for managed high-interaction runtime (K3b).

This module never provisions, starts or changes a VM.  It reports what the
current host can support so that high-interaction deception and dynamic
analysis stay explicitly ``not available`` instead of falling back silently.
"""
from __future__ import annotations

import platform
import shutil
from pathlib import Path

from app.core.config import settings

MIN_FREE_DISK_BYTES = 5 * 1024 * 1024 * 1024
MIN_AVAILABLE_MEMORY_BYTES = 2 * 1024 * 1024 * 1024
MAX_CONCURRENT_VMS = 1
VM_TTL_SECONDS = 900
VM_TIMEOUT_SECONDS = 300
# Host readiness is not the same thing as a supported VM runtime.  No VM is
# provisioned, started, reset or verified by this module, so the profiles stay
# explicitly unavailable even when the host has KVM and enough resources.
VM_RUNTIME_IMPLEMENTED = False

PROFILE_HIGH_INTERACTION = "high_interaction"
PROFILE_DYNAMIC_ANALYSIS = "dynamic_analysis"


def _kvm_present() -> bool:
    return Path("/dev/kvm").exists()


def _available_memory_bytes() -> int | None:
    try:
        import psutil

        return int(psutil.virtual_memory().available)
    except Exception:
        return None


def _free_disk_bytes() -> int | None:
    try:
        directory = Path(settings.DATA_DIR or ".")
        # Read-only preflight: never create DATA_DIR.  Measure the nearest
        # existing ancestor so a missing target directory is still reported.
        while not directory.exists() and directory != directory.parent:
            directory = directory.parent
        return int(shutil.disk_usage(directory).free)
    except Exception:
        return None


def run_vm_preflight() -> dict:
    """Return host readiness for VM-backed profiles, without side effects."""
    system = platform.system().lower()
    checks: list[dict] = []
    reasons: list[str] = []

    if system == "linux":
        kvm_ok = _kvm_present()
        checks.append({
            "name": "hypervisor_kvm",
            "ok": kvm_ok,
            "detail": "/dev/kvm present" if kvm_ok else "/dev/kvm missing: KVM acceleration is not available",
        })
        if not kvm_ok:
            reasons.append("KVM device /dev/kvm is not available on this host")
    elif system == "windows":
        checks.append({
            "name": "hypervisor_vm",
            "ok": False,
            "detail": (
                "No managed VM runtime is provisioned here. Kraken supports VM-backed "
                "profiles only on a tested Linux/KVM host with a provisioned clean image; "
                "Windows desktop is not a supported VM host for this gate."
            ),
        })
        reasons.append("no provisioned KVM/VM host (Windows host is not a supported VM runtime)")
    else:
        checks.append({
            "name": "hypervisor_vm",
            "ok": False,
            "detail": f"Unsupported VM host platform: {system or 'unknown'}",
        })
        reasons.append(f"unsupported VM host platform: {system or 'unknown'}")

    memory = _available_memory_bytes()
    memory_ok = memory is not None and memory >= MIN_AVAILABLE_MEMORY_BYTES
    checks.append({
        "name": "memory",
        "ok": memory_ok,
        "detail": (
            f"available {memory // (1024 * 1024)} MiB, minimum "
            f"{MIN_AVAILABLE_MEMORY_BYTES // (1024 * 1024)} MiB"
            if memory is not None
            else "memory availability could not be read"
        ),
    })
    if not memory_ok:
        reasons.append("insufficient available memory for a VM guest")

    disk = _free_disk_bytes()
    disk_ok = disk is not None and disk >= MIN_FREE_DISK_BYTES
    checks.append({
        "name": "disk",
        "ok": disk_ok,
        "detail": (
            f"free {disk // (1024 * 1024)} MiB, minimum "
            f"{MIN_FREE_DISK_BYTES // (1024 * 1024)} MiB"
            if disk is not None
            else "disk availability could not be read"
        ),
    })
    if not disk_ok:
        reasons.append("insufficient free disk space for a clean VM snapshot")

    host_ready = all(check["ok"] for check in checks)
    profile_reasons = list(reasons)
    if not VM_RUNTIME_IMPLEMENTED:
        profile_reasons.append(
            "VM runtime and provisioning are not implemented; no VM image is "
            "created, started, reset or isolation-tested"
        )
    profile_status = (
        "available" if host_ready and VM_RUNTIME_IMPLEMENTED else "not available"
    )
    profile_reason = None if profile_status == "available" else "; ".join(profile_reasons)
    return {
        "platform": system or "unknown",
        # Host readiness only: a true value does not mean a VM profile is usable.
        "available": host_ready,
        "runtime_implemented": VM_RUNTIME_IMPLEMENTED,
        "reasons": reasons,
        "checks": checks,
        "limits": {
            "max_concurrent_vms": MAX_CONCURRENT_VMS,
            "vm_timeout_seconds": VM_TIMEOUT_SECONDS,
            "vm_ttl_seconds": VM_TTL_SECONDS,
        },
        "profiles": {
            PROFILE_HIGH_INTERACTION: {
                "status": profile_status,
                "reason": profile_reason,
            },
            PROFILE_DYNAMIC_ANALYSIS: {
                "status": profile_status,
                "reason": profile_reason,
            },
        },
        "provisioning": "not implemented: no VM image is created, started or reset by this preflight",
        "egress_policy": "deny-by-default is required for any future VM-backed profile; not verified on this host",
    }
