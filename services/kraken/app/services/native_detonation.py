"""Kraken-native dynamic analysis provider and VM runtime contract.

Kraken owns the analysis job orchestration, sample staging request, policy,
evidence normalization, report merge and cleanup.  The hypervisor/guest
execution boundary is supplied by the managed VM runtime (owned by the
Deception/runtime lane); Kraken only talks to it through the
``ManagedVMRuntime`` protocol below.

The web process never executes a sample.  The default runtime bridge is
fail-closed: when the runtime is absent it returns ``not_available`` (or
``blocked``) with a verifiable reason and no verdict.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Protocol, runtime_checkable

from app.core.config import settings
from app.services.detonation import DetonationError, _bounded_items, _clean_list
from app.services.dynamic_assessment import _finite_float, assess_dynamic_evidence

STATE_NOT_AVAILABLE = "not_available"
STATE_BLOCKED = "blocked"
STATE_QUEUED = "queued"
STATE_RUNNING = "running"
STATE_COMPLETED = "completed"
STATE_PARTIAL = "partial"
STATE_ERROR = "error"
STATE_FAILED = "failed"
STATE_CANCELLED = "cancelled"

NATIVE_STATES = frozenset(
    {
        STATE_NOT_AVAILABLE,
        STATE_BLOCKED,
        STATE_QUEUED,
        STATE_RUNNING,
        STATE_COMPLETED,
        STATE_PARTIAL,
        STATE_ERROR,
        STATE_FAILED,
        STATE_CANCELLED,
    }
)
NATIVE_TERMINAL_STATES = frozenset(
    {
        STATE_COMPLETED,
        STATE_FAILED,
        STATE_ERROR,
        STATE_CANCELLED,
        STATE_NOT_AVAILABLE,
        STATE_BLOCKED,
    }
)
_ALLOWED_NATIVE_VERDICTS = frozenset({"malicious", "suspicious", "unknown"})
_NATIVE_PROFILE = "dynamic_analysis"
_NATIVE_ADAPTER_NAME = "kraken-native-provider"
_NATIVE_ADAPTER_VERSION = "1.0"

_RUNTIME_STATE_MAP = {
    "queued": STATE_QUEUED,
    "pending": STATE_QUEUED,
    "created": STATE_QUEUED,
    "submitted": STATE_QUEUED,
    "running": STATE_RUNNING,
    "started": STATE_RUNNING,
    "in_progress": STATE_RUNNING,
    "analyzing": STATE_RUNNING,
    "completed": STATE_COMPLETED,
    "reported": STATE_COMPLETED,
    "done": STATE_COMPLETED,
    "success": STATE_COMPLETED,
    "finished": STATE_COMPLETED,
    "failed": STATE_FAILED,
    "crashed": STATE_FAILED,
    "timeout": STATE_FAILED,
    "error": STATE_ERROR,
    "cancelled": STATE_CANCELLED,
    "canceled": STATE_CANCELLED,
    "not_available": STATE_NOT_AVAILABLE,
    "unavailable": STATE_NOT_AVAILABLE,
    "not available": STATE_NOT_AVAILABLE,
    "blocked": STATE_BLOCKED,
    "partial": STATE_PARTIAL,
    "available": "available",
    "ok": "available",
    "ready": "available",
}


def normalize_runtime_state(value: Any) -> str:
    """Map a runtime state label to Kraken's explicit provider states."""
    if not isinstance(value, str):
        return ""
    return _RUNTIME_STATE_MAP.get(value.strip().lower(), "")


@dataclass(frozen=True)
class RuntimeSessionRequest:
    job_id: str
    sample_sha256: str
    filename: str
    timeout_s: float
    profile: str = _NATIVE_PROFILE


@dataclass(frozen=True)
class DetonationRequest:
    job_id: str
    path: str
    filename: str
    sha256: str
    timeout_s: float
    poll_interval_s: float


@runtime_checkable
class ManagedVMRuntime(Protocol):
    """Contract implemented by the disposable VM runtime owned by Deception.

    Every method is fail-closed.  The runtime is responsible for creating an
    isolated guest from an approved clean snapshot, staging/injecting the
    sample without host/cloud/network egress, enforcing CPU/RAM/storage/TTL
    quotas, collecting bounded evidence and destroying the guest afterwards.
    Kraken never executes the sample in its own process.
    """

    name: str

    async def preflight(self) -> Dict[str, Any]: ...

    async def create_session(self, request: RuntimeSessionRequest) -> Dict[str, Any]: ...

    async def stage_sample(
        self, session_id: str, sample_path: str, sha256: str
    ) -> Dict[str, Any]: ...

    async def start(self, session_id: str) -> Dict[str, Any]: ...

    async def poll(self, session_id: str) -> Dict[str, Any]: ...

    async def collect_evidence(self, session_id: str) -> Dict[str, Any]: ...

    async def cancel(self, session_id: str, reason: str) -> Dict[str, Any]: ...

    async def cleanup(self, session_id: str) -> Dict[str, Any]: ...


@runtime_checkable
class DetonationProvider(Protocol):
    """Internal provider interface used by Kraken's job workflow."""

    name: str

    async def preflight(self) -> Dict[str, Any]: ...

    async def submit(self, request: DetonationRequest) -> Dict[str, Any]: ...

    async def poll(self, run_id: str) -> Dict[str, Any]: ...

    async def cancel(self, run_id: str, reason: str) -> Dict[str, Any]: ...

    async def collect_evidence(self, run_id: str, sha256: str) -> Dict[str, Any]: ...

    async def cleanup(self, run_id: str) -> Dict[str, Any]: ...


class RuntimeUnavailableError(DetonationError):
    """Raised by a runtime bridge when no managed VM backend is available."""


def _egress_verified(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if not isinstance(value, dict):
        return False
    if value.get("verified") is not True:
        return False
    mode = str(value.get("mode") or "deny_by_default").strip().lower()
    return mode in {"deny", "deny_by_default", "deny-by-default", "deny_default"}


def _bounded_text(value: Any, limit: int = 500) -> str:
    return str(value or "").strip()[:limit]


def _bounded_reason_list(value: Any, limit: int = 20) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [_bounded_text(item, 300) for item in value[:limit] if str(item or "").strip()]


def _bounded_preflight(payload: Dict[str, Any]) -> Dict[str, Any]:
    profiles = payload.get("profiles") if isinstance(payload.get("profiles"), dict) else {}
    safe_profiles: Dict[str, Any] = {}
    for name, profile in list(profiles.items())[:10]:
        if isinstance(profile, dict):
            safe_profiles[str(name)[:64]] = {
                "status": _bounded_text(profile.get("status"), 64) or None,
                "reason": _bounded_text(profile.get("reason"), 500) or None,
            }
    return {
        "status": _bounded_text(payload.get("status"), 32) or STATE_ERROR,
        "available": bool(payload.get("available")),
        "runtime_implemented": payload.get("runtime_implemented"),
        "host_ready": payload.get("host_ready"),
        "reason": _bounded_text(payload.get("reason"), 500) or None,
        "reasons": _bounded_reason_list(payload.get("reasons")),
        "profiles": safe_profiles,
        "limits": payload.get("limits") if isinstance(payload.get("limits"), dict) else {},
        "provisioning": _bounded_text(payload.get("provisioning"), 500) or None,
        "egress_policy": (
            payload.get("egress_policy")
            if isinstance(payload.get("egress_policy"), (dict, str, bool))
            else None
        ),
    }


class DeceptionRuntimeBridge:
    """Default fail-closed bridge to the VM runtime owned by Deception.

    Legacy fail-closed bridge kept for compatibility tests.  Production code
    uses ``get_default_runtime()`` which returns the real QEMU/KVM runtime
    singleton when the host, approved golden image and isolation attestation
    pass preflight.  This bridge never creates, starts or resets a VM.
    """

    name = "deception-vm-runtime-contract"

    async def preflight(self) -> Dict[str, Any]:
        try:
            from app.services.vm_preflight import run_vm_preflight

            raw = run_vm_preflight()
        except Exception as exc:  # pragma: no cover - defensive fail-closed
            return {
                "status": STATE_ERROR,
                "available": False,
                "runtime_implemented": False,
                "host_ready": False,
                "reason": f"VM preflight failed: {type(exc).__name__}: {exc}"[:500],
            }
        if not isinstance(raw, dict):
            return {
                "status": STATE_ERROR,
                "available": False,
                "runtime_implemented": False,
                "host_ready": False,
                "reason": "VM preflight returned a non-object response",
            }
        profiles = raw.get("profiles") if isinstance(raw.get("profiles"), dict) else {}
        dynamic = profiles.get(_NATIVE_PROFILE) if isinstance(profiles.get(_NATIVE_PROFILE), dict) else {}
        runtime_implemented = raw.get("runtime_implemented") is True
        host_ready = raw.get("host_ready") is True or raw.get("available") is True
        if str(raw.get("status") or "").strip().lower() == STATE_BLOCKED:
            return {
                "status": STATE_BLOCKED,
                "available": False,
                "runtime_implemented": runtime_implemented,
                "host_ready": host_ready,
                "reason": _bounded_text(raw.get("reason"), 500) or "managed VM runtime is blocked",
                "reasons": _bounded_reason_list(raw.get("reasons")),
                "profiles": profiles,
                "limits": raw.get("limits") if isinstance(raw.get("limits"), dict) else {},
                "provisioning": raw.get("provisioning"),
                "egress_policy": raw.get("egress_policy"),
            }
        dynamic_status = str(dynamic.get("status") or "").strip().lower()
        profile_reason = _bounded_text(dynamic.get("reason"), 500)
        reasons = _bounded_reason_list(raw.get("reasons"))
        base_reason = profile_reason or "; ".join(reasons) or "managed VM runtime is not available"
        result: Dict[str, Any] = {
            "status": STATE_NOT_AVAILABLE,
            "available": False,
            "runtime_implemented": runtime_implemented,
            "host_ready": host_ready,
            "reason": f"Kraken native VM runtime is not available: {base_reason}"[:500],
            "reasons": reasons,
            "profiles": profiles,
            "limits": raw.get("limits") if isinstance(raw.get("limits"), dict) else {},
            "provisioning": raw.get("provisioning"),
            "egress_policy": raw.get("egress_policy"),
        }
        if not runtime_implemented or not host_ready or dynamic_status != "available":
            return result
        if not _egress_verified(raw.get("egress_policy")):
            result["status"] = STATE_BLOCKED
            result["reason"] = (
                "Kraken native VM runtime is blocked: egress deny-by-default "
                "policy is not verified"
            )
            return result
        result["status"] = "available"
        result["available"] = True
        result["reason"] = None
        return result

    def _unavailable(self) -> RuntimeUnavailableError:
        return RuntimeUnavailableError(
            "no managed VM runtime backend is implemented; "
            "the Deception runtime must implement ManagedVMRuntime"
        )

    async def create_session(self, request: RuntimeSessionRequest) -> Dict[str, Any]:
        raise self._unavailable()

    async def stage_sample(
        self, session_id: str, sample_path: str, sha256: str
    ) -> Dict[str, Any]:
        raise self._unavailable()

    async def start(self, session_id: str) -> Dict[str, Any]:
        raise self._unavailable()

    async def poll(self, session_id: str) -> Dict[str, Any]:
        raise self._unavailable()

    async def collect_evidence(self, session_id: str) -> Dict[str, Any]:
        raise self._unavailable()

    async def cancel(self, session_id: str, reason: str) -> Dict[str, Any]:
        raise self._unavailable()

    async def cleanup(self, session_id: str) -> Dict[str, Any]:
        raise self._unavailable()


def get_default_runtime() -> ManagedVMRuntime:
    """Return the production QEMU/KVM runtime singleton.

    The runtime itself is fail-closed: without Linux/KVM, an approved golden
    image manifest and a verified deny-by-default isolation attestation its
    preflight returns ``not_available`` or ``blocked`` and the provider never
    submits a sample.
    """
    from app.services.qemu_vm_runtime import get_default_qemu_runtime

    return get_default_qemu_runtime()


def _hash_file(path: str) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > settings.FILE_ANALYSIS_MAX_BYTES:
                raise DetonationError("sample exceeds the detonation size limit")
            digest.update(chunk)
    return digest.hexdigest(), size


def _evidence_digest(payload: Dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def normalize_native_evidence(
    payload: Dict[str, Any], expected_sha: str, session_id: str = ""
) -> Dict[str, Any]:
    """Normalize bounded facts observed in the disposable guest.

    Facts stay under ``detonation``/``observations``; static triage remains a
    separate block of the report.  Runtime verdicts ``clean``/``safe``/``benign``
    are never accepted: only ``malicious``, ``suspicious`` and ``unknown`` are
    allowed, with ``unknown`` as the fail-closed fallback.
    """
    if not isinstance(payload, dict):
        raise DetonationError("native evidence is not a JSON object")
    raw_status = str(payload.get("status") or "completed").strip().lower()
    if raw_status != "completed":
        raise DetonationError(f"native evidence is not completed (status={raw_status})")
    expected = str(expected_sha or "").strip().lower()
    reported = str(payload.get("sample_sha256") or payload.get("sha256") or "").strip().lower()
    if not reported:
        raise DetonationError("native evidence has no sample SHA-256")
    if reported != expected:
        raise DetonationError("native evidence SHA-256 does not match the sample")

    raw_verdict = str(payload.get("verdict") or "unknown").strip().lower()
    verdict_reason = ""
    if raw_verdict in _ALLOWED_NATIVE_VERDICTS:
        verdict = raw_verdict
    else:
        verdict = "unknown"
        verdict_reason = "runtime verdict not accepted as a safety verdict; reported as unknown"

    score: Optional[int] = None
    raw_score = _finite_float(payload.get("score"))
    if raw_score is not None:
        score = int(round(max(0.0, min(100.0, raw_score))))

    iocs_in = payload.get("iocs") if isinstance(payload.get("iocs"), dict) else {}
    iocs: Dict[str, list[str]] = {}
    for key in ("ips", "domains", "urls", "sha256", "emails"):
        iocs[key] = _clean_list(iocs_in.get(key))

    process_tree = _bounded_items(payload.get("process_tree"))
    dns_history = _bounded_items(payload.get("dns_history"))
    mitre = _bounded_items(payload.get("mitre"), max_items=50)
    behavior = _bounded_items(payload.get("behavior"), max_items=100)
    runtime_in = (
        payload.get("runtime_observations")
        if isinstance(payload.get("runtime_observations"), dict)
        else {}
    )
    devices = [
        _bounded_text(item, 64)
        for item in (runtime_in.get("guest_network_devices") or [])[:16]
        if str(item or "").strip()
    ]
    probes: list[Dict[str, Any]] = []
    raw_probes = runtime_in.get("egress_probes") if isinstance(runtime_in.get("egress_probes"), list) else []
    for item in raw_probes[:16]:
        if not isinstance(item, dict):
            continue
        probes.append({
            "target": _bounded_text(item.get("target"), 120),
            "port": item.get("port") if isinstance(item.get("port"), int) and not isinstance(item.get("port"), bool) else None,
            "protocol": _bounded_text(item.get("protocol"), 16),
            "blocked": item.get("blocked") is True,
            "detail": _bounded_text(item.get("detail"), 120),
        })
    runtime_observations = {
        "guest_os": _bounded_text(runtime_in.get("guest_os"), 32),
        "guest_kernel": _bounded_text(runtime_in.get("guest_kernel"), 120),
        "guest_agent": _bounded_text(runtime_in.get("guest_agent"), 120),
        "guest_network_devices": devices,
        "egress_probes": probes,
        "qemu_network": _bounded_text(runtime_in.get("qemu_network"), 32),
        "snapshot_id": _bounded_text(runtime_in.get("snapshot_id"), 120),
        "base_image_sha256": _bounded_text(runtime_in.get("base_image_sha256"), 64),
        "serial_sha256": _bounded_text(runtime_in.get("serial_sha256"), 64),
        "sample_exit_code": (
            runtime_in.get("sample_exit_code")
            if isinstance(runtime_in.get("sample_exit_code"), int)
            and not isinstance(runtime_in.get("sample_exit_code"), bool)
            else None
        ),
        "sample_timed_out": runtime_in.get("sample_timed_out") is True,
        "executed_in_web_process": runtime_in.get("executed_in_web_process") is True,
    }
    if runtime_observations["executed_in_web_process"]:
        raise DetonationError(
            "native evidence reports execution in the web process; refusing evidence"
        )
    isolation = {
        "qemu_network": runtime_observations["qemu_network"],
        "guest_network_devices": devices,
        "egress_probes": probes,
        "deny_by_default": bool(
            runtime_observations["qemu_network"] == "none"
            and devices == ["lo"]
            and probes
            and all(probe["blocked"] for probe in probes)
        ),
    }
    if runtime_in and not isolation["deny_by_default"]:
        raise DetonationError(
            "native evidence isolation is not verified: deny-by-default egress required"
        )
    provenance = f"detonation:native:{session_id}" if session_id else "detonation:native"
    assessment = assess_dynamic_evidence(
        source="native",
        raw_verdict=verdict,
        raw_malscore=None,
        score=score if score is not None else 0,
        score_available=score is not None,
        machine_status=None,
        machine_failed=False,
        process_count=len(process_tree),
        signature_items=[],
        behavior_counts={"behavior_events": len(behavior)},
        commands_count=0,
        dns_count=len(dns_history),
        network_count=sum(len(iocs.get(key) or []) for key in ("ips", "domains", "urls")),
        mitre_count=len(mitre),
        api_call_count=0,
    )
    normalized: Dict[str, Any] = {
        "status": "completed",
        "process_tree": process_tree,
        "dns_history": dns_history,
        "iocs": iocs,
        "mitre": mitre,
        "behavior": behavior,
        "verdict": verdict,
        "score": score,
        "confidence": assessment["confidence"],
        "confidence_score": assessment["confidence_score"],
        "assessment": assessment,
        "provenance": provenance,
        "limitations": [
            "dynamic observations come from the managed VM runtime; "
            "absence of observed activity is not proof of safety"
        ],
        "runtime_observations": runtime_observations,
        "isolation": isolation,
        "observations": {
            "process_tree": process_tree,
            "dns_history": dns_history,
            "iocs": iocs,
            "mitre": mitre,
            "behavior": behavior,
            "verdict": verdict,
            "score": score,
            "runtime_observations": runtime_observations,
            "isolation": isolation,
        },
    }
    if verdict_reason:
        normalized["verdict_reason"] = verdict_reason
        normalized["observations"]["verdict_reason"] = verdict_reason
    return normalized


class NativeVMDetonationProvider:
    """Kraken-owned provider talking to a managed disposable VM runtime."""

    name = "kraken-native"
    adapter_name = _NATIVE_ADAPTER_NAME
    adapter_version = _NATIVE_ADAPTER_VERSION
    mode = "managed_vm_runtime"

    def __init__(self, runtime: Optional[ManagedVMRuntime] = None):
        self.runtime = runtime if runtime is not None else get_default_runtime()

    async def preflight(self) -> Dict[str, Any]:
        try:
            raw = await self.runtime.preflight()
        except Exception as exc:
            return {
                "status": STATE_ERROR,
                "available": False,
                "runtime_implemented": False,
                "host_ready": False,
                "reason": f"native runtime preflight failed: {type(exc).__name__}: {exc}"[:500],
            }
        if not isinstance(raw, dict):
            return {
                "status": STATE_ERROR,
                "available": False,
                "runtime_implemented": False,
                "host_ready": False,
                "reason": "native runtime preflight returned a non-object response",
            }
        status = normalize_runtime_state(raw.get("status"))
        if not status:
            status = "available" if raw.get("available") is True else STATE_NOT_AVAILABLE
        profiles = raw.get("profiles") if isinstance(raw.get("profiles"), dict) else {}
        dynamic = profiles.get(_NATIVE_PROFILE) if isinstance(profiles.get(_NATIVE_PROFILE), dict) else {}
        dynamic_status = normalize_runtime_state(dynamic.get("status"))
        runtime_implemented = raw.get("runtime_implemented") is True
        host_ready = raw.get("host_ready") is True or raw.get("available") is True
        reason = _bounded_text(
            raw.get("reason")
            or "; ".join(_bounded_reason_list(raw.get("reasons")))
            or "native VM runtime is not available",
            500,
        )

        mapped = STATE_NOT_AVAILABLE
        available = False
        if status in (STATE_ERROR, STATE_FAILED):
            mapped = STATE_ERROR
        elif status == STATE_BLOCKED:
            mapped = STATE_BLOCKED
        elif status == STATE_NOT_AVAILABLE:
            mapped = STATE_NOT_AVAILABLE
        elif not runtime_implemented or not host_ready:
            mapped = STATE_NOT_AVAILABLE
            reason = (
                f"runtime_implemented={runtime_implemented} host_ready={host_ready}: {reason}"
            )[:500]
        elif dynamic_status not in ("available", "ok", "ready") and profiles:
            mapped = STATE_NOT_AVAILABLE
            dynamic_reason = _bounded_text(dynamic.get("reason"), 500)
            reason = dynamic_reason or f"profile {_NATIVE_PROFILE} is not available"
        elif not profiles:
            mapped = STATE_NOT_AVAILABLE
            reason = f"preflight does not declare the {_NATIVE_PROFILE} profile"
        elif not _egress_verified(raw.get("egress_policy")):
            mapped = STATE_BLOCKED
            reason = "egress deny-by-default policy is not verified"
        else:
            mapped = "available"
            available = True
            reason = None

        out = {
            "status": mapped,
            "available": available,
            "runtime_implemented": runtime_implemented,
            "host_ready": host_ready,
            "reason": reason or None,
            "profiles": profiles,
            "limits": raw.get("limits") if isinstance(raw.get("limits"), dict) else {},
            "provisioning": raw.get("provisioning"),
            "egress_policy": raw.get("egress_policy"),
        }
        return _bounded_preflight(out) | {"available": available, "runtime_implemented": runtime_implemented, "host_ready": host_ready}

    async def submit(self, request: DetonationRequest) -> Dict[str, Any]:
        expected = str(request.sha256 or "").strip().lower()
        if not re.fullmatch(r"[a-f0-9]{64}", expected):
            return {
                "status": STATE_ERROR,
                "run_id": None,
                "state": None,
                "reason": "invalid or missing sample SHA-256",
                "stage": None,
                "started": None,
            }
        try:
            computed, size = await asyncio.to_thread(_hash_file, request.path)
        except DetonationError as exc:
            return {
                "status": STATE_ERROR,
                "run_id": None,
                "state": None,
                "reason": str(exc)[:500],
                "stage": None,
                "started": None,
            }
        except OSError as exc:
            return {
                "status": STATE_ERROR,
                "run_id": None,
                "state": None,
                "reason": f"could not read sample: {type(exc).__name__}: {exc}"[:500],
                "stage": None,
                "started": None,
            }
        if computed != expected:
            return {
                "status": STATE_ERROR,
                "run_id": None,
                "state": None,
                "reason": "stored sample SHA-256 does not match the expected hash",
                "stage": None,
                "started": None,
            }
        session_request = RuntimeSessionRequest(
            job_id=request.job_id,
            sample_sha256=expected,
            filename=(request.filename or "")[:255] or "sample.bin",
            timeout_s=request.timeout_s,
            profile=_NATIVE_PROFILE,
        )
        try:
            session = await self.runtime.create_session(session_request)
        except Exception as exc:
            return {
                "status": STATE_ERROR,
                "run_id": None,
                "state": None,
                "reason": f"runtime create_session failed: {type(exc).__name__}: {exc}"[:500],
                "stage": None,
                "started": None,
            }
        if not isinstance(session, dict):
            return {
                "status": STATE_ERROR,
                "run_id": None,
                "state": None,
                "reason": "runtime create_session returned a non-object response",
                "stage": None,
                "started": None,
            }
        run_id = session.get("session_id") or session.get("run_id")
        if not isinstance(run_id, (str, int)) or not str(run_id).strip():
            return {
                "status": STATE_ERROR,
                "run_id": None,
                "state": None,
                "reason": "runtime create_session returned no session id",
                "stage": None,
                "started": None,
            }
        run_id = str(run_id).strip()[:200]
        stage_raw: Any = None
        try:
            stage_raw = await self.runtime.stage_sample(run_id, request.path, expected)
        except Exception as exc:
            return {
                "status": STATE_ERROR,
                "run_id": run_id,
                "state": None,
                "reason": f"runtime stage_sample failed: {type(exc).__name__}: {exc}"[:500],
                "stage": None,
                "started": None,
            }
        if not isinstance(stage_raw, dict):
            return {
                "status": STATE_ERROR,
                "run_id": run_id,
                "state": None,
                "reason": "runtime stage_sample returned a non-object response",
                "stage": None,
                "started": None,
            }
        staged_sha = str(stage_raw.get("sha256") or stage_raw.get("sample_sha256") or "").strip().lower()
        if stage_raw.get("staged") is False or staged_sha != expected:
            return {
                "status": STATE_ERROR,
                "run_id": run_id,
                "state": None,
                "reason": "runtime did not confirm isolated sample staging with the expected SHA-256",
                "stage": {
                    "staged": False,
                    "sha256": staged_sha or None,
                    "size": size,
                },
                "started": None,
            }
        try:
            started_raw = await self.runtime.start(run_id)
        except Exception as exc:
            return {
                "status": STATE_ERROR,
                "run_id": run_id,
                "state": None,
                "reason": f"runtime start failed: {type(exc).__name__}: {exc}"[:500],
                "stage": {"staged": True, "sha256": expected, "size": size},
                "started": None,
            }
        if not isinstance(started_raw, dict):
            return {
                "status": STATE_ERROR,
                "run_id": run_id,
                "state": None,
                "reason": "runtime start returned a non-object response",
                "stage": {"staged": True, "sha256": expected, "size": size},
                "started": None,
            }
        state = normalize_runtime_state(started_raw.get("state") or started_raw.get("status") or "running")
        if state in (STATE_FAILED, STATE_ERROR, STATE_CANCELLED, STATE_NOT_AVAILABLE, STATE_BLOCKED):
            return {
                "status": STATE_ERROR,
                "run_id": run_id,
                "state": state,
                "reason": _bounded_text(
                    started_raw.get("reason"),
                    500,
                ) or f"runtime start ended in state {state}",
                "stage": {"staged": True, "sha256": expected, "size": size},
                "started": {"state": state},
            }
        if state not in (STATE_QUEUED, STATE_RUNNING):
            state = STATE_RUNNING
        return {
            "status": STATE_QUEUED if state == STATE_QUEUED else STATE_RUNNING,
            "run_id": run_id,
            "state": state,
            "reason": None,
            "stage": {"staged": True, "sha256": expected, "size": size},
            "started": {"state": state},
        }

    async def poll(self, run_id: str) -> Dict[str, Any]:
        try:
            raw = await self.runtime.poll(run_id)
        except Exception as exc:
            return {
                "state": STATE_ERROR,
                "terminal": True,
                "reason": f"runtime poll failed: {type(exc).__name__}: {exc}"[:500],
            }
        if not isinstance(raw, dict):
            return {
                "state": STATE_ERROR,
                "terminal": True,
                "reason": "runtime poll returned a non-object response",
            }
        raw_state = raw.get("state") if raw.get("state") is not None else raw.get("status")
        state = normalize_runtime_state(raw_state)
        if not state:
            return {
                "state": STATE_ERROR,
                "terminal": True,
                "raw_state": _bounded_text(raw_state, 64) or None,
                "reason": f"runtime poll returned unknown state: {_bounded_text(raw_state, 64) or 'empty'}",
            }
        return {
            "state": state,
            "terminal": state in NATIVE_TERMINAL_STATES,
            "reason": _bounded_text(raw.get("reason"), 500) or None,
        }

    async def cancel(self, run_id: str, reason: str) -> Dict[str, Any]:
        try:
            raw = await self.runtime.cancel(run_id, reason[:500])
        except Exception as exc:
            return {
                "status": STATE_ERROR,
                "state": STATE_ERROR,
                "reason": f"runtime cancel failed: {type(exc).__name__}: {exc}"[:500],
            }
        if not isinstance(raw, dict):
            return {
                "status": STATE_ERROR,
                "state": STATE_ERROR,
                "reason": "runtime cancel returned a non-object response",
            }
        state = normalize_runtime_state(raw.get("state") or raw.get("status")) or STATE_CANCELLED
        status = STATE_CANCELLED if state == STATE_CANCELLED else (
            "ok" if state in (STATE_COMPLETED, STATE_FAILED) else STATE_ERROR
        )
        return {
            "status": status,
            "state": state,
            "reason": _bounded_text(raw.get("reason"), 500) or None,
        }

    async def collect_evidence(self, run_id: str, sha256: str) -> Dict[str, Any]:
        expected = str(sha256 or "").strip().lower()
        try:
            raw = await self.runtime.collect_evidence(run_id)
        except Exception as exc:
            return {
                "status": STATE_ERROR,
                "reason": f"runtime collect_evidence failed: {type(exc).__name__}: {exc}"[:500],
            }
        if not isinstance(raw, dict):
            return {
                "status": STATE_ERROR,
                "reason": "runtime collect_evidence returned a non-object response",
            }
        if raw.get("status") is not None:
            raw_status = normalize_runtime_state(raw.get("status"))
            if raw_status == STATE_PARTIAL:
                return {
                    "status": STATE_PARTIAL,
                    "reason": _bounded_text(raw.get("reason"), 500) or "native evidence is partial",
                }
            if raw_status != STATE_COMPLETED:
                return {
                    "status": STATE_ERROR,
                    "reason": _bounded_text(raw.get("reason"), 500)
                    or f"native evidence has non-completed status: {raw.get('status')}",
                }
        reported = str(raw.get("sample_sha256") or raw.get("sha256") or "").strip().lower()
        if not reported:
            return {
                "status": STATE_PARTIAL,
                "reason": "native evidence has no sample SHA-256; binding to the submitted sample is unverified",
            }
        if reported != expected:
            return {
                "status": STATE_ERROR,
                "reason": "native evidence SHA-256 does not match the sample",
            }
        try:
            normalized = normalize_native_evidence(raw, expected, session_id=run_id)
        except DetonationError as exc:
            return {"status": STATE_ERROR, "reason": str(exc)[:500]}
        isolation = normalized.get("isolation") if isinstance(normalized.get("isolation"), dict) else {}
        if isolation.get("deny_by_default") is not True:
            return {
                "status": STATE_ERROR,
                "reason": "native evidence isolation is not verified: deny-by-default egress required",
            }
        return {
            "status": STATE_COMPLETED,
            "evidence": normalized,
            "evidence_sha256": _evidence_digest(raw),
            "reason": None,
        }

    async def cleanup(self, run_id: str) -> Dict[str, Any]:
        try:
            raw = await self.runtime.cleanup(run_id)
        except Exception as exc:
            return {
                "status": STATE_ERROR,
                "verified": False,
                "residuals": [],
                "reason": f"runtime cleanup failed: {type(exc).__name__}: {exc}"[:500],
            }
        if not isinstance(raw, dict):
            return {
                "status": STATE_ERROR,
                "verified": False,
                "residuals": [],
                "reason": "runtime cleanup returned a non-object response",
            }
        residuals = raw.get("residuals")
        clean_residuals = _bounded_reason_list(residuals, 20)
        status = _bounded_text(raw.get("status"), 64).lower()
        verified = bool(raw.get("verified") is True or status in ("verified", "ok", "cleaned", "destroyed"))
        if raw.get("verified") is False or clean_residuals:
            verified = False
        return {
            "status": status or ("verified" if verified else STATE_ERROR),
            "verified": verified,
            "residuals": clean_residuals,
            "reason": _bounded_text(raw.get("reason"), 500) or None,
        }


def _native_event(lifecycle: list[dict[str, Any]], stage: str, status: str, **extra: Any) -> None:
    event: Dict[str, Any] = {
        "stage": stage,
        "status": status,
        "at": datetime.now(timezone.utc).isoformat(),
    }
    event.update({key: value for key, value in extra.items() if value is not None})
    if len(lifecycle) >= 30:
        lifecycle[-1] = event
    else:
        lifecycle.append(event)


def _adapter_metadata(provider: DetonationProvider) -> Dict[str, Any]:
    return {
        "name": getattr(provider, "adapter_name", getattr(provider, "name", "kraken-native")),
        "version": getattr(provider, "adapter_version", "1.0"),
        "mode": getattr(provider, "mode", "managed_vm_runtime"),
        "executes_sample_in_web_process": False,
        "executed_in_web_process": False,
        "note": (
            "Kraken orchestrates preflight, sample staging request, polling, evidence "
            "collection, report merge and cleanup; the disposable guest is executed by "
            "the managed VM runtime, never in the web process."
        ),
    }


def _provider_result(
    provider: DetonationProvider,
    request: DetonationRequest,
    *,
    status: str,
    lifecycle: list[dict[str, Any]],
    run_id: Optional[str] = None,
    artifacts: Optional[list[dict[str, Any]]] = None,
    reason: str = "",
    cancel_event: Optional[asyncio.Event] = None,
    cleanup: Optional[Dict[str, Any]] = None,
    **extra: Any,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "status": status,
        "adapter_status": status,
        "provider": getattr(provider, "name", "kraken-native"),
        "sha256": request.sha256,
        "sample_sha256": request.sha256,
        "run_id": run_id,
        "lifecycle": list(lifecycle),
        "artifacts": list(artifacts or []),
        "adapter": _adapter_metadata(provider),
        "executed_in_web_process": False,
        "reason": reason[:500] if reason else None,
        "cancel_requested": bool(cancel_event is not None and cancel_event.is_set()),
        "cleanup": cleanup,
    }
    result.update(extra)
    return result


async def _cleanup_run(
    provider: DetonationProvider,
    run_id: str,
    lifecycle: list[dict[str, Any]],
    artifacts: list[dict[str, Any]],
) -> Dict[str, Any]:
    try:
        raw = await provider.cleanup(run_id)
    except Exception as exc:
        raw = {
            "status": STATE_ERROR,
            "verified": False,
            "residuals": [],
            "reason": f"cleanup raised {type(exc).__name__}: {exc}",
        }
    if not isinstance(raw, dict):
        raw = {
            "status": STATE_ERROR,
            "verified": False,
            "residuals": [],
            "reason": "cleanup returned a non-object response",
        }
    verified = bool(raw.get("verified"))
    cleaned = {
        "status": _bounded_text(raw.get("status"), 64) or ("verified" if verified else STATE_ERROR),
        "verified": verified,
        "residuals": _bounded_reason_list(raw.get("residuals"), 20),
        "reason": _bounded_text(raw.get("reason"), 500) or None,
    }
    _native_event(
        lifecycle,
        "cleanup",
        "ok" if verified else "error",
        run_id=run_id,
        reason=cleaned["reason"],
    )
    if verified:
        artifacts.append(
            {
                "kind": "native_cleanup",
                "run_id": run_id,
                "source": "runtime:cleanup",
                "verified": True,
                "executed_in_web_process": False,
            }
        )
    return cleaned


async def _cancel_run(
    provider: DetonationProvider,
    run_id: str,
    lifecycle: list[dict[str, Any]],
    reason: str,
) -> Dict[str, Any]:
    try:
        raw = await provider.cancel(run_id, reason)
    except Exception as exc:
        raw = {"status": STATE_ERROR, "reason": f"cancel raised {type(exc).__name__}: {exc}"}
    if not isinstance(raw, dict):
        raw = {"status": STATE_ERROR, "reason": "cancel returned a non-object response"}
    status = raw.get("status")
    _native_event(
        lifecycle,
        "cancel",
        "ok" if status in ("cancelled", "ok") else "error",
        run_id=run_id,
        reason=_bounded_text(raw.get("reason"), 300) or None,
    )
    return raw


async def orchestrate_detonation(
    provider: DetonationProvider,
    request: DetonationRequest,
    *,
    cancel_event: Optional[asyncio.Event] = None,
) -> Dict[str, Any]:
    """Run one provider-neutral dynamic analysis workflow."""
    lifecycle: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    run_id: Optional[str] = None
    last_state: Optional[str] = None
    preflight: Dict[str, Any] = {}
    cleanup: Dict[str, Any] = {
        "status": "not_started",
        "verified": False,
        "residuals": [],
        "reason": "no runtime session was created",
    }

    def finish(status: str, reason: str = "", **extra: Any) -> Dict[str, Any]:
        return _provider_result(
            provider,
            request,
            status=status,
            lifecycle=lifecycle,
            run_id=run_id,
            artifacts=artifacts,
            reason=reason,
            cancel_event=cancel_event,
            cleanup=cleanup,
            preflight=preflight,
            **extra,
        )

    expected = str(request.sha256 or "").strip().lower()
    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        _native_event(lifecycle, "validate", "error", detail="invalid sample sha256")
        return finish(STATE_ERROR, "invalid or missing sample SHA-256")
    request = DetonationRequest(
        job_id=request.job_id,
        path=request.path,
        filename=request.filename,
        sha256=expected,
        timeout_s=request.timeout_s,
        poll_interval_s=request.poll_interval_s,
    )
    _native_event(lifecycle, "validate", "ok", sample_sha256=expected)
    _native_event(lifecycle, "preflight", "started")
    try:
        preflight_raw = await provider.preflight()
    except Exception as exc:
        _native_event(lifecycle, "preflight", "error", detail=type(exc).__name__)
        return finish(STATE_ERROR, f"native provider preflight failed: {type(exc).__name__}: {exc}")
    preflight = preflight_raw if isinstance(preflight_raw, dict) else {
        "status": STATE_ERROR,
        "available": False,
        "reason": "native provider preflight returned a non-object response",
    }
    pre_status = normalize_runtime_state(preflight.get("status"))
    mapped_pre = (
        STATE_ERROR
        if pre_status in (STATE_ERROR, STATE_FAILED)
        else STATE_BLOCKED
        if pre_status == STATE_BLOCKED
        else "available"
        if pre_status == "available" and preflight.get("available") is True
        else STATE_NOT_AVAILABLE
    )
    if mapped_pre != "available":
        reason = _bounded_text(preflight.get("reason"), 500) or "native VM runtime is not available"
        _native_event(lifecycle, "preflight", mapped_pre, reason=reason)
        return finish(mapped_pre, reason)
    _native_event(lifecycle, "preflight", "ok")

    if cancel_event is not None and cancel_event.is_set():
        _native_event(lifecycle, "cancel", "partial", detail="cancelled before submission")
        return finish(STATE_PARTIAL, "cancelled before submission", partial=True)

    _native_event(lifecycle, "submit", "started")
    try:
        submitted = await provider.submit(request)
    except Exception as exc:
        _native_event(lifecycle, "submit", "error", detail=type(exc).__name__)
        return finish(STATE_ERROR, f"native provider submit failed: {type(exc).__name__}: {exc}")
    submitted = submitted if isinstance(submitted, dict) else {
        "status": STATE_ERROR,
        "reason": "native provider submit returned a non-object response",
    }
    candidate_run = submitted.get("run_id")
    if isinstance(candidate_run, (str, int)) and str(candidate_run).strip():
        run_id = str(candidate_run).strip()[:200]
    if run_id:
        artifacts.append(
            {
                "kind": "native_session",
                "run_id": run_id,
                "sample_sha256": expected,
                "source": "runtime:create_session",
                "executed_in_web_process": False,
            }
        )
    stage = submitted.get("stage")
    if isinstance(stage, dict) and stage.get("staged") is True:
        artifacts.append(
            {
                "kind": "native_sample_stage",
                "run_id": run_id,
                "sample_sha256": expected,
                "size": stage.get("size"),
                "source": "runtime:stage_sample",
                "executed_in_web_process": False,
            }
        )
        _native_event(
            lifecycle,
            "stage",
            "ok",
            run_id=run_id,
            sample_sha256=expected,
            size=stage.get("size"),
        )
    sub_status = normalize_runtime_state(submitted.get("status"))
    if sub_status in (STATE_ERROR, STATE_FAILED) or not run_id:
        reason = _bounded_text(submitted.get("reason"), 500) or "native provider submission failed"
        _native_event(lifecycle, "submit", "error", reason=reason)
        if run_id:
            cleanup = await _cleanup_run(provider, run_id, lifecycle, artifacts)
        return finish(STATE_ERROR, reason)
    _native_event(
        lifecycle,
        "submit",
        "ok",
        run_id=run_id,
        state=normalize_runtime_state(submitted.get("state")) or STATE_QUEUED,
    )
    last_state = normalize_runtime_state(submitted.get("state")) or STATE_QUEUED
    if last_state in (STATE_FAILED, STATE_ERROR, STATE_CANCELLED):
        cleanup = await _cleanup_run(provider, run_id, lifecycle, artifacts)
        return finish(STATE_ERROR, f"native analysis ended in state {last_state}", last_state=last_state)

    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(0.01, float(request.timeout_s))
    while True:
        if cancel_event is not None and cancel_event.is_set():
            await _cancel_run(provider, run_id, lifecycle, "cancelled by caller")
            cleanup = await _cleanup_run(provider, run_id, lifecycle, artifacts)
            _native_event(lifecycle, "cancel", "partial", run_id=run_id, last_state=last_state)
            return finish(
                STATE_PARTIAL,
                f"native analysis {run_id} cancelled (last state: {last_state or 'unknown'})",
                last_state=last_state,
                partial=True,
            )
        try:
            polled = await provider.poll(run_id)
        except Exception as exc:
            _native_event(lifecycle, "status", "error", run_id=run_id, detail=type(exc).__name__)
            cleanup = await _cleanup_run(provider, run_id, lifecycle, artifacts)
            return finish(
                STATE_ERROR,
                f"native provider poll failed: {type(exc).__name__}: {exc}",
                last_state=last_state,
            )
        if not isinstance(polled, dict):
            polled = {"state": STATE_ERROR, "reason": "native provider poll returned a non-object response"}
        last_state = normalize_runtime_state(polled.get("state")) or STATE_ERROR
        _native_event(lifecycle, "status", "poll", run_id=run_id, state=last_state)
        if last_state == STATE_COMPLETED:
            break
        if last_state in (STATE_FAILED, STATE_ERROR, STATE_CANCELLED, STATE_NOT_AVAILABLE, STATE_BLOCKED):
            reason = _bounded_text(polled.get("reason"), 500) or f"native analysis ended in state {last_state}"
            cleanup = await _cleanup_run(provider, run_id, lifecycle, artifacts)
            return finish(STATE_ERROR, reason, last_state=last_state)
        remaining = deadline - loop.time()
        if remaining <= 0:
            _native_event(lifecycle, "timeout", "partial", run_id=run_id, last_state=last_state)
            await _cancel_run(provider, run_id, lifecycle, "timeout")
            cleanup = await _cleanup_run(provider, run_id, lifecycle, artifacts)
            return finish(
                STATE_PARTIAL,
                f"native analysis {run_id} timed out after {request.timeout_s:.2f}s "
                f"(last state: {last_state or 'unknown'})",
                last_state=last_state,
                timeout=True,
                timeout_s=request.timeout_s,
                partial=True,
            )
        sleep_for = min(max(0.01, float(request.poll_interval_s)), remaining)
        if cancel_event is not None:
            try:
                await asyncio.wait_for(cancel_event.wait(), timeout=sleep_for)
            except asyncio.TimeoutError:
                pass
        else:
            await asyncio.sleep(sleep_for)

    _native_event(lifecycle, "evidence", "started", run_id=run_id)
    try:
        evidence = await provider.collect_evidence(run_id, expected)
    except Exception as exc:
        _native_event(lifecycle, "evidence", "error", run_id=run_id, detail=type(exc).__name__)
        cleanup = await _cleanup_run(provider, run_id, lifecycle, artifacts)
        return finish(
            STATE_ERROR,
            f"native evidence collection failed: {type(exc).__name__}: {exc}",
            last_state=last_state,
        )
    if not isinstance(evidence, dict):
        evidence = {"status": STATE_ERROR, "reason": "native evidence response is not an object"}
    ev_status = normalize_runtime_state(evidence.get("status"))
    if ev_status == STATE_COMPLETED and isinstance(evidence.get("evidence"), dict):
        normalized = evidence["evidence"]
        evidence_sha = evidence.get("evidence_sha256")
        if isinstance(evidence_sha, str) and evidence_sha:
            artifacts.append(
                {
                    "kind": "native_evidence",
                    "run_id": run_id,
                    "sample_sha256": expected,
                    "sha256": evidence_sha[:64],
                    "source": "runtime:collect_evidence",
                    "bounded": True,
                    "executed_in_web_process": False,
                }
            )
        _native_event(lifecycle, "evidence", "ok", run_id=run_id)
        cleanup = await _cleanup_run(provider, run_id, lifecycle, artifacts)
        if not cleanup.get("verified"):
            _native_event(lifecycle, "complete", "partial", run_id=run_id)
            return finish(
                STATE_PARTIAL,
                "native evidence was collected but runtime cleanup was not verified: "
                + (cleanup.get("reason") or "cleanup verification failed"),
                last_state=last_state,
                partial=True,
            )
        _native_event(lifecycle, "complete", "ok", run_id=run_id, provenance=normalized.get("provenance"))
        fields = {
            key: normalized[key]
            for key in (
                "process_tree",
                "dns_history",
                "iocs",
                "mitre",
                "behavior",
                "verdict",
                "score",
                "confidence",
                "confidence_score",
                "assessment",
                "provenance",
                "verdict_reason",
                "limitations",
                "observations",
                "runtime_observations",
                "isolation",
            )
            if key in normalized
        }
        return finish(STATE_COMPLETED, last_state=last_state, **fields)
    if ev_status == STATE_PARTIAL:
        _native_event(lifecycle, "evidence", "partial", run_id=run_id)
        cleanup = await _cleanup_run(provider, run_id, lifecycle, artifacts)
        return finish(
            STATE_PARTIAL,
            _bounded_text(evidence.get("reason"), 500) or "native evidence is incomplete",
            last_state=last_state,
            partial=True,
        )
    _native_event(lifecycle, "evidence", "error", run_id=run_id)
    cleanup = await _cleanup_run(provider, run_id, lifecycle, artifacts)
    return finish(
        STATE_ERROR,
        _bounded_text(evidence.get("reason"), 500) or "native evidence collection failed",
        last_state=last_state,
    )


async def run_native_detonation(
    path: str,
    filename: str,
    sha256: str,
    *,
    job_id: str = "",
    runtime: Optional[ManagedVMRuntime] = None,
    cancel_event: Optional[asyncio.Event] = None,
    timeout_s: Optional[float] = None,
    poll_interval_s: Optional[float] = None,
) -> Dict[str, Any]:
    """Run the Kraken-native provider for one sample without executing it."""
    total_timeout = _finite_float(
        timeout_s if timeout_s is not None else getattr(settings, "DETONATION_TIMEOUT_S", 120.0)
    )
    if total_timeout is None:
        total_timeout = _finite_float(getattr(settings, "DETONATION_TIMEOUT_S", 120.0))
    if total_timeout is None:
        total_timeout = 120.0
    total_timeout = max(0.01, total_timeout)
    poll_interval = _finite_float(
        poll_interval_s
        if poll_interval_s is not None
        else getattr(settings, "DETONATION_POLL_INTERVAL_S", 1.0)
    )
    if poll_interval is None:
        poll_interval = _finite_float(getattr(settings, "DETONATION_POLL_INTERVAL_S", 1.0))
    if poll_interval is None:
        poll_interval = 1.0
    poll_interval = max(0.01, poll_interval)
    request = DetonationRequest(
        job_id=job_id or f"native-{uuid.uuid4().hex[:12]}",
        path=str(path),
        filename=(filename or "")[:255] or "sample.bin",
        sha256=str(sha256 or "").strip().lower(),
        timeout_s=total_timeout,
        poll_interval_s=poll_interval,
    )
    provider = NativeVMDetonationProvider(runtime=runtime)
    return await orchestrate_detonation(provider, request, cancel_event=cancel_event)
