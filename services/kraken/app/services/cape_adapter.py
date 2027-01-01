"""Legacy optional CAPEv2 HTTP adapter.

This module is a transitional external provider.  Kraken's native path lives in
``native_detonation.py`` and does not require CAPEv2 or this adapter.  Keep the
adapter only while existing CAPEv2/HTTP deployments migrate; remove it after
the native managed-VM runtime passes the isolated end-to-end gate.
"""
from __future__ import annotations

import asyncio
import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import httpx

from app.core.config import settings
from app.services.detonation import DetonationError, normalize_cape_report


_CAPE_DONE_STATES = frozenset({"reported"})
_CAPE_FAILED_STATES = frozenset(
    {"failed_analysis", "failed_processing", "failed_reporting", "banned", "failed"}
)
_CAPE_ADAPTER_NAME = "kraken-capev2-adapter"
_CAPE_ADAPTER_VERSION = "1.1"
_CAPE_STATUS_RETRIES = 3
_CAPE_RETRY_SLEEP_S = 0.05


def _cape_adapter_event(lifecycle: list[dict[str, Any]], stage: str, status: str, **extra: Any) -> None:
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


def _cape_error_text(body: Dict[str, Any]) -> str:
    error = body.get("error")
    if error is True:
        return str(body.get("error_value") or body.get("message") or "CAPE reported an error")[:500]
    if isinstance(error, str) and error.strip():
        return error.strip()[:500]
    if isinstance(error, dict) and error:
        return str(error)[:500]
    return ""


def _cape_task_state(body: Dict[str, Any]) -> str:
    data = body.get("data")
    if isinstance(data, str):
        return data.strip().lower()
    if isinstance(data, dict):
        task = data.get("task") if isinstance(data.get("task"), dict) else data
        value = task.get("status")
        if isinstance(value, str):
            return value.strip().lower()
    value = body.get("status")
    return value.strip().lower() if isinstance(value, str) else ""


def _cape_adapter_result(
    sha256: str,
    *,
    status: str,
    lifecycle: list[dict[str, Any]],
    run_id: Optional[str] = None,
    artifacts: Optional[list[dict[str, Any]]] = None,
    reason: str = "",
    cancel_event: Optional[asyncio.Event] = None,
    **extra: Any,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "status": status,
        "adapter_status": status,
        "provider": "capev2",
        "sha256": sha256,
        "sample_sha256": sha256,
        "run_id": run_id,
        "lifecycle": list(lifecycle),
        "artifacts": list(artifacts or []),
        "adapter": {
            "name": _CAPE_ADAPTER_NAME,
            "version": _CAPE_ADAPTER_VERSION,
            "mode": "capev2_http_api",
            "executes_sample_in_web_process": False,
            "note": "Kraken only submits the sample to the configured CAPE API and retrieves reports; CAPE executes it in its isolated guest outside this process.",
        },
        "reason": reason[:500] if reason else None,
        "cancel_requested": bool(cancel_event is not None and cancel_event.is_set()),
    }
    result.update(extra)
    return result


async def run_cape_v2_adapter(
    path: str,
    filename: str,
    sha256: str,
    *,
    cancel_event: Optional[asyncio.Event] = None,
    timeout_s: Optional[float] = None,
    poll_interval_s: Optional[float] = None,
) -> Dict[str, Any]:
    """Optional CAPEv2 adapter with run id, lifecycle, timeout/cancel and provenance.

    States: ``unavailable`` (disabled/not configured/missing URL),
    ``error`` (validation/HTTP/protocol/task failure/SHA mismatch),
    ``partial`` (task submitted, then timeout/cancel/incomplete report binding),
    ``completed`` (report received, normalized and SHA-bound).
    The web process never executes the sample; only CAPE's isolated guest does.
    """
    lifecycle: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    expected = str(sha256 or "").strip().lower()
    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        _cape_adapter_event(lifecycle, "validate", "error", detail="invalid sample sha256")
        return _cape_adapter_result(
            expected, status="error", lifecycle=lifecycle,
            reason="invalid or missing sample SHA-256", cancel_event=cancel_event,
        )
    if not settings.DETONATION_ENABLED:
        _cape_adapter_event(lifecycle, "configure", "unavailable", detail="DETONATION_ENABLED is false")
        return _cape_adapter_result(
            expected, status="unavailable", lifecycle=lifecycle,
            reason="DETONATION_ENABLED is false", cancel_event=cancel_event,
        )
    provider = (getattr(settings, "DETONATION_PROVIDER", "http") or "http").strip().lower()
    if provider != "cape":
        _cape_adapter_event(lifecycle, "configure", "unavailable", detail=f"provider is {provider}")
        return _cape_adapter_result(
            expected, status="unavailable", lifecycle=lifecycle,
            reason=f"DETONATION_PROVIDER is '{provider}', not 'cape'", cancel_event=cancel_event,
        )
    base = (settings.CAPE_URL or "").strip().rstrip("/")
    if not base:
        _cape_adapter_event(lifecycle, "configure", "unavailable", detail="CAPE_URL is empty")
        return _cape_adapter_result(
            expected, status="unavailable", lifecycle=lifecycle,
            reason="CAPE_URL is empty", cancel_event=cancel_event,
        )
    total_timeout = max(1.0, float(timeout_s if timeout_s is not None else getattr(settings, "DETONATION_TIMEOUT_S", 120.0) or 120.0))
    poll_interval = max(0.01, float(poll_interval_s if poll_interval_s is not None else getattr(settings, "CAPE_POLL_INTERVAL_S", 5.0) or 5.0))
    _cape_adapter_event(lifecycle, "configure", "ok", provider="capev2", base_configured=True)
    if cancel_event is not None and cancel_event.is_set():
        _cape_adapter_event(lifecycle, "cancel", "partial", detail="cancelled before submission")
        return _cape_adapter_result(
            expected, status="partial", lifecycle=lifecycle,
            reason="cancelled before submission", cancel_event=cancel_event, partial=True,
        )
    try:
        raw = await asyncio.to_thread(Path(path).read_bytes)
    except OSError as exc:
        _cape_adapter_event(lifecycle, "read_sample", "error", detail=str(exc)[:160])
        return _cape_adapter_result(
            expected, status="error", lifecycle=lifecycle,
            reason=f"could not read sample: {type(exc).__name__}: {exc}", cancel_event=cancel_event,
        )
    if len(raw) > settings.FILE_ANALYSIS_MAX_BYTES:
        _cape_adapter_event(lifecycle, "read_sample", "error", detail="sample exceeds size limit")
        return _cape_adapter_result(
            expected, status="error", lifecycle=lifecycle,
            reason="sample exceeds the detonation size limit", cancel_event=cancel_event,
        )
    computed_sha = hashlib.sha256(raw).hexdigest()
    if computed_sha != expected:
        _cape_adapter_event(lifecycle, "validate", "error", detail="stored sample hash mismatch")
        return _cape_adapter_result(
            expected, status="error", lifecycle=lifecycle,
            reason="stored sample SHA-256 does not match the expected hash",
            cancel_event=cancel_event,
        )
    _cape_adapter_event(lifecycle, "read_sample", "ok", size=len(raw), sample_sha256=expected)
    headers: Dict[str, str] = {}
    if settings.CAPE_API_TOKEN:
        headers["Authorization"] = f"Token {settings.CAPE_API_TOKEN}"
    form: Dict[str, str] = {}
    machine = (getattr(settings, "CAPE_MACHINE", "") or "").strip()
    if machine:
        form["machine"] = machine
    sample_name = (filename or "")[:255] or "sample.bin"
    loop = asyncio.get_running_loop()
    deadline = loop.time() + total_timeout
    run_id: Optional[str] = None
    last_state = ""
    task_artifact: Dict[str, Any] = {}
    request_timeout = httpx.Timeout(max(1.0, min(30.0, total_timeout)))
    try:
        async with httpx.AsyncClient(timeout=request_timeout, follow_redirects=False) as client:
            _cape_adapter_event(lifecycle, "submit", "started")
            try:
                response = await client.post(
                    f"{base}/apiv2/tasks/create/file/",
                    headers=headers,
                    data=form,
                    files={"file": (sample_name, raw, "application/octet-stream")},
                )
            except (httpx.HTTPError, OSError) as exc:
                _cape_adapter_event(lifecycle, "submit", "error", detail=f"{type(exc).__name__}")
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle,
                    reason=f"CAPE submission request failed: {exc}", cancel_event=cancel_event,
                )
            if response.status_code < 200 or response.status_code >= 300:
                _cape_adapter_event(lifecycle, "submit", "error", http_status=response.status_code)
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle,
                    reason=f"CAPE submission returned HTTP {response.status_code}", cancel_event=cancel_event,
                )
            try:
                body = response.json()
            except Exception:
                _cape_adapter_event(lifecycle, "submit", "error", detail="non-JSON response")
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle,
                    reason="CAPE submission response is not JSON", cancel_event=cancel_event,
                )
            if not isinstance(body, dict):
                _cape_adapter_event(lifecycle, "submit", "error", detail="non-object response")
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle,
                    reason="CAPE submission response is not a JSON object", cancel_event=cancel_event,
                )
            error = _cape_error_text(body)
            if error:
                _cape_adapter_event(lifecycle, "submit", "error", detail=error[:160])
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle,
                    reason=f"CAPE submission failed: {error}", cancel_event=cancel_event,
                )
            data = body.get("data")
            task_id: Any = None
            if isinstance(data, dict):
                ids = data.get("task_ids")
                if isinstance(ids, list) and ids:
                    task_id = ids[0]
                if task_id is None:
                    task_id = data.get("task_id")
            if task_id is None:
                task_id = body.get("task_id")
            if task_id is None:
                _cape_adapter_event(lifecycle, "submit", "error", detail="no task id")
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle,
                    reason="CAPE submission returned no task id", cancel_event=cancel_event,
                )
            run_id = str(task_id).strip()
            if not run_id.isdigit():
                _cape_adapter_event(lifecycle, "submit", "error", detail="invalid task id")
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle,
                    reason="CAPE submission returned an invalid task id", cancel_event=cancel_event,
                )
            _cape_adapter_event(lifecycle, "submit", "ok", run_id=run_id)
            task_artifact = {
                "kind": "cape_task_submission",
                "run_id": run_id,
                "sample_sha256": expected,
                "source": f"cape:/apiv2/tasks/create/file/",
                "provenance": f"detonation:cape:{run_id}",
                "executed_in_web_process": False,
            }
            artifacts.append(task_artifact)

            polls = 0
            status_retries = 0
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    _cape_adapter_event(lifecycle, "cancel", "partial", run_id=run_id, last_state=last_state or None)
                    return _cape_adapter_result(
                        expected, status="partial", lifecycle=lifecycle, run_id=run_id,
                        artifacts=artifacts, cancel_event=cancel_event, partial=True,
                        last_state=last_state or None,
                        reason=f"CAPE task {run_id} cancelled after submission (last state: {last_state or 'unknown'})",
                    )
                if loop.time() >= deadline:
                    _cape_adapter_event(lifecycle, "timeout", "partial", run_id=run_id, last_state=last_state or None)
                    return _cape_adapter_result(
                        expected, status="partial", lifecycle=lifecycle, run_id=run_id,
                        artifacts=artifacts, cancel_event=cancel_event, partial=True,
                        timeout=True, timeout_s=total_timeout,
                        last_state=last_state or None,
                        reason=f"CAPE task {run_id} timed out after {total_timeout:.2f}s (last state: {last_state or 'unknown'})",
                    )
                polls += 1
                try:
                    status_response = await client.get(
                        f"{base}/apiv2/tasks/status/{run_id}/", headers=headers
                    )
                except (httpx.HTTPError, OSError) as exc:
                    if status_retries < _CAPE_STATUS_RETRIES and loop.time() < deadline:
                        status_retries += 1
                        _cape_adapter_event(
                            lifecycle, "status", "retry", run_id=run_id,
                            detail=f"{type(exc).__name__} (attempt {status_retries}/{_CAPE_STATUS_RETRIES})",
                        )
                        await asyncio.sleep(min(_CAPE_RETRY_SLEEP_S, max(0.0, deadline - loop.time())))
                        continue
                    _cape_adapter_event(lifecycle, "status", "error", run_id=run_id, detail=f"{type(exc).__name__}")
                    return _cape_adapter_result(
                        expected, status="error", lifecycle=lifecycle, run_id=run_id,
                        artifacts=artifacts, cancel_event=cancel_event,
                        reason=f"CAPE status request failed after {status_retries + 1} attempt(s): {exc}",
                    )
                if status_response.status_code < 200 or status_response.status_code >= 300:
                    if status_response.status_code >= 500 and status_retries < _CAPE_STATUS_RETRIES and loop.time() < deadline:
                        status_retries += 1
                        _cape_adapter_event(
                            lifecycle, "status", "retry", run_id=run_id,
                            http_status=status_response.status_code,
                            detail=f"attempt {status_retries}/{_CAPE_STATUS_RETRIES}",
                        )
                        await asyncio.sleep(min(_CAPE_RETRY_SLEEP_S, max(0.0, deadline - loop.time())))
                        continue
                    _cape_adapter_event(lifecycle, "status", "error", run_id=run_id, http_status=status_response.status_code)
                    return _cape_adapter_result(
                        expected, status="error", lifecycle=lifecycle, run_id=run_id,
                        artifacts=artifacts, cancel_event=cancel_event,
                        reason=f"CAPE status returned HTTP {status_response.status_code}",
                    )
                status_retries = 0
                try:
                    status_body = status_response.json()
                except Exception:
                    _cape_adapter_event(lifecycle, "status", "error", run_id=run_id, detail="non-JSON response")
                    return _cape_adapter_result(
                        expected, status="error", lifecycle=lifecycle, run_id=run_id,
                        artifacts=artifacts, cancel_event=cancel_event,
                        reason="CAPE status response is not JSON",
                    )
                if not isinstance(status_body, dict):
                    _cape_adapter_event(lifecycle, "status", "error", run_id=run_id, detail="non-object response")
                    return _cape_adapter_result(
                        expected, status="error", lifecycle=lifecycle, run_id=run_id,
                        artifacts=artifacts, cancel_event=cancel_event,
                        reason="CAPE status response is not a JSON object",
                    )
                error = _cape_error_text(status_body)
                if error:
                    _cape_adapter_event(lifecycle, "status", "error", run_id=run_id, detail=error[:160])
                    return _cape_adapter_result(
                        expected, status="error", lifecycle=lifecycle, run_id=run_id,
                        artifacts=artifacts, cancel_event=cancel_event,
                        reason=f"CAPE status failed: {error}",
                    )
                last_state = _cape_task_state(status_body)
                _cape_adapter_event(lifecycle, "status", "poll", run_id=run_id, state=last_state or "unknown", poll=polls)
                if last_state in _CAPE_DONE_STATES:
                    break
                if last_state in _CAPE_FAILED_STATES:
                    _cape_adapter_event(lifecycle, "status", "failed", run_id=run_id, state=last_state)
                    return _cape_adapter_result(
                        expected, status="error", lifecycle=lifecycle, run_id=run_id,
                        artifacts=artifacts, cancel_event=cancel_event, last_state=last_state,
                        reason=f"CAPE task {run_id} ended in state {last_state}",
                    )
                remaining = deadline - loop.time()
                if remaining <= 0:
                    continue
                sleep_for = min(poll_interval, remaining)
                if cancel_event is not None:
                    try:
                        await asyncio.wait_for(cancel_event.wait(), timeout=sleep_for)
                    except asyncio.TimeoutError:
                        pass
                else:
                    await asyncio.sleep(sleep_for)

            if cancel_event is not None and cancel_event.is_set():
                _cape_adapter_event(lifecycle, "cancel", "partial", run_id=run_id, last_state=last_state)
                return _cape_adapter_result(
                    expected, status="partial", lifecycle=lifecycle, run_id=run_id,
                    artifacts=artifacts, cancel_event=cancel_event, partial=True,
                    last_state=last_state,
                    reason=f"CAPE task {run_id} cancelled before report retrieval",
                )
            _cape_adapter_event(lifecycle, "report", "started", run_id=run_id)
            try:
                report_response = await client.get(
                    f"{base}/apiv2/tasks/get/report/{run_id}/json/", headers=headers
                )
            except (httpx.HTTPError, OSError) as exc:
                _cape_adapter_event(lifecycle, "report", "error", run_id=run_id, detail=f"{type(exc).__name__}")
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle, run_id=run_id,
                    artifacts=artifacts, cancel_event=cancel_event,
                    reason=f"CAPE report request failed: {exc}",
                )
            if report_response.status_code < 200 or report_response.status_code >= 300:
                _cape_adapter_event(lifecycle, "report", "error", run_id=run_id, http_status=report_response.status_code)
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle, run_id=run_id,
                    artifacts=artifacts, cancel_event=cancel_event,
                    reason=f"CAPE report returned HTTP {report_response.status_code}",
                )
            report_bytes = report_response.content
            report_digest = hashlib.sha256(report_bytes).hexdigest()
            artifacts.append({
                "kind": "cape_report_json",
                "run_id": run_id,
                "sample_sha256": expected,
                "sha256": report_digest,
                "size": len(report_bytes),
                "source": f"cape:/apiv2/tasks/get/report/{run_id}/json/",
                "provenance": f"detonation:cape:{run_id}",
                "bounded": True,
            })
            try:
                report_payload = report_response.json()
            except Exception:
                _cape_adapter_event(lifecycle, "report", "error", run_id=run_id, detail="non-JSON response")
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle, run_id=run_id,
                    artifacts=artifacts, cancel_event=cancel_event,
                    reason="CAPE report response is not JSON",
                )
            if not isinstance(report_payload, dict):
                _cape_adapter_event(lifecycle, "report", "error", run_id=run_id, detail="non-object response")
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle, run_id=run_id,
                    artifacts=artifacts, cancel_event=cancel_event,
                    reason="CAPE report response is not a JSON object",
                )
            error = _cape_error_text(report_payload)
            if error:
                _cape_adapter_event(lifecycle, "report", "error", run_id=run_id, detail=error[:160])
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle, run_id=run_id,
                    artifacts=artifacts, cancel_event=cancel_event,
                    reason=f"CAPE report failed: {error}",
                )
            _cape_adapter_event(lifecycle, "report", "received", run_id=run_id, bytes=len(report_bytes))
            target = report_payload.get("target") if isinstance(report_payload.get("target"), dict) else {}
            target_file = target.get("file") if isinstance(target.get("file"), dict) else {}
            reported_sha = str(target_file.get("sha256") or report_payload.get("sha256") or "").strip().lower()
            try:
                normalized = normalize_cape_report(report_payload, expected, task_id=run_id)
            except DetonationError as exc:
                _cape_adapter_event(lifecycle, "normalize", "error", run_id=run_id, detail=str(exc)[:160])
                return _cape_adapter_result(
                    expected, status="error", lifecycle=lifecycle, run_id=run_id,
                    artifacts=artifacts, cancel_event=cancel_event,
                    reason=str(exc), last_state=last_state,
                )
            assessment = normalized.get("assessment") if isinstance(normalized.get("assessment"), dict) else {}
            report_summary = {
                "verdict": normalized.get("verdict"),
                "raw_verdict": normalized.get("raw_verdict"),
                "confidence": normalized.get("confidence"),
                "confidence_score": normalized.get("confidence_score"),
                "adjusted": assessment.get("adjusted"),
                "score": normalized.get("score"),
                "process_tree_count": len(normalized.get("process_tree") or []),
                "dns_history_count": len(normalized.get("dns_history") or []),
                "behavior_count": len(normalized.get("behavior") or []),
                "mitre_count": len(normalized.get("mitre") or []),
                "command_count": len(normalized.get("commands") or []),
                "api_call_count": normalized.get("api_call_count"),
                "signature_count": normalized.get("signature_count"),
                "behavioral_signature_count": (assessment.get("signatures") or {}).get("behavioral"),
                "artifact_signature_count": (assessment.get("signatures") or {}).get("artifact_only"),
                "malscore": normalized.get("malscore"),
                "score_available": normalized.get("score_available"),
                "machine_status": normalized.get("machine_status"),
                "report_sha256": report_digest,
                "report_size": len(report_bytes),
                "sample_sha256_in_report": bool(reported_sha),
            }
            normalized_fields: Dict[str, Any] = {
                "process_tree": normalized.get("process_tree") or [],
                "dns_history": normalized.get("dns_history") or [],
                "iocs": normalized.get("iocs") or {},
                "mitre": normalized.get("mitre") or [],
                "behavior": normalized.get("behavior") or [],
                "verdict": normalized.get("verdict"),
                "raw_verdict": normalized.get("raw_verdict"),
                "confidence": normalized.get("confidence"),
                "confidence_score": normalized.get("confidence_score"),
                "assessment": normalized.get("assessment"),
                "verdict_reason": normalized.get("verdict_reason"),
                "explanation": normalized.get("explanation") or [],
                "limits": normalized.get("limits") or [],
                "score": normalized.get("score"),
                "score_available": normalized.get("score_available"),
                "malscore": normalized.get("malscore"),
                "score_scale": normalized.get("score_scale"),
                "score_methodology": normalized.get("score_methodology"),
                "signature_names": normalized.get("signature_names") or [],
                "signature_count": normalized.get("signature_count"),
                "signature_categories": normalized.get("signature_categories") or {},
                "commands": normalized.get("commands") or [],
                "behavior_summary": normalized.get("behavior_summary") or {},
                "api_call_count": normalized.get("api_call_count"),
                "api_categories": normalized.get("api_categories") or {},
                "high_signal_apis": normalized.get("high_signal_apis") or [],
                "dropped_files": normalized.get("dropped_files") or [],
                "evidence_counts": normalized.get("evidence_counts"),
                "machine_status": normalized.get("machine_status"),
                "machine_name": normalized.get("machine_name"),
                "duration_s": normalized.get("duration_s"),
                "cape_timeout_s": normalized.get("cape_timeout_s"),
                "not_safety_verdict": normalized.get("not_safety_verdict"),
                "detonation_type": normalized.get("detonation_type"),
                "provenance": normalized.get("provenance"),
                "report_summary": report_summary,
            }
            if not reported_sha:
                _cape_adapter_event(lifecycle, "normalize", "partial", run_id=run_id, detail="missing target sha256")
                return _cape_adapter_result(
                    expected, status="partial", lifecycle=lifecycle, run_id=run_id,
                    artifacts=artifacts, cancel_event=cancel_event, partial=True,
                    last_state=last_state,
                    reason="CAPE report has no target SHA-256; binding to the submitted sample is unverified",
                    **normalized_fields,
                )
            _cape_adapter_event(lifecycle, "normalize", "ok", run_id=run_id, verdict=normalized.get("verdict"))
            _cape_adapter_event(lifecycle, "complete", "ok", run_id=run_id, provenance=normalized.get("provenance"))
            return _cape_adapter_result(
                expected, status="completed", lifecycle=lifecycle, run_id=run_id,
                artifacts=artifacts, cancel_event=cancel_event, last_state=last_state,
                **normalized_fields,
            )
    except (httpx.HTTPError, OSError) as exc:
        _cape_adapter_event(lifecycle, "transport", "error", detail=f"{type(exc).__name__}")
        return _cape_adapter_result(
            expected, status="error", lifecycle=lifecycle, run_id=run_id,
            artifacts=artifacts, cancel_event=cancel_event,
            reason=f"CAPE transport error: {type(exc).__name__}: {exc}",
        )
