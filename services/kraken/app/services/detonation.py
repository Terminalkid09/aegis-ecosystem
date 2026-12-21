"""Optional sandbox detonation adapter.

Kraken never executes an uploaded sample inside the web process. Two modes:

- ``http`` (default): POST the sample to an internal worker/bridge at
  ``DETONATION_URL`` and import the bounded JSON report it returns.
- ``cape``: native client for a self-hosted CAPEv2 sandbox (free, open
  source). It submits the file, polls the task until ``reported`` and maps the
  JSON report into the same bounded shape.

Without a configured worker the analysis remains static and the report
explicitly says so.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict

import httpx

from app.core.config import settings

_MAX_ITEMS = 200
_MAX_ITEM_BYTES = 4096
_CAPE_DONE = frozenset({"reported"})
_CAPE_FAILED = frozenset({
    "failed_analysis", "failed_processing", "failed_reporting", "banned", "failed",
})


class DetonationError(RuntimeError):
    pass


def _bounded_items(value: Any, max_items: int = _MAX_ITEMS) -> list[Any]:
    if not isinstance(value, list):
        return []
    out: list[Any] = []
    for item in value[:max_items]:
        try:
            if len(json.dumps(item, default=str).encode("utf-8")) <= _MAX_ITEM_BYTES:
                out.append(item)
        except Exception:
            continue
    return out


def _clean_list(values: Any) -> list[str]:
    if not isinstance(values, (list, tuple)):
        return []
    return sorted({str(v).strip()[:512] for v in values if str(v).strip()})[:200]


def normalize_report(payload: Dict[str, Any], expected_sha: str) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise DetonationError("detonation response is not a JSON object")
    reported_sha = str(payload.get("sha256") or "").lower()
    if reported_sha and reported_sha != expected_sha.lower():
        raise DetonationError("detonation response SHA-256 does not match the sample")
    iocs = payload.get("iocs") if isinstance(payload.get("iocs"), dict) else {}
    clean_iocs: Dict[str, list[str]] = {}
    for key in ("ips", "domains", "urls", "sha256", "emails"):
        values = iocs.get(key) if isinstance(iocs.get(key), list) else []
        clean_iocs[key] = sorted({str(v)[:512] for v in values if str(v).strip()})[:200]
    return {
        "status": "completed",
        "sha256": expected_sha,
        "process_tree": _bounded_items(payload.get("process_tree")),
        "dns_history": _bounded_items(payload.get("dns_history")),
        "iocs": clean_iocs,
        "mitre": _bounded_items(payload.get("mitre"), max_items=50),
        "behavior": _bounded_items(payload.get("behavior"), max_items=100),
        "verdict": str(payload.get("verdict") or "unknown")[:64],
        "score": int(payload.get("score") or 0),
        "provenance": "detonation:http",
    }


def _collect_techniques(container: Any, out: Dict[str, str]) -> None:
    """Collect ATT&CK ids from the several shapes CAPEv2 has used."""
    if not isinstance(container, dict):
        return
    for key in ("ttp", "ttps", "attack_id", "attack"):
        raw = container.get(key)
        if raw is None:
            continue
        items = raw if isinstance(raw, list) else [raw]
        for item in items:
            tid: Any = ""
            name = ""
            if isinstance(item, str):
                tid = item
            elif isinstance(item, dict):
                tid = item.get("ttp") or item.get("id") or item.get("technique") or ""
                name = str(item.get("name") or item.get("ttp_name") or "")
            if not isinstance(tid, str):
                continue
            normalized = tid.strip().upper()
            if (
                normalized.startswith("T")
                and len(normalized) <= 16
                and normalized[1:].split(".")[0].isdigit()
            ):
                out.setdefault(normalized, (name or normalized)[:256])


def normalize_cape_report(
    payload: Dict[str, Any], expected_sha: str, task_id: str = ""
) -> Dict[str, Any]:
    """Map a CAPEv2 JSON report into Kraken's bounded detonation shape.

    CAPEv2 publishes ``malscore`` (0-10) and no verdict string; the verdict is
    derived here: >= 7.0 malicious, >= 3.0 suspicious, > 0 unknown, 0 benign.
    """
    if not isinstance(payload, dict):
        raise DetonationError("CAPE report is not a JSON object")
    target = payload.get("target") if isinstance(payload.get("target"), dict) else {}
    target_file = target.get("file") if isinstance(target.get("file"), dict) else {}
    reported_sha = str(
        target_file.get("sha256") or payload.get("sha256") or ""
    ).lower()
    if reported_sha and reported_sha != expected_sha.lower():
        raise DetonationError("CAPE report SHA-256 does not match the sample")

    behavior = payload.get("behavior") if isinstance(payload.get("behavior"), dict) else {}
    network = payload.get("network") if isinstance(payload.get("network"), dict) else {}

    process_tree: list[Dict[str, Any]] = []
    raw_processes = behavior.get("processes") if isinstance(behavior.get("processes"), list) else []
    for proc in raw_processes[:200]:
        if not isinstance(proc, dict):
            continue
        item: Dict[str, Any] = {
            "pid": proc.get("process_id", proc.get("pid")),
            "ppid": proc.get("parent_id", proc.get("ppid")),
            "name": proc.get("process_name") or proc.get("name") or "",
        }
        module_path = proc.get("module_path") or proc.get("path")
        if module_path:
            item["path"] = str(module_path)[:512]
        process_tree.append(item)

    dns_history: list[Dict[str, str]] = []
    domain_names: list[str] = []
    raw_domains = network.get("domains") if isinstance(network.get("domains"), list) else []
    for entry in raw_domains[:200]:
        if isinstance(entry, dict):
            name = entry.get("domain") or entry.get("name") or entry.get("host")
            if not isinstance(name, str) or not name.strip():
                continue
            domain_names.append(name.strip()[:512])
            answer = entry.get("ip") or entry.get("answer")
            if not answer and isinstance(entry.get("ips"), list) and entry["ips"]:
                answer = entry["ips"][0]
            record = {"query": name.strip()[:512]}
            if answer is not None:
                record["answer"] = str(answer)[:512]
            dns_history.append(record)
        elif isinstance(entry, str) and entry.strip():
            domain_names.append(entry.strip()[:512])
            dns_history.append({"query": entry.strip()[:512]})

    host_ips: list[str] = []
    raw_hosts = network.get("hosts") if isinstance(network.get("hosts"), list) else []
    for entry in raw_hosts:
        candidate = (entry.get("ip") or entry.get("address")) if isinstance(entry, dict) else entry
        if isinstance(candidate, str) and candidate.strip():
            host_ips.append(candidate.strip()[:512])

    urls: list[str] = []
    raw_http = network.get("http") if isinstance(network.get("http"), list) else []
    for entry in raw_http:
        if isinstance(entry, dict):
            uri = entry.get("uri") or entry.get("url")
            if isinstance(uri, str) and uri.strip():
                urls.append(uri.strip()[:512])

    techniques: Dict[str, str] = {}
    _collect_techniques(payload, techniques)
    raw_signatures = payload.get("signatures") if isinstance(payload.get("signatures"), list) else []
    behavior_items: list[Dict[str, Any]] = []
    for sig in raw_signatures[:100]:
        if not isinstance(sig, dict):
            continue
        _collect_techniques(sig, techniques)
        name = str(sig.get("name") or sig.get("description") or "").strip()
        if not name:
            continue
        item: Dict[str, Any] = {"action": name[:512]}
        if sig.get("description"):
            item["description"] = str(sig.get("description"))[:1024]
        if sig.get("severity") is not None:
            item["severity"] = str(sig.get("severity"))[:32]
        if sig.get("confidence") is not None:
            item["confidence"] = sig.get("confidence")
        behavior_items.append(item)

    iocs = {
        "ips": _clean_list(host_ips),
        "domains": _clean_list(domain_names),
        "urls": _clean_list(urls),
        "sha256": [expected_sha.lower()] if expected_sha else [],
        "emails": [],
    }

    score = 0
    verdict = "unknown"
    malscore = payload.get("malscore")
    if isinstance(malscore, (int, float)) and not isinstance(malscore, bool):
        clamped = max(0.0, min(10.0, float(malscore)))
        score = int(round(clamped * 10))
        if clamped >= 7.0:
            verdict = "malicious"
        elif clamped >= 3.0:
            verdict = "suspicious"
        elif clamped > 0.0:
            verdict = "unknown"
        else:
            verdict = "benign"

    provenance = "detonation:cape" + (f":{task_id}" if task_id else "")
    return {
        "status": "completed",
        "sha256": expected_sha,
        "process_tree": _bounded_items(process_tree),
        "dns_history": _bounded_items(dns_history),
        "iocs": iocs,
        "mitre": [
            {"technique": tid, "name": name}
            for tid, name in list(techniques.items())[:50]
        ],
        "behavior": _bounded_items(behavior_items, max_items=100),
        "verdict": verdict,
        "score": score,
        "provenance": provenance,
    }


async def _load_sample(path: str) -> bytes:
    raw = await asyncio.to_thread(Path(path).read_bytes)
    if len(raw) > settings.FILE_ANALYSIS_MAX_BYTES:
        raise DetonationError("sample exceeds the detonation size limit")
    return raw


def _cape_error(body: Dict[str, Any]) -> str:
    error = body.get("error")
    if error is True:
        return str(body.get("error_value") or body.get("message") or "CAPE reported an error")[:500]
    if isinstance(error, str) and error.strip():
        return error.strip()[:500]
    if isinstance(error, dict) and error:
        return str(error)[:500]
    return ""


async def _cape_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    headers: Dict[str, str],
    what: str,
    **kwargs: Any,
) -> httpx.Response:
    try:
        response = await client.request(method, url, headers=headers, **kwargs)
    except (httpx.HTTPError, OSError) as exc:
        raise DetonationError(f"CAPE {what} request failed: {exc}") from exc
    if response.status_code < 200 or response.status_code >= 300:
        raise DetonationError(f"CAPE {what} returned HTTP {response.status_code}")
    return response


def _json_object(response: httpx.Response, what: str) -> Dict[str, Any]:
    try:
        body = response.json()
    except Exception as exc:
        raise DetonationError(f"CAPE {what} response is not JSON") from exc
    if not isinstance(body, dict):
        raise DetonationError(f"CAPE {what} response is not a JSON object")
    return body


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


async def _detonate_cape(path: str, filename: str, sha256: str) -> Dict[str, Any]:
    base = (settings.CAPE_URL or "").rstrip("/")
    if not base:
        return {
            "status": "not_configured",
            "reason": "CAPE_URL is empty",
        }
    raw = await _load_sample(path)
    headers = {}
    if settings.CAPE_API_TOKEN:
        headers["Authorization"] = f"Token {settings.CAPE_API_TOKEN}"
    total_timeout = max(
        1.0, float(getattr(settings, "DETONATION_TIMEOUT_S", 120.0) or 120.0)
    )
    poll_interval = max(
        0.05, float(getattr(settings, "CAPE_POLL_INTERVAL_S", 5.0) or 5.0)
    )
    deadline = asyncio.get_running_loop().time() + total_timeout
    form: Dict[str, str] = {}
    machine = (getattr(settings, "CAPE_MACHINE", "") or "").strip()
    if machine:
        form["machine"] = machine
    sample_name = filename[:255] or "sample.bin"

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(max(1.0, min(30.0, total_timeout))),
        follow_redirects=False,
    ) as client:
        response = await _cape_request(
            client,
            "POST",
            f"{base}/apiv2/tasks/create/file/",
            headers,
            "submission",
            data=form,
            files={"file": (sample_name, raw, "application/octet-stream")},
        )
        body = _json_object(response, "submission")
        error = _cape_error(body)
        if error:
            raise DetonationError(f"CAPE submission failed: {error}")
        task_id = None
        data = body.get("data")
        if isinstance(data, dict):
            ids = data.get("task_ids")
            if isinstance(ids, list) and ids:
                task_id = ids[0]
            if task_id is None:
                task_id = data.get("task_id")
        if task_id is None:
            task_id = body.get("task_id")
        if task_id is None:
            raise DetonationError("CAPE submission returned no task id")
        task_id = str(task_id).strip()
        if not task_id.isdigit():
            raise DetonationError("CAPE submission returned an invalid task id")

        state = ""
        while True:
            response = await _cape_request(
                client,
                "GET",
                f"{base}/apiv2/tasks/status/{task_id}/",
                headers,
                "status",
            )
            body = _json_object(response, "status")
            error = _cape_error(body)
            if error:
                raise DetonationError(f"CAPE status failed: {error}")
            state = _cape_task_state(body)
            if state in _CAPE_DONE:
                break
            if state in _CAPE_FAILED:
                raise DetonationError(f"CAPE task {task_id} ended in state {state}")
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise DetonationError(
                    f"CAPE task {task_id} timed out after {total_timeout:.0f}s "
                    f"(last state: {state or 'unknown'})"
                )
            await asyncio.sleep(min(poll_interval, remaining))

        response = await _cape_request(
            client,
            "GET",
            f"{base}/apiv2/tasks/get/report/{task_id}/json/",
            headers,
            "report",
        )
        report = _json_object(response, "report")
        error = _cape_error(report)
        if error:
            raise DetonationError(f"CAPE report failed: {error}")
        return normalize_cape_report(report, sha256, task_id=task_id)


async def detonate_sample(path: str, filename: str, sha256: str) -> Dict[str, Any]:
    if not settings.DETONATION_ENABLED:
        return {
            "status": "disabled",
            "reason": "DETONATION_ENABLED is false",
        }
    provider = (getattr(settings, "DETONATION_PROVIDER", "http") or "http").strip().lower()
    if provider == "cape":
        return await _detonate_cape(path, filename, sha256)
    if provider != "http":
        raise DetonationError(f"unsupported DETONATION_PROVIDER: {provider}")
    if not settings.DETONATION_URL:
        return {
            "status": "not_configured",
            "reason": "DETONATION_URL is empty",
        }
    raw = await _load_sample(path)
    headers = {}
    if settings.DETONATION_TOKEN:
        headers["Authorization"] = f"Bearer {settings.DETONATION_TOKEN}"
    try:
        async with httpx.AsyncClient(
            timeout=settings.DETONATION_TIMEOUT_S, follow_redirects=False
        ) as client:
            response = await client.post(
                settings.DETONATION_URL,
                headers=headers,
                data={"sha256": sha256},
                files={"file": (filename[:255] or "sample.bin", raw,
                                "application/octet-stream")},
            )
    except (httpx.HTTPError, OSError) as exc:
        raise DetonationError(f"detonation request failed: {exc}") from exc
    if response.status_code < 200 or response.status_code >= 300:
        raise DetonationError(f"detonation returned HTTP {response.status_code}")
    try:
        payload = response.json()
    except Exception as exc:
        raise DetonationError("detonation response is not JSON") from exc
    return normalize_report(payload, sha256)
