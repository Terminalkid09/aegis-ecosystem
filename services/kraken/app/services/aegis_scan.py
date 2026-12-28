"""Optional Aegis deep-static engine client (Kraken -> Aegis Brain).

The sample is uploaded to the Brain's internal Total engine with the service
API key (``AEGIS_TOTAL_KEY``, the same shared ``KRAKEN_INGEST_KEY``). Nothing
is executed: the Brain runs parsers, YARA and disassembly only. The returned
report is bounded and normalized into Kraken's own report shape so the Kraken
UI never displays unbounded third-party JSON.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict

import httpx

from app.core.config import settings

_MAX_ITEMS = 100
_MAX_ITEM_BYTES = 4096
_IOC_KEYS = ("ips", "domains", "urls", "sha256", "emails")


class AegisScanError(RuntimeError):
    pass


def _clip(value: Any, limit: int) -> str:
    return str(value or "").strip()[:limit]


def _fits(value: Any, max_bytes: int = _MAX_ITEM_BYTES) -> bool:
    try:
        return len(json.dumps(value, default=str).encode("utf-8")) <= max_bytes
    except Exception:
        return False


def _bounded_list(value: Any, limit: int = _MAX_ITEMS) -> list[Any]:
    if not isinstance(value, list):
        return []
    out: list[Any] = []
    for item in value[:limit]:
        if _fits(item):
            out.append(item)
    return out


def _clean_iocs(raw: Any) -> Dict[str, list[str]]:
    if not isinstance(raw, dict):
        return {key: [] for key in _IOC_KEYS}
    out: Dict[str, list[str]] = {}
    for key in _IOC_KEYS:
        values = raw.get(key) if isinstance(raw.get(key), list) else []
        out[key] = sorted({_clip(v, 512) for v in values if _clip(v, 512)})[:200]
    return out


def _extract_iocs(engines: Dict[str, Any], files: list[Any]) -> Dict[str, list[str]]:
    merged = {key: set() for key in _IOC_KEYS}
    sources: list[Any] = [engines.get("iocs_found")]
    for entry in files[:50]:
        if isinstance(entry, dict):
            sources.append(entry.get("iocs"))
    aliases = {
        "ips": ("ips", "ipv4", "ip"),
        "domains": ("domains", "domain"),
        "urls": ("urls", "url"),
        "sha256": ("sha256", "hashes", "hash"),
        "emails": ("emails", "email"),
    }
    for source in sources:
        if not isinstance(source, dict):
            continue
        for target, names in aliases.items():
            for name in names:
                values = source.get(name)
                if isinstance(values, list):
                    merged[target].update(_clip(v, 512) for v in values if _clip(v, 512))
    return {key: sorted(values)[:200] for key, values in merged.items()}


def _yara_summary(engines: Dict[str, Any]) -> Dict[str, Any]:
    raw = engines.get("yara") if isinstance(engines.get("yara"), dict) else {}
    summary: Dict[str, Any] = {"enabled": bool(raw.get("enabled"))}
    for key in ("rules_total", "rules_compiled", "rules_failed"):
        if key in raw:
            try:
                summary[key] = int(raw.get(key) or 0)
            except (TypeError, ValueError):
                pass
    for key in ("rules_sha", "engine", "error", "note"):
        if raw.get(key):
            summary[key] = _clip(raw[key], 300)
    matches = raw.get("matches")
    if isinstance(matches, list):
        summary["matches_count"] = len(matches)
        bounded_matches: list[Any] = []
        for match in matches[:50]:
            if isinstance(match, dict):
                compact = {
                    "rule": _clip(match.get("rule") or match.get("name"), 200),
                    "path": _clip(match.get("path") or match.get("file"), 400),
                }
                if match.get("tags"):
                    compact["tags"] = _bounded_list(match.get("tags"), 10)
                bounded_matches.append(compact)
            else:
                bounded_matches.append({"rule": _clip(match, 200)})
        summary["matches"] = bounded_matches
    return summary


def _file_summaries(files: list[Any]) -> tuple[list[Dict[str, Any]], list[Dict[str, Any]]]:
    summaries: list[Dict[str, Any]] = []
    findings: list[Dict[str, Any]] = []
    for entry in files[:50]:
        if not isinstance(entry, dict):
            continue
        path = _clip(entry.get("path") or entry.get("name"), 512)
        entry_findings = entry.get("findings") if isinstance(entry.get("findings"), list) else []
        summaries.append({
            "path": path,
            "format": _clip(entry.get("format"), 120),
            "kind": _clip(entry.get("kind"), 40),
            "score": int(entry.get("score") or 0) if isinstance(entry.get("score"), (int, float)) else 0,
            "findings_count": len(entry_findings),
            "note": _clip(entry.get("note"), 500),
        })
        for finding in entry_findings[:100]:
            if not isinstance(finding, dict) or len(findings) >= _MAX_ITEMS:
                continue
            item: Dict[str, Any] = {
                "path": path,
                "type": _clip(finding.get("type") or "finding", 80),
                "severity": _clip(finding.get("severity") or "info", 32),
                "detail": _clip(finding.get("detail"), 1000),
            }
            if finding.get("mitre"):
                item["mitre"] = _clip(finding.get("mitre"), 64)
            if _fits(item):
                findings.append(item)
    return summaries, findings


def normalize_aegis_report(payload: Dict[str, Any], expected_sha: str) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise AegisScanError("Aegis response is not a JSON object")
    reported_sha = _clip(payload.get("sha256"), 64).lower()
    if reported_sha and reported_sha != expected_sha.lower():
        raise AegisScanError("Aegis report SHA-256 does not match the sample")
    engines = payload.get("engines") if isinstance(payload.get("engines"), dict) else {}
    files = payload.get("files") if isinstance(payload.get("files"), list) else []
    files_out, findings = _file_summaries(files)
    disasm_raw = engines.get("disasm") if isinstance(engines.get("disasm"), dict) else {}
    parsers = [
        name for name in (
            "pe_parser", "elf_parser", "macho_parser", "office_parser",
            "pdf_parser", "archive_parser", "strings_scan", "secret_scan",
        )
        if isinstance(engines.get(name), dict) and engines[name].get("enabled")
    ]
    try:
        score = int(payload.get("score") or 0)
    except (TypeError, ValueError):
        score = 0
    report_id = payload.get("report_id", payload.get("id"))
    return {
        "status": "completed",
        "engine": "aegis-total",
        "sha256": expected_sha.lower(),
        "verdict": _clip(payload.get("verdict") or "unknown", 32),
        "score": max(0, min(score, 100)),
        "kind": _clip(payload.get("kind") or "file", 32),
        "detected_format": _clip(payload.get("detected_format"), 64),
        "provenance": "aegis-total:static",
        "report_id": report_id if isinstance(report_id, (int, str)) else None,
        "cached": bool(payload.get("cached")),
        "parsers": parsers,
        "yara": _yara_summary(engines),
        "disasm": {
            "enabled": bool(disasm_raw.get("enabled")),
            "engine": _clip(disasm_raw.get("engine"), 160),
            "reason": _clip(disasm_raw.get("reason"), 300),
        },
        "findings": findings,
        "files": files_out,
        "iocs": _extract_iocs(engines, files),
        "limitations": ["Aegis deep static: additional static analysis; the sample is never executed."],
    }


async def scan_with_aegis(local_path: str, filename: str, expected_sha: str) -> Dict[str, Any]:
    base = (settings.AEGIS_TOTAL_URL or "").strip().rstrip("/")
    key = (settings.AEGIS_TOTAL_KEY or "").strip()
    if not base or not key:
        raise AegisScanError("Aegis deep static is not configured")
    timeout = httpx.Timeout(float(settings.AEGIS_TOTAL_TIMEOUT_S or 180.0), connect=10.0)
    headers = {"X-Api-Key": key}
    try:
        raw = await asyncio.to_thread(Path(local_path).read_bytes)
    except OSError as exc:
        raise AegisScanError(f"Could not read the sample: {exc}") from exc
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.post(
                f"{base}/upload",
                headers=headers,
                data={"accept_disclaimer": "true"},
                files={"file": (filename or "upload.bin", raw, "application/octet-stream")},
            )
            if response.status_code >= 400:
                detail = ""
                try:
                    detail = _clip(response.json().get("detail"), 300)
                except Exception:
                    detail = _clip(response.text, 300)
                raise AegisScanError(f"Aegis deep static failed (HTTP {response.status_code}): {detail}")
            try:
                payload = response.json()
            except ValueError as exc:
                raise AegisScanError("Aegis returned a non-JSON response") from exc
            if not isinstance(payload, dict):
                raise AegisScanError("Aegis returned an unexpected response")
            # Cached uploads only return the summary; fetch the stored report
            # so the Kraken UI still receives findings and engine details.
            if payload.get("cached") or "files" not in payload or "engines" not in payload:
                try:
                    stored = await client.get(f"{base}/reports/{expected_sha}", headers=headers)
                    if stored.status_code == 200:
                        stored_payload = stored.json()
                        if isinstance(stored_payload, dict):
                            payload = {**stored_payload, **payload}
                except (httpx.HTTPError, ValueError):
                    pass
            return normalize_aegis_report(payload, expected_sha)
    except AegisScanError:
        raise
    except httpx.TimeoutException as exc:
        raise AegisScanError("Aegis deep static timed out") from exc
    except httpx.HTTPError as exc:
        raise AegisScanError(f"Aegis deep static unreachable: {type(exc).__name__}") from exc
