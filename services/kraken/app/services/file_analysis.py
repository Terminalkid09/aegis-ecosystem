"""Asynchronous file intelligence for uploaded files and ZIP archives.

Static analysis is always bounded and local. Samples are stored through the
object-store abstraction (local volume or S3/MinIO), and each job has its own
key. A background worker claims queued/running jobs with a Redis lease, so a
process restart does not leave a job stranded. An optional external detonator
can add process tree and DNS history; without it the report says static-only.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import threading
import uuid
import weakref
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import httpx
from fastapi import UploadFile
from loguru import logger
from sqlalchemy import select, update

from app.core.config import settings
from app.db.session import AsyncSessionLocal
from app.models.models import AnalysisJob
from app.services import object_store, static_triage
from app.services.detonation import DetonationError, detonate_sample, normalize_cape_report
from app.services.aegis_ingest import enqueue_detonation_event
from app.services.aegis_scan import AegisScanError, scan_with_aegis

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
_URL = re.compile(r"https?://[^\s\"'<>]{4,512}", re.I)
_SHA256 = re.compile(r"\b[a-f0-9]{64}\b", re.I)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w.-]+\.[a-z]{2,24}\b", re.I)

_STATIC_LIMITATION = (
    "static-only: no process tree or DNS history; configure DETONATION_URL "
    "to import behaviour from an isolated detonator"
)

ENGINE_KRAKEN = "kraken"
ENGINE_AEGIS = "aegis"
ENGINE_DETONATION = "detonation"
ALLOWED_ENGINES = frozenset({ENGINE_KRAKEN, ENGINE_AEGIS, ENGINE_DETONATION})


def default_engines() -> list[str]:
    """Legacy default: Kraken static plus detonation only when configured."""
    engines = [ENGINE_KRAKEN]
    if settings.DETONATION_ENABLED:
        engines.append(ENGINE_DETONATION)
    return engines


def normalize_engines(raw: Any) -> list[str]:
    """Validate a requested engine list; Kraken static is always required."""
    if raw is None:
        return default_engines()
    if isinstance(raw, str):
        items = [part.strip().lower() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, (list, tuple)):
        items = [str(part).strip().lower() for part in raw if str(part).strip()]
    else:
        raise ValueError("engines must be a comma-separated list")
    unknown = [item for item in items if item not in ALLOWED_ENGINES]
    if unknown:
        raise ValueError(f"unknown scan engine: {unknown[0]}")
    deduped: list[str] = []
    for item in items:
        if item not in deduped:
            deduped.append(item)
    if not deduped:
        raise ValueError("at least one scan engine is required")
    if ENGINE_KRAKEN not in deduped:
        raise ValueError("Kraken static is the required base engine")
    return deduped


def storage_dir() -> str:
    return object_store.local_root()


async def store_upload(upload: UploadFile, job_id: Optional[str] = None) -> tuple[str, str, int]:
    return await object_store.store_upload(upload, job_id or uuid.uuid4().hex)


async def delete_stored_sample(path: Optional[str]) -> bool:
    return await object_store.delete_stored_sample(path)


def _indicators(raw: bytes) -> Dict[str, list[str]]:
    text = "\n".join(
        part.decode("utf-8", "replace")
        for part in re.findall(rb"[ -~]{4,}", raw[:8 * 1024 * 1024])[:20000]
    )
    values: Dict[str, set[str]] = {"ips": set(), "domains": set(), "urls": set(),
                                   "sha256": set(), "emails": set()}
    for match in _IP.findall(text):
        values["ips"].add(match)
    for match in _DOMAIN.findall(text):
        if static_triage.is_likely_file_domain(match):
            continue
        values["domains"].add(match)
    for match in _URL.findall(text):
        values["urls"].add(match)
    for match in _SHA256.findall(text):
        values["sha256"].add(match.lower())
    for match in _EMAIL.findall(text):
        values["emails"].add(match)
    return {key: sorted(items)[:200] for key, items in values.items()}


def _zip_manifest(path: str) -> list[dict[str, Any]]:
    if not zipfile.is_zipfile(path):
        return []
    entries: list[dict[str, Any]] = []
    total = 0
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist()[:500]:
                name = os.path.normpath(info.filename)
                if name.startswith("..") or os.path.isabs(name):
                    continue
                total += max(0, int(info.file_size or 0))
                if total > settings.MALWARE_MAX_SESSION_BYTES:
                    break
                entries.append({"name": name[:512], "size": int(info.file_size or 0),
                                "compressed_size": int(info.compress_size or 0)})
    except (OSError, zipfile.BadZipFile):
        return []
    return entries


def _candidate_sigma(sha: str, filename: str, indicators: Dict[str, list[str]]) -> str:
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", filename or "sample")[:80]
    domains = indicators.get("domains", [])[:5]
    lines = [
        "title: Kraken candidate file indicator",
        f"id: kraken-candidate-{sha[:12]}",
        "status: experimental",
        "description: Generated from bounded static analysis; requires analyst review.",
        "logsource:",
        "  product: kraken",
        "detection:",
        "  selection:",
        f"    file_name|endswith: \"{safe_name}\"",
    ]
    if domains:
        lines += ["  network:", "    dst_domain|contains:"]
        lines += [f"      - \"{domain}\"" for domain in domains]
        lines += ["  condition: selection or network"]
    else:
        lines += ["  condition: selection"]
    lines += [
        "falsepositives:",
        "  - Legitimate file with the same name",
        "level: low",
        "tags:",
        "  - attack.t1204",
    ]
    return "\n".join(lines) + "\n"


def _display_filename(filename: Any) -> str:
    """Bound a user-controlled display filename and replace control characters."""
    cleaned = "".join(
        ch if ord(ch) >= 32 and ord(ch) != 127 else "?" for ch in str(filename or "")
    )
    return cleaned[:255]


def _error_analysis_report(
    filename: str,
    sha256: str,
    size: int,
    message: str,
    *,
    requested: Optional[list[str]] = None,
) -> Dict[str, Any]:
    """Structured report for an analysis failure; never a no-indicator result."""
    text = str(message or "analysis failed")[:500]
    triage = static_triage.make_error_report(
        text, filename=filename, file_type="binary", sha256=sha256 or "", size=int(size or 0)
    )
    triage["tool"] = {"name": static_triage.TOOL_NAME, "version": settings.APP_VERSION}
    analyzed_at = datetime.now(timezone.utc).isoformat()
    report_provenance = "static-only; static triage error; no execution, network or sandbox detonation"
    indicators = {"ips": [], "domains": [], "urls": [], "sha256": [], "emails": []}
    report: Dict[str, Any] = {
        "filename": _display_filename(filename),
        "sha256": sha256 or "",
        "size": int(size or 0),
        "file_type": triage.get("file_type", "binary"),
        "language": triage.get("language"),
        "parser": triage.get("parser"),
        "analysis_status": "error",
        "verdict": "inconclusive",
        "verdict_reason": triage["verdict_reason"],
        "confidence": "low",
        "confidence_reason": triage["confidence_reason"],
        "risk": triage.get("risk"),
        "risk_score": triage.get("risk_score"),
        "risk_status": triage.get("risk_status"),
        "next_step": triage.get("next_step"),
        "status_reason": triage.get("status_reason"),
        "static_triage": triage,
        "coverage": triage["coverage"],
        "limits": triage.get("limits"),
        "indicators": triage.get("indicators"),
        "zip_entries": [],
        "iocs": indicators,
        "process_tree": [],
        "dns_history": [],
        "candidate_sigma": "",
        "provenance": report_provenance,
        "limitations": [f"static triage error: {text}", _STATIC_LIMITATION],
        "analyzed_at": analyzed_at,
        "error": text,
        "engine": triage["engine"],
        "detonation": {"status": "not_run"},
        "aegis_summary": _build_aegis_summary(
            filename=filename, sha256=sha256 or "", triage=triage,
            indicators=indicators, report_provenance=report_provenance,
            analyzed_at=analyzed_at,
        ),
    }
    if requested is not None:
        report["requested_engines"] = requested
    return report


def analyze_sample(path: str, filename: str) -> Dict[str, Any]:
    """Pure, bounded static analysis. Never executes the sample."""
    st = os.stat(path)
    max_prefix = settings.FILE_ANALYSIS_MAX_BYTES + 1
    digest = hashlib.sha256()
    chunks: list[bytes] = []
    kept = 0
    # Hash the complete stored sample while retaining only the bounded prefix
    # needed by the bounded static triage.  Hashing only the prefix would give
    # a wrong SHA-256 for samples larger than FILE_ANALYSIS_MAX_BYTES.
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            if kept < max_prefix:
                part = chunk[: max_prefix - kept]
                chunks.append(part)
                kept += len(part)
    raw = b"".join(chunks)
    sha = digest.hexdigest()
    try:
        indicators = _indicators(raw)
        triage = static_triage.triage_sample(
            raw, filename, indicators, sha256=sha, size=st.st_size
        )
    except Exception as exc:
        logger.exception("Static triage failed for %s", _display_filename(filename))
        return _error_analysis_report(
            filename, sha, st.st_size, f"{type(exc).__name__}: {exc}"
        )
    analyzed_at = datetime.now(timezone.utc).isoformat()
    triage["tool"] = {"name": static_triage.TOOL_NAME, "version": settings.APP_VERSION}
    triage["engine"] = triage.get("engine") or {
        "name": static_triage.TOOL_NAME,
        "version": static_triage.ENGINE_VERSION,
    }
    triage_iocs = triage.get("iocs") if isinstance(triage.get("iocs"), dict) else {}
    if triage_iocs:
        indicators = _merge_iocs(indicators, triage_iocs)
    if str(triage.get("file_type", "")).startswith("source_"):
        # C/C++/script identifiers such as ``calc.add`` are not domains: for
        # source files keep only domains extracted from string literals by triage.
        allowed_domains = set((triage.get("network_literals") or {}).get("domains") or [])
        indicators["domains"] = sorted(
            domain for domain in indicators.get("domains", []) if domain in allowed_domains
        )
    limitations = [_STATIC_LIMITATION]
    if triage["status"] != "complete":
        limitations.insert(0, f"static triage {triage['status']}: {triage['verdict_reason']}")
    limitations.extend(triage.get("unknowns") or [])
    if triage.get("risk_status") == "scored":
        limitations.append(
            "risk score is experimental/lab-only and not calibrated on a labeled corpus; "
            "it is not an antivirus verdict or a probability of maliciousness"
        )
    report_provenance = "static-only; no execution, network or sandbox detonation"
    archive = triage.get("archive") if isinstance(triage.get("archive"), dict) else None
    report: Dict[str, Any] = {
        "filename": _display_filename(filename),
        "sha256": sha,
        "size": st.st_size,
        "file_type": triage["file_type"],
        "language": triage.get("language"),
        "parser": triage.get("parser"),
        # K4/K5: analysis state and technical judgment stay separate fields.
        "analysis_status": triage["status"],
        "verdict": triage["verdict"],
        "verdict_reason": triage["verdict_reason"],
        "confidence": triage["confidence"],
        "confidence_reason": triage["confidence_reason"],
        "risk": triage.get("risk"),
        "risk_score": triage.get("risk_score"),
        "risk_status": triage.get("risk_status"),
        "next_step": triage.get("next_step"),
        "status_reason": triage.get("status_reason"),
        "static_triage": triage,
        "engine": triage.get("engine"),
        "coverage": triage["coverage"],
        "limits": triage.get("limits"),
        "indicators": triage.get("indicators"),
        "zip_entries": _triage_zip_entries(triage),
        "iocs": indicators,
        "process_tree": [],
        "dns_history": [],
        "candidate_sigma": _candidate_sigma(sha, filename, indicators),
        "provenance": report_provenance,
        "limitations": limitations,
        "analyzed_at": analyzed_at,
        "error": triage.get("error"),
        "aegis_summary": _build_aegis_summary(
            filename=filename, sha256=sha, triage=triage, indicators=indicators,
            report_provenance=report_provenance, analyzed_at=analyzed_at,
        ),
    }
    if archive is not None:
        report["archive"] = archive
    return report


def _merge_iocs(base: Dict[str, list[str]], extra: Dict[str, Any]) -> Dict[str, list[str]]:
    merged = {key: set(base.get(key) or []) for key in ("ips", "domains", "urls", "sha256", "emails")}
    for key in merged:
        values = extra.get(key) if isinstance(extra, dict) else None
        if isinstance(values, list):
            merged[key].update(str(value)[:512] for value in values if str(value).strip())
    return {key: sorted(values)[:200] for key, values in merged.items()}


def _triage_zip_entries(triage: Dict[str, Any]) -> list[dict[str, Any]]:
    """Top-level archive manifest from bounded static triage (no host extraction)."""
    archive = triage.get("archive") if isinstance(triage.get("archive"), dict) else {}
    entries = archive.get("entries") if isinstance(archive.get("entries"), list) else []
    manifest: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("archive_path"):
            continue
        item: Dict[str, Any] = {
            "name": str(entry.get("name") or "")[:512],
            "size": int(entry.get("size") or 0),
            "compressed_size": int(entry.get("compressed_size") or 0),
        }
        for key in (
            "type", "unsafe", "traversal", "symlink", "encrypted", "skipped",
            "truncated", "analyzed", "sha256", "member_type",
        ):
            if key in entry:
                item[key] = entry[key]
        manifest.append(item)
    return manifest[: static_triage.ARCHIVE_MAX_ENTRIES]


def _build_aegis_summary(
    *,
    filename: str,
    sha256: str,
    triage: Dict[str, Any],
    indicators: Dict[str, list[str]],
    report_provenance: str,
    analyzed_at: str,
    job_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Signed-event-ready summary for Kraken -> Aegis (proposal, no sample bytes)."""
    risk = triage.get("risk") if isinstance(triage.get("risk"), dict) else {}
    methodology = risk.get("methodology") if isinstance(risk.get("methodology"), dict) else {}
    summary = triage.get("summary") if isinstance(triage.get("summary"), dict) else {}
    coverage = triage.get("coverage") if isinstance(triage.get("coverage"), dict) else {}
    parser = triage.get("parser") if isinstance(triage.get("parser"), dict) else {}
    engine = triage.get("engine") if isinstance(triage.get("engine"), dict) else {}
    findings = triage.get("findings") if isinstance(triage.get("findings"), list) else []
    rule_map: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        rule = str(finding.get("rule") or "unknown")
        severity = str(finding.get("severity") or "low").lower()
        entry = rule_map.setdefault(rule, {"rule": rule, "count": 0, "max_severity": severity})
        entry["count"] = int(entry["count"]) + 1
        weights = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        if weights.get(severity, 0) > weights.get(str(entry["max_severity"]), 0):
            entry["max_severity"] = severity
    rules = sorted(rule_map.values(), key=lambda item: (-int(item["count"]), str(item["rule"])))[:20]
    ioc_values: Dict[str, list[str]] = {}
    ioc_counts: Dict[str, int] = {}
    for key in ("ips", "domains", "urls", "sha256", "emails"):
        values = indicators.get(key) if isinstance(indicators.get(key), list) else []
        ioc_values[key] = [str(value)[:512] for value in values[:50]]
        ioc_counts[key] = len(values)
    links: Dict[str, Any] = {
        "report": f"/api/v1/ops/analysis-jobs/{job_id}" if job_id else None,
    }
    if job_id:
        links["correlation_id"] = f"kraken:analysis:{job_id}"[:64]
    return {
        "schema": "kraken.analysis_summary.v1",
        "sha256": sha256,
        "run_id": job_id,
        "filename": _display_filename(filename),
        "status": triage.get("status"),
        "verdict": triage.get("verdict"),
        "verdict_reason": str(triage.get("verdict_reason") or "")[:500],
        "confidence": triage.get("confidence"),
        "confidence_reason": str(triage.get("confidence_reason") or "")[:500],
        "risk": {
            "status": risk.get("status"),
            "score": risk.get("score"),
            "scale": risk.get("scale"),
            "experimental": True,
            "labeled_corpus": False,
            "methodology_id": methodology.get("id"),
            "methodology_version": methodology.get("version"),
            "reason": str(risk.get("reason") or "")[:500],
            "contributors": (risk.get("contributors") or [])[:20],
        },
        "coverage": {
            "formats": list(coverage.get("formats") or []),
            "checks_run": list(summary.get("checks_run") or [])[:24],
            "checks_limited": list(summary.get("checks_limited") or [])[:24],
            "checks_skipped": list(summary.get("checks_skipped") or [])[:24],
            "parser": {
                "kind": parser.get("kind"),
                "language": parser.get("language"),
                "name": parser.get("name"),
                "version": parser.get("version"),
            },
        },
        "indicators": {
            "findings_count": len(findings),
            "rules": rules,
            "network_literals_count": int(summary.get("network_literals_count") or 0),
            "iocs": ioc_values,
            "iocs_counts": ioc_counts,
        },
        "provenance": {
            "engine": engine.get("name"),
            "engine_version": engine.get("version"),
            "method": (triage.get("provenance") or {}).get("method"),
            "report_provenance": report_provenance,
            "analyzed_at": analyzed_at,
        },
        "links": links,
        "limits": list(triage.get("unknowns") or [])[:6],
        "sandbox_awareness": {
            "status": "not_assessed",
            "reason": "no guest Aegis telemetry is connected; observable environment checks, "
                      "delays/absence of expected behavior and expected vs observed "
                      "processes/connections were not collected",
            "observable_evidence_fields": [
                "declared_environment_checks",
                "delay_or_absence_of_expected_behavior",
                "expected_processes",
                "observed_processes",
                "expected_connections",
                "observed_connections",
            ],
            "guest_telemetry": {"connected": False, "source": None},
            "no_activity_is_not_safe": True,
            "detection_guaranteed": False,
        },
        "sample_bytes_included": False,
        "secrets_included": False,
        "not_antivirus_verdict": True,
    }


def _attach_aegis_run(report: Dict[str, Any], job_id: str) -> None:
    summary = report.get("aegis_summary")
    if not isinstance(summary, dict):
        return
    summary["run_id"] = job_id
    links = summary.get("links") if isinstance(summary.get("links"), dict) else {}
    links["report"] = f"/api/v1/ops/analysis-jobs/{job_id}"
    links["correlation_id"] = f"kraken:analysis:{job_id}"[:64]
    summary["links"] = links


def _merge_detonation(report: Dict[str, Any], detonation: Dict[str, Any]) -> Dict[str, Any]:
    report["process_tree"] = detonation.get("process_tree") or []
    report["dns_history"] = detonation.get("dns_history") or []
    report["iocs"] = _merge_iocs(report.get("iocs") or {}, detonation.get("iocs") or {})
    report["mitre"] = detonation.get("mitre") or []
    report["behavior"] = detonation.get("behavior") or []
    merged: Dict[str, Any] = {
        "status": detonation.get("status"),
        "adapter_status": detonation.get("adapter_status"),
        "verdict": detonation.get("verdict"),
        "score": detonation.get("score"),
        "provenance": detonation.get("provenance"),
    }
    for key in (
        "run_id", "sample_sha256", "lifecycle", "artifacts", "adapter",
        "reason", "report_summary", "timeout_s", "cancel_requested", "timeout",
    ):
        if key in detonation:
            merged[key] = detonation[key]
    report["detonation"] = merged
    provenance = str(detonation.get("provenance") or "detonation:http")
    aegis = report.get("aegis") if isinstance(report.get("aegis"), dict) else {}
    prefix = "static+aegis-static+" if aegis.get("status") == "completed" else "static+"
    report["provenance"] = f"{prefix}{provenance}"
    report["confidence"] = "medium" if detonation.get("verdict") in ("malicious", "suspicious") else "low"
    report["limitations"] = list(detonation.get("limitations") or [])
    _sync_aegis_summary_detonation(report)
    return report


def _sync_aegis_summary_detonation(report: Dict[str, Any]) -> None:
    """Keep the additive Aegis summary aligned with the detonation block."""
    summary = report.get("aegis_summary")
    if not isinstance(summary, dict):
        return
    provenance = summary.get("provenance")
    if not isinstance(provenance, dict):
        provenance = {}
        summary["provenance"] = provenance
    detonation = report.get("detonation") if isinstance(report.get("detonation"), dict) else {}
    provenance["report_provenance"] = report.get("provenance")
    provenance["detonation"] = {
        "status": detonation.get("status"),
        "run_id": detonation.get("run_id"),
        "provenance": detonation.get("provenance"),
        "verdict": detonation.get("verdict"),
        "score": detonation.get("score"),
    }
    awareness = summary.get("sandbox_awareness")
    if not isinstance(awareness, dict):
        awareness = {
            "observable_evidence_fields": [
                "declared_environment_checks",
                "delay_or_absence_of_expected_behavior",
                "expected_processes",
                "observed_processes",
                "expected_connections",
                "observed_connections",
            ],
            "guest_telemetry": {"connected": False, "source": None},
            "no_activity_is_not_safe": True,
            "detection_guaranteed": False,
        }
        summary["sandbox_awareness"] = awareness
    if detonation.get("status") == "completed":
        awareness["status"] = "inconclusive"
        awareness["reason"] = (
            "detonation completed without guest Aegis telemetry: observable "
            "environment checks, delays/absence of expected behavior and "
            "expected vs observed processes/connections are not available; "
            "absence of activity is not a safe verdict"
        )
    else:
        awareness["status"] = "not_assessed"
        awareness["reason"] = (
            "detonation did not complete and no guest Aegis telemetry is "
            "connected; sandbox-awareness was not assessed"
        )


def _detonation_result_block(detonation: Dict[str, Any]) -> Dict[str, Any]:
    """Preserve legacy and adapter fields for non-completed detonation results."""
    block: Dict[str, Any] = {
        "status": detonation.get("status"),
        "adapter_status": detonation.get("adapter_status"),
        "reason": detonation.get("reason"),
    }
    for key in (
        "run_id", "sample_sha256", "lifecycle", "artifacts", "adapter",
        "verdict", "score", "provenance", "timeout_s", "cancel_requested",
        "timeout", "last_state", "report_summary", "partial", "process_tree",
        "dns_history", "iocs", "mitre", "behavior",
    ):
        if key in detonation:
            block[key] = detonation[key]
    return block


_CAPE_DONE_STATES = frozenset({"reported"})
_CAPE_FAILED_STATES = frozenset(
    {"failed_analysis", "failed_processing", "failed_reporting", "banned", "failed"}
)
_CAPE_ADAPTER_NAME = "kraken-capev2-adapter"
_CAPE_ADAPTER_VERSION = "1.0"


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
                    _cape_adapter_event(lifecycle, "status", "error", run_id=run_id, detail=f"{type(exc).__name__}")
                    return _cape_adapter_result(
                        expected, status="error", lifecycle=lifecycle, run_id=run_id,
                        artifacts=artifacts, cancel_event=cancel_event,
                        reason=f"CAPE status request failed: {exc}",
                    )
                if status_response.status_code < 200 or status_response.status_code >= 300:
                    _cape_adapter_event(lifecycle, "status", "error", run_id=run_id, http_status=status_response.status_code)
                    return _cape_adapter_result(
                        expected, status="error", lifecycle=lifecycle, run_id=run_id,
                        artifacts=artifacts, cancel_event=cancel_event,
                        reason=f"CAPE status returned HTTP {status_response.status_code}",
                    )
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
            report_summary = {
                "verdict": normalized.get("verdict"),
                "score": normalized.get("score"),
                "process_tree_count": len(normalized.get("process_tree") or []),
                "dns_history_count": len(normalized.get("dns_history") or []),
                "behavior_count": len(normalized.get("behavior") or []),
                "mitre_count": len(normalized.get("mitre") or []),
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
                "score": normalized.get("score"),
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


async def _get_lock_client():
    try:
        from app.db.redis import get_redis
        return await get_redis()
    except Exception:
        return None


_ANALYSIS_SEMAPHORES: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, tuple[int, asyncio.Semaphore]]" = weakref.WeakKeyDictionary()


def _analysis_semaphore() -> asyncio.Semaphore:
    """One bounded execution semaphore per event loop (per process)."""
    loop = asyncio.get_running_loop()
    limit = max(1, int(settings.FILE_ANALYSIS_MAX_CONCURRENT))
    cached = _ANALYSIS_SEMAPHORES.get(loop)
    if cached is None or cached[0] != limit:
        cached = (limit, asyncio.Semaphore(limit))
        _ANALYSIS_SEMAPHORES[loop] = cached
    return cached[1]


_ANALYSIS_EXECUTORS: dict[int, ThreadPoolExecutor] = {}
_ANALYSIS_EXECUTORS_LOCK = threading.Lock()


def _analysis_executor() -> ThreadPoolExecutor:
    """Worker pool bounded by the same limit as the async semaphore.

    A timed-out ``wait_for`` cannot stop a running analysis thread. Bounding
    the pool itself keeps abandoned threads from exceeding the configured
    concurrency (and memory) when jobs time out.
    """
    limit = max(1, int(settings.FILE_ANALYSIS_MAX_CONCURRENT))
    with _ANALYSIS_EXECUTORS_LOCK:
        executor = _ANALYSIS_EXECUTORS.get(limit)
        if executor is None:
            executor = ThreadPoolExecutor(
                max_workers=limit, thread_name_prefix="kraken-analysis"
            )
            _ANALYSIS_EXECUTORS[limit] = executor
        return executor


async def run_analysis_job(
    job_id: str,
    session_factory=AsyncSessionLocal,
    lock_client=None,
) -> bool:
    """Run one job under the concurrency bound and a Redis lease."""
    async with _analysis_semaphore():
        return await _run_analysis_job_locked(job_id, session_factory, lock_client)


async def _run_analysis_job_locked(
    job_id: str,
    session_factory=AsyncSessionLocal,
    lock_client=None,
) -> bool:
    """Run one job under a Redis lease. False means another worker owns it."""
    lock = lock_client if lock_client is not None else await _get_lock_client()
    lock_key = f"kraken:analysis:lock:{job_id}"
    acquired = False
    if lock is not None:
        try:
            # The lease must outlive static analysis *and* the optional
            # detonator, otherwise a second worker can claim the same job
            # while the first is still waiting for a 120 s detonation.
            lease = int(settings.FILE_ANALYSIS_TIMEOUT_S) + 30
            if settings.DETONATION_ENABLED:
                lease += int(settings.DETONATION_TIMEOUT_S)
            if settings.aegis_total_configured():
                lease += int(settings.AEGIS_TOTAL_TIMEOUT_S)
            acquired = bool(await lock.set(lock_key, "1", nx=True, ex=max(60, lease)))
        except Exception:
            acquired = False
        if not acquired:
            return False
    try:
        async with session_factory() as db:
            job = (await db.execute(
                select(AnalysisJob).where(AnalysisJob.job_id == job_id)
            )).scalars().first()
            if job is None or job.status == "deleted" or job.status == "completed":
                return True
            if not settings.FILE_ANALYSIS_ENABLED:
                await db.execute(
                    update(AnalysisJob)
                    .where(AnalysisJob.job_id == job_id, AnalysisJob.status != "deleted")
                    .values(
                        status="failed",
                        error="file analysis is disabled by FILE_ANALYSIS_ENABLED",
                        finished_at=datetime.now(timezone.utc),
                    )
                )
                await db.commit()
                return True
            meta = job.report if isinstance(job.report, dict) else {}
            legacy_engines = "requested_engines" not in meta
            try:
                requested = normalize_engines(None if legacy_engines else meta.get("requested_engines"))
            except ValueError:
                requested = default_engines()
            claimed = await db.execute(
                update(AnalysisJob)
                .where(
                    AnalysisJob.job_id == job_id,
                    AnalysisJob.status.notin_(("deleted", "completed")),
                )
                .values(status="running")
            )
            await db.commit()
            if not claimed.rowcount:
                return True
            try:
                await db.refresh(job)
                await db.commit()  # end the read transaction before analysis
            except Exception:
                await db.rollback()
                return True
            if not job.storage_path:
                await db.execute(
                    update(AnalysisJob)
                    .where(AnalysisJob.job_id == job_id, AnalysisJob.status != "deleted")
                    .values(
                        status="failed",
                        error="stored sample is missing",
                        finished_at=datetime.now(timezone.utc),
                    )
                )
                await db.commit()
                return True
            final_status = "failed"
            final_error: Optional[str] = "analysis failed"
            final_report = job.report
            try:
                loop = asyncio.get_running_loop()
                async with object_store.materialize(job.storage_path) as local_path:
                    report = await asyncio.wait_for(
                        loop.run_in_executor(
                            _analysis_executor(), analyze_sample, local_path, job.filename
                        ),
                        timeout=settings.FILE_ANALYSIS_TIMEOUT_S,
                    )
                    report["requested_engines"] = requested
                    _attach_aegis_run(report, job_id)
                    static_error = report.get("analysis_status") == "error"
                    aegis_ok = False
                    if ENGINE_AEGIS in requested and not static_error:
                        try:
                            aegis_report = await scan_with_aegis(
                                local_path, job.filename, report["sha256"]
                            )
                            report["aegis"] = aegis_report
                            if aegis_report.get("iocs"):
                                report["iocs"] = _merge_iocs(
                                    report.get("iocs") or {}, aegis_report["iocs"]
                                )
                            aegis_ok = True
                        except AegisScanError as exc:
                            logger.warning("Aegis deep static failed for %s: %s", job_id, exc)
                            report["aegis"] = {"status": "failed", "reason": str(exc)[:500]}
                        except Exception as exc:
                            logger.exception("Aegis deep static crashed for %s", job_id)
                            report["aegis"] = {
                                "status": "failed",
                                "reason": f"Aegis deep static failed: {type(exc).__name__}",
                            }
                    if ENGINE_DETONATION in requested and not static_error:
                        if settings.DETONATION_ENABLED:
                            provider = (
                                getattr(settings, "DETONATION_PROVIDER", "http") or "http"
                            ).strip().lower()
                            try:
                                if provider == "cape":
                                    detonation = await run_cape_v2_adapter(
                                        local_path, job.filename, report["sha256"],
                                        timeout_s=settings.DETONATION_TIMEOUT_S,
                                        poll_interval_s=settings.CAPE_POLL_INTERVAL_S,
                                    )
                                else:
                                    detonation = await detonate_sample(
                                        local_path, job.filename, report["sha256"]
                                    )
                                if detonation.get("status") == "completed":
                                    _merge_detonation(report, detonation)
                                else:
                                    report["detonation"] = _detonation_result_block(detonation)
                                    reason_text = str(detonation.get("reason") or "")[:500]
                                    status_text = str(detonation.get("status") or "error")
                                    report["limitations"] = [
                                        f"static-only: detonation {status_text}" + (
                                            f": {reason_text}" if reason_text else ""
                                        )
                                    ]
                            except DetonationError as exc:
                                logger.warning("Detonation failed for %s: %s", job_id, exc)
                                report["detonation"] = {"status": "failed", "adapter_status": "error", "reason": str(exc)[:500]}
                                report["limitations"] = [f"static-only: detonation failed: {exc}"]
                            except Exception as exc:
                                logger.exception("Detonation adapter crashed for %s", job_id)
                                report["detonation"] = {
                                    "status": "error", "adapter_status": "error",
                                    "reason": f"detonation adapter failed: {type(exc).__name__}",
                                }
                                report["limitations"] = [f"static-only: detonation error: {type(exc).__name__}"]
                        else:
                            report["detonation"] = {"status": "disabled"}
                    elif static_error:
                        report["detonation"] = {"status": "not_run"}
                    elif legacy_engines and not settings.DETONATION_ENABLED:
                        report["detonation"] = {"status": "disabled"}
                    else:
                        report["detonation"] = {"status": "not_requested"}
                    if aegis_ok and (report.get("detonation") or {}).get("status") != "completed":
                        report["provenance"] = "static+aegis-static"
                    _sync_aegis_summary_detonation(report)
                if report.get("analysis_status") == "error":
                    final_status = "failed"
                    final_error = str(
                        report.get("error")
                        or (report.get("static_triage") or {}).get("error")
                        or "static triage error"
                    )[:500]
                else:
                    final_status = "completed"
                    final_error = None
                final_report = report
            except asyncio.TimeoutError:
                final_status = "failed"
                final_error = "analysis timeout"
                final_report = _error_analysis_report(
                    job.filename, job.sha256, job.size, final_error, requested=requested
                )
                _attach_aegis_run(final_report, job_id)
            except Exception as exc:
                logger.exception("File analysis failed for %s", job_id)
                final_status = "failed"
                final_error = str(exc)[:500]
                final_report = _error_analysis_report(
                    job.filename, job.sha256, job.size, final_error, requested=requested
                )
                _attach_aegis_run(final_report, job_id)
            finished_at = datetime.now(timezone.utc)
            updated = await db.execute(
                update(AnalysisJob)
                .where(AnalysisJob.job_id == job_id, AnalysisJob.status != "deleted")
                .values(
                    status=final_status,
                    error=final_error,
                    report=final_report,
                    finished_at=finished_at,
                )
            )
            if updated.rowcount and final_status == "completed" and final_report is not None:
                job.status = "completed"
                job.error = None
                job.report = final_report
                job.finished_at = finished_at
                enqueue_detonation_event(db, job, final_report)
            await db.commit()
        return True
    finally:
        if acquired and lock is not None:
            try:
                await lock.delete(lock_key)
            except Exception:
                pass


async def recover_pending_analysis_jobs(
    session_factory=AsyncSessionLocal,
    lock_client=None,
    limit: int = 20,
    skip_ids: Optional[set[str]] = None,
) -> list[tuple[str, asyncio.Task]]:
    """Schedule queued and previously-running jobs; the Redis lease deduplicates."""
    async with session_factory() as db:
        rows = (await db.execute(
            select(AnalysisJob.job_id)
            .where(AnalysisJob.status.in_(("queued", "running")))
            .order_by(AnalysisJob.created_at)
            .limit(max(1, int(limit)))
        )).scalars().all()
    skip = skip_ids or set()
    tasks: list[tuple[str, asyncio.Task]] = []
    for job_id in rows:
        if job_id in skip:
            continue
        task = asyncio.create_task(
            run_analysis_job(job_id, session_factory, lock_client),
            name=f"analysis:{job_id}",
        )
        tasks.append((job_id, task))
    return tasks


async def analysis_worker_loop(
    stop_event: asyncio.Event,
    session_factory=AsyncSessionLocal,
    interval: Optional[float] = None,
) -> None:
    """Poll the database and keep one in-process task per job.

    The DB row is the durable queue; Redis is only the cross-process lease.
    A crash loses the task, not the job: the next process finds it in `queued`
    or `running` and retries it.
    """
    in_flight: set[str] = set()
    pause = max(0.1, float(interval if interval is not None else settings.FILE_ANALYSIS_POLL_INTERVAL_S))
    while not stop_event.is_set():
        try:
            scheduled = await recover_pending_analysis_jobs(
                session_factory=session_factory, skip_ids=set(in_flight)
            )
            for job_id, task in scheduled:
                in_flight.add(job_id)
                task.add_done_callback(lambda _t, jid=job_id: in_flight.discard(jid))
        except Exception:
            logger.exception("Analysis recovery loop failed")
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=pause)
        except asyncio.TimeoutError:
            pass
