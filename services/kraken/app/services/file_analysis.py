"""Asynchronous file intelligence for uploaded files and ZIP archives.

Static analysis is always bounded and local. Samples are stored through the
object-store abstraction (local volume or S3/MinIO), and each job has its own
key. A background worker claims queued/running jobs with a Redis lease, so a
process restart does not leave a job stranded. Dynamic analysis is provided by
Kraken's native managed-VM provider; legacy external providers remain optional
and transitional. Without dynamic evidence the report says static-only.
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
from typing import Any, Dict, Optional

from fastapi import UploadFile
from loguru import logger
from sqlalchemy import select, update

from app.core.config import settings
from app.db.session import AsyncSessionLocal
from app.models.models import AnalysisJob
from app.services import object_store, static_triage
from app.services.detonation import DetonationError, detonate_sample
from app.services.dynamic_assessment import build_hybrid_assessment
from app.services.cape_adapter import run_cape_v2_adapter
from app.services.native_detonation import run_native_detonation
from app.services.aegis_ingest import enqueue_detonation_event
from app.services.aegis_scan import AegisScanError, scan_with_aegis

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
_URL = re.compile(r"https?://[^\s\"'<>]{4,512}", re.I)
_SHA256 = re.compile(r"\b[a-f0-9]{64}\b", re.I)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w.-]+\.[a-z]{2,24}\b", re.I)

_STATIC_LIMITATION = (
    "static-only: no process tree or DNS history; configure an available "
    "detonation provider (native QEMU/KVM or external sandbox) to import behaviour"
)

ENGINE_KRAKEN = "kraken"
ENGINE_AEGIS = "aegis"
ENGINE_DETONATION = "detonation"
ALLOWED_ENGINES = frozenset({ENGINE_KRAKEN, ENGINE_AEGIS, ENGINE_DETONATION})


def default_engines() -> list[str]:
    """Default: Kraken static plus detonation only when enabled and configured."""
    engines = [ENGINE_KRAKEN]
    if settings.detonation_configured():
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
        "executed_in_web_process": False,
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
        "risk_band": triage.get("risk_band"),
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
        "executed_in_web_process": False,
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
            "band": risk.get("band"),
            "raw_score": risk.get("raw_score"),
            "capped": risk.get("capped"),
            "scale": risk.get("scale"),
            "experimental": True,
            "labeled_corpus": False,
            "methodology_id": methodology.get("id"),
            "methodology_version": methodology.get("version"),
            "reason": str(risk.get("reason") or "")[:500],
            "explanation": [str(item)[:500] for item in (risk.get("explanation") or [])[:8]],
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


def _static_assessment_inputs(report: Dict[str, Any]) -> tuple[Optional[str], Optional[int], Optional[str]]:
    triage = report.get("static_triage") if isinstance(report.get("static_triage"), dict) else {}
    risk = triage.get("risk") if isinstance(triage.get("risk"), dict) else {}
    verdict = triage.get("verdict")
    if not isinstance(verdict, str) or not verdict:
        verdict = report.get("verdict") if isinstance(report.get("verdict"), str) else None
    score = triage.get("risk_score")
    if not isinstance(score, int) or isinstance(score, bool):
        score = risk.get("score") if isinstance(risk.get("score"), int) and not isinstance(risk.get("score"), bool) else None
    band = triage.get("risk_band")
    if not isinstance(band, str) or not band:
        band = risk.get("band") if isinstance(risk.get("band"), str) else None
    return verdict, score, band


def _hybrid_assessment(report: Dict[str, Any], detonation: Dict[str, Any]) -> Dict[str, Any]:
    static_verdict, static_score, static_band = _static_assessment_inputs(report)
    assessment = detonation.get("assessment") if isinstance(detonation.get("assessment"), dict) else None
    status = str(detonation.get("status") or "unknown")
    dynamic_score = detonation.get("score") if isinstance(detonation.get("score"), int) and not isinstance(detonation.get("score"), bool) else None
    dynamic_verdict = detonation.get("verdict") if isinstance(detonation.get("verdict"), str) else None
    return build_hybrid_assessment(
        static_verdict=static_verdict,
        static_score=static_score,
        static_band=static_band,
        detonation_status=status,
        dynamic_verdict=dynamic_verdict,
        dynamic_assessment=assessment,
        dynamic_score=dynamic_score if status == "completed" else None,
    )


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
        "run_id", "sample_sha256", "lifecycle", "artifacts", "adapter", "provider",
        "preflight", "cleanup", "observations", "verdict_reason", "limitations",
        "runtime_observations", "isolation",
        "executed_in_web_process", "reason", "report_summary", "timeout_s",
        "cancel_requested", "timeout", "explanation", "machine_status", "machine_name",
        "duration_s", "evidence_counts", "signature_names", "signature_count",
        "signature_categories", "malscore", "raw_verdict", "score_available",
        "score_scale", "score_methodology", "confidence", "confidence_score",
        "assessment", "commands", "behavior_summary", "api_call_count",
        "api_categories", "high_signal_apis", "dropped_files", "cape_timeout_s",
        "not_safety_verdict", "detonation_type",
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
    detonation = report.get("detonation") if isinstance(report.get("detonation"), dict) else {}
    hybrid = _hybrid_assessment(report, detonation)
    report["hybrid_assessment"] = hybrid
    summary = report.get("aegis_summary")
    if not isinstance(summary, dict):
        return
    summary["hybrid_assessment"] = hybrid
    provenance = summary.get("provenance")
    if not isinstance(provenance, dict):
        provenance = {}
        summary["provenance"] = provenance
    provenance["report_provenance"] = report.get("provenance")
    provenance["detonation"] = {
        "status": detonation.get("status"),
        "run_id": detonation.get("run_id"),
        "provenance": detonation.get("provenance"),
        "verdict": detonation.get("verdict"),
        "raw_verdict": detonation.get("raw_verdict"),
        "confidence": detonation.get("confidence"),
        "confidence_score": detonation.get("confidence_score"),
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
        "run_id", "sample_sha256", "lifecycle", "artifacts", "adapter", "provider",
        "preflight", "cleanup", "executed_in_web_process", "runtime_observations", "isolation",
        "verdict", "score", "provenance", "timeout_s", "cancel_requested",
        "timeout", "last_state", "report_summary", "partial", "process_tree",
        "dns_history", "iocs", "mitre", "behavior",
    ):
        if key in detonation:
            block[key] = detonation[key]
    return block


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
                            provider = settings.detonation_provider()
                            try:
                                if provider == "native":
                                    detonation = await run_native_detonation(
                                        local_path, job.filename, report["sha256"],
                                        job_id=job_id,
                                        timeout_s=settings.DETONATION_TIMEOUT_S,
                                        poll_interval_s=settings.DETONATION_POLL_INTERVAL_S,
                                    )
                                elif provider == "cape":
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
