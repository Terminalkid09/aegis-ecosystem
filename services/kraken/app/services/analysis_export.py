"""Portable export and comparison of stored file-analysis reports.

The helpers here are pure and deterministic so the API, tests and future
automation share one interpretation of a stored report. Export payloads bind
the report to its job metadata and a SHA-256 digest of the canonical JSON
report; they never contain a sample binary or secrets.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set

EXPORT_SCHEMA = "kraken.analysis_export.v1"
DIFF_SCHEMA = "kraken.analysis_diff.v1"
INTEGRITY_SCHEMA = "kraken.analysis_integrity.v1"
BUNDLE_SCHEMA = "kraken.analysis_bundle.v1"
CANONICALIZATION = (
    "json.dumps(report, sort_keys=True, separators=(',', ':'), "
    "ensure_ascii=False, allow_nan=False); UTF-8"
)
MAX_REPORT_EXPORT_BYTES = 8 * 1024 * 1024
MAX_BUNDLE_JOBS = 10
MAX_BUNDLE_EXPORT_BYTES = 32 * 1024 * 1024
MAX_DIFF_ITEMS = 200
_MAX_SANITIZE_DEPTH = 64
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_FILENAME_SUFFIXES = {
    "json": ".json",
    "markdown": ".md",
    "md": ".md",
    "ioc-csv": "-iocs.csv",
    "stix": ".stix.json",
}

_IOC_KINDS = ("ips", "domains", "urls", "sha256", "emails")
_IOC_ALIASES = {
    "ips": ("ips", "ipv4", "ip"),
    "domains": ("domains", "domain"),
    "urls": ("urls", "url"),
    "sha256": ("sha256", "hashes", "hash"),
    "emails": ("emails", "email"),
}
_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
_BACKTICKS = re.compile(r"`+")


class ReportExportError(ValueError):
    """The stored report cannot be exported safely."""


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any, limit: int = 500) -> str:
    if value is None:
        return ""
    if not isinstance(value, (str, int, float, bool)):
        return ""
    return str(value).strip()[:limit]


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return _text(value, 64)


def _utcnow(value: Optional[datetime]) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def sanitize_json(value: Any, *, _depth: int = 0) -> Any:
    """Return a strict-JSON-safe copy with non-finite numbers as null."""
    if _depth > _MAX_SANITIZE_DEPTH:
        raise ReportExportError("report nesting exceeds the export limit")
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        return value
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for key in sorted(value, key=lambda item: str(item)):
            out[str(key)[:512]] = sanitize_json(value[key], _depth=_depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [sanitize_json(item, _depth=_depth + 1) for item in value]
    return _text(value, 1000)


def canonical_report_json(report: Any) -> str:
    """Canonical compact JSON used for the integrity digest."""
    clean = sanitize_json(report if isinstance(report, dict) else {})
    text = json.dumps(
        clean,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    if len(text.encode("utf-8")) > MAX_REPORT_EXPORT_BYTES:
        raise ReportExportError("report exceeds the export size limit")
    return text


def report_sha256(report: Any) -> str:
    canonical = canonical_report_json(report)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _job_metadata(job: Any) -> Dict[str, Any]:
    data = _dict(job)
    return {
        "job_id": _text(data.get("job_id"), 120),
        "sha256": _text(data.get("sha256"), 64).lower(),
        "filename": _text(data.get("filename"), 255),
        "size": data.get("size") if isinstance(data.get("size"), int) else None,
        "status": _text(data.get("status"), 32),
        "created_at": _iso(data.get("created_at")),
        "finished_at": _iso(data.get("finished_at")),
        "expires_at": _iso(data.get("expires_at")),
    }


def build_export_envelope(
    job: Any,
    report: Any,
    *,
    exported_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    clean_report = sanitize_json(report if isinstance(report, dict) else {})
    canonical = json.dumps(
        clean_report,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    if len(canonical.encode("utf-8")) > MAX_REPORT_EXPORT_BYTES:
        raise ReportExportError("report exceeds the export size limit")
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "schema": EXPORT_SCHEMA,
        "exported_at": _utcnow(exported_at).isoformat().replace("+00:00", "Z"),
        "job": _job_metadata(job),
        "integrity": {
            "algorithm": "sha256",
            "canonicalization": CANONICALIZATION,
            "report_sha256": digest,
        },
        "report": clean_report,
    }


def export_envelope_json(envelope: Dict[str, Any]) -> str:
    return json.dumps(
        envelope,
        sort_keys=True,
        indent=2,
        ensure_ascii=False,
        allow_nan=False,
    ) + "\n"


def _md_inline(value: Any, limit: int = 500) -> str:
    text = _text(value, limit)
    text = text.replace("\r", " ").replace("\n", " ")
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
    )


def _short_list(value: Any, limit: int = 8) -> str:
    items = [_text(item, 120) for item in _list(value) if _text(item, 120)]
    if not items:
        return "not reported"
    shown = items[:limit]
    extra = len(items) - len(shown)
    suffix = f" (+{extra} more)" if extra > 0 else ""
    return ", ".join(shown) + suffix


def _safe_fence(content: str) -> str:
    longest = max((len(match.group(0)) for match in _BACKTICKS.finditer(content)), default=0)
    return "`" * max(3, longest + 1)


def export_envelope_markdown(envelope: Dict[str, Any]) -> str:
    job = _dict(envelope.get("job"))
    integrity = _dict(envelope.get("integrity"))
    report = _dict(envelope.get("report"))
    static = _dict(report.get("static_triage"))
    hybrid = _dict(report.get("hybrid_assessment"))
    detonation = _dict(report.get("detonation"))
    report_text = json.dumps(
        report, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False
    )
    fence = _safe_fence(report_text)
    analysis_status = _text(report.get("analysis_status") or static.get("status"), 64)
    static_verdict = _text(static.get("verdict") or report.get("verdict"), 120)
    hybrid_verdict = _text(hybrid.get("verdict"), 64)
    hybrid_confidence = hybrid.get("confidence_score")
    limitations = _short_list(report.get("limitations"), limit=8)
    lines = [
        f"# Kraken analysis report {_md_inline(job.get('job_id'), 120)}",
        "",
        f"- Schema: `{_md_inline(envelope.get('schema'), 80)}`",
        f"- Exported at: {_md_inline(envelope.get('exported_at'), 80)}",
        f"- Job: `{_md_inline(job.get('job_id'), 120)}`",
        f"- Status: {_md_inline(job.get('status'), 32)}",
        f"- Sample SHA-256: `{_md_inline(job.get('sha256'), 64)}`",
        f"- Filename: {_md_inline(job.get('filename'), 255)}",
        f"- Size (bytes): {_md_inline(job.get('size'), 32) or 'not reported'}",
        f"- Created at: {_md_inline(job.get('created_at'), 64) or 'not reported'}",
        f"- Finished at: {_md_inline(job.get('finished_at'), 64) or 'not reported'}",
        f"- Expires at: {_md_inline(job.get('expires_at'), 64) or 'not reported'}",
        "",
        "## Integrity",
        "",
        f"- Algorithm: {_md_inline(integrity.get('algorithm'), 32)}",
        f"- Report SHA-256: `{_md_inline(integrity.get('report_sha256'), 64)}`",
        f"- Canonicalization: {_md_inline(integrity.get('canonicalization'), 300)}",
        "",
        "## Report summary",
        "",
        f"- Analysis status: {_md_inline(analysis_status) or 'not reported'}",
        f"- Static judgement: {_md_inline(static_verdict) or 'not reported'}",
        f"- Hybrid verdict: {_md_inline(hybrid_verdict) or 'not reported'}"
        + (f" (confidence_score={_md_inline(hybrid_confidence, 16)})" if hybrid_confidence is not None else ""),
        f"- Dynamic status: {_md_inline(detonation.get('status'), 64) or 'not reported'}",
        f"- Limitations: {_md_inline(limitations, 600)}",
        "",
        "Static triage is not an antivirus verdict and the hybrid assessment is an",
        "analyst aid; review the full report, provenance and limits before acting.",
        "",
        "## Report JSON",
        "",
        f"{fence}json",
        report_text,
        fence,
        "",
    ]
    return "\n".join(lines)


def safe_export_filename(job_id: Any, extension: str) -> str:
    value = str(job_id or "")
    if not _SAFE_ID.fullmatch(value):
        value = "analysis"
    suffix = _FILENAME_SUFFIXES.get(str(extension), ".json")
    return f"kraken-analysis-{value}{suffix}"


def _csv_cell(value: Any) -> str:
    text = _text(value, 512)
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def export_iocs_csv(envelope: Dict[str, Any]) -> str:
    """Export merged extracted IOCs as formula-safe RFC 4180 CSV."""
    job = _dict(envelope.get("job"))
    report = _dict(envelope.get("report"))
    integrity = _dict(envelope.get("integrity"))
    iocs = _collect_iocs(report)
    job_id = _csv_cell(job.get("job_id"))
    sample_sha = _csv_cell(job.get("sha256"))
    report_sha = _csv_cell(integrity.get("report_sha256"))
    exported_at = _csv_cell(envelope.get("exported_at"))
    out = io.StringIO(newline="")
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(["kind", "value", "job_id", "sample_sha256", "report_sha256", "exported_at"])
    for kind in _IOC_KINDS:
        for value in iocs.get(kind, []):
            writer.writerow([kind, _csv_cell(value), job_id, sample_sha, report_sha, exported_at])
    return out.getvalue()


def _stix_literal(value: str) -> str:
    cleaned = "".join(ch for ch in value if ord(ch) >= 0x20 and ord(ch) != 0x7f)
    return cleaned.replace("\\", "\\\\").replace("'", "\\'")


def _stix_pattern(kind: str, value: str) -> str:
    literal = _stix_literal(value)
    if not literal:
        return ""
    if kind == "ips":
        observable = "ipv6-addr" if ":" in literal else "ipv4-addr"
        return f"[{observable}:value = '{literal}']"
    if kind == "domains":
        return f"[domain-name:value = '{literal}']"
    if kind == "urls":
        return f"[url:value = '{literal}']"
    if kind == "sha256":
        return f"[file:hashes.'SHA-256' = '{literal}']"
    if kind == "emails":
        return f"[email-addr:value = '{literal}']"
    return ""


def _stix_id(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, f'https://kraken.local/{key}')}"


def export_iocs_stix(envelope: Dict[str, Any]) -> str:
    """Export extracted IOCs as a deterministic STIX 2.1 bundle shape."""
    job = _dict(envelope.get("job"))
    report = _dict(envelope.get("report"))
    integrity = _dict(envelope.get("integrity"))
    exported_at = _iso(envelope.get("exported_at")) or _utcnow(None).isoformat().replace("+00:00", "Z")
    job_id = _text(job.get("job_id"), 120)
    report_digest = _text(integrity.get("report_sha256"), 64)
    iocs = _collect_iocs(report)
    identity_id = _stix_id("identity", "stix/identity/kraken")
    meta_id = _stix_id("x-kraken-analysis-export", f"stix/meta/{job_id}/{report_digest}")
    bundle_id = _stix_id("bundle", f"stix/bundle/{job_id}/{report_digest}")
    objects: List[Dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": exported_at,
            "modified": exported_at,
            "name": "Kraken",
            "identity_class": "system",
        },
        {
            "type": "x-kraken-analysis-export",
            "spec_version": "2.1",
            "id": meta_id,
            "created": exported_at,
            "modified": exported_at,
            "job_id": job_id,
            "sample_sha256": _text(job.get("sha256"), 64),
            "report_sha256": report_digest,
            "exported_at": exported_at,
            "limits": {"max_items_per_list": MAX_DIFF_ITEMS, "samples_included": False},
            "disclaimer": (
                "Extracted indicators are triage artefacts, not a malware verdict or blocklist; "
                "validate before use."
            ),
        },
    ]
    ioc_count = 0
    for kind in _IOC_KINDS:
        for value in iocs.get(kind, []):
            pattern = _stix_pattern(kind, value)
            if not pattern:
                continue
            ioc_count += 1
            indicator_id = _stix_id(
                "indicator", f"stix/indicator/{job_id}/{kind}/{value}"
            )
            objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created_by_ref": identity_id,
                "created": exported_at,
                "modified": exported_at,
                "name": _text(f"Kraken {kind} IOC: {value}", 240),
                "description": (
                    "Indicator extracted from a Kraken file-analysis report; "
                    "not a validated malware verdict."
                ),
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": exported_at,
                "indicator_types": ["unknown"],
                "x_kraken_ioc_kind": kind,
            })
    _dict(objects[1])["ioc_count"] = ioc_count
    bundle = {"type": "bundle", "id": bundle_id, "objects": objects}
    return json.dumps(bundle, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def report_verdict(report: Any) -> str:
    """Public wrapper around the stored-report technical verdict precedence."""
    return _report_verdict(_dict(report))


def _report_verdict(report: Dict[str, Any]) -> str:
    aegis = _dict(report.get("aegis"))
    if aegis.get("status") == "completed" and aegis.get("verdict"):
        return _text(aegis.get("verdict"), 64).lower()
    hybrid = _dict(report.get("hybrid_assessment"))
    dynamic = _dict(hybrid.get("dynamic"))
    if hybrid.get("verdict") and dynamic.get("status") == "completed":
        return _text(hybrid.get("verdict"), 64).lower()
    detonation = _dict(report.get("detonation"))
    if detonation.get("status") == "completed" and detonation.get("verdict"):
        return _text(detonation.get("verdict"), 64).lower()
    static = _dict(report.get("static_triage"))
    top = _text(report.get("verdict") or static.get("verdict"), 64).lower()
    if top in {"indicators_observed", "no_indicators_in_declared_checks", "inconclusive"}:
        return top
    return "unknown"


def _analysis_status(report: Dict[str, Any]) -> str:
    static = _dict(report.get("static_triage"))
    return _text(report.get("analysis_status") or static.get("status"), 64).lower() or "not_reported"


def _risk_view(report: Dict[str, Any]) -> Dict[str, Any]:
    static = _dict(report.get("static_triage"))
    risk = _dict(report.get("risk")) or _dict(static.get("risk"))
    if risk:
        return {
            "status": _text(risk.get("status"), 64) or "not_reported",
            "score": risk.get("score") if isinstance(risk.get("score"), int) and not isinstance(risk.get("score"), bool) else None,
            "band": _text(risk.get("band"), 32) or None,
        }
    if report.get("risk_status") is not None or report.get("risk_score") is not None:
        return {
            "status": _text(report.get("risk_status"), 64) or "not_reported",
            "score": report.get("risk_score") if isinstance(report.get("risk_score"), int) and not isinstance(report.get("risk_score"), bool) else None,
            "band": None,
        }
    return {"status": "not_assessed", "score": None, "band": None}


def _hybrid_view(report: Dict[str, Any]) -> Dict[str, Any]:
    hybrid = _dict(report.get("hybrid_assessment"))
    return {
        "verdict": _text(hybrid.get("verdict"), 64) or None,
        "confidence": _text(hybrid.get("confidence"), 32) or None,
        "confidence_score": hybrid.get("confidence_score")
        if isinstance(hybrid.get("confidence_score"), int) and not isinstance(hybrid.get("confidence_score"), bool)
        else None,
    }


def _dynamic_view(report: Dict[str, Any]) -> Dict[str, Any]:
    detonation = _dict(report.get("detonation"))
    assessment = _dict(detonation.get("assessment"))
    return {
        "status": _text(detonation.get("status"), 64) or "not_requested",
        "verdict": _text(detonation.get("verdict"), 64) or None,
        "raw_verdict": _text(detonation.get("raw_verdict"), 64) or None,
        "assessed_verdict": _text(assessment.get("verdict"), 64) or None,
        "score": detonation.get("score")
        if isinstance(detonation.get("score"), int) and not isinstance(detonation.get("score"), bool)
        else None,
        "confidence_score": detonation.get("confidence_score")
        if isinstance(detonation.get("confidence_score"), int) and not isinstance(detonation.get("confidence_score"), bool)
        else None,
    }


def _static_view(report: Dict[str, Any]) -> Dict[str, Any]:
    static = _dict(report.get("static_triage"))
    indicators = _dict(static.get("indicators"))
    findings_count = indicators.get("findings_count")
    if not isinstance(findings_count, int) or isinstance(findings_count, bool):
        findings_count = len(_list(static.get("findings")))
    return {
        "status": _text(static.get("status") or report.get("analysis_status"), 64) or "not_reported",
        "verdict": _text(static.get("verdict") or report.get("verdict"), 64) or None,
        "findings_count": findings_count,
        "risk_band": _risk_view(report).get("band"),
    }


def _normalize_ioc(kind: str, value: Any) -> str:
    text = _text(value, 512)
    if not text:
        return ""
    if kind in ("domains", "emails", "sha256", "urls"):
        return text.lower()
    return text


def _collect_iocs(report: Dict[str, Any]) -> Dict[str, List[str]]:
    merged: Dict[str, Set[str]] = {kind: set() for kind in _IOC_KINDS}

    def add_source(source: Any) -> None:
        if not isinstance(source, dict):
            return
        for kind, aliases in _IOC_ALIASES.items():
            for alias in aliases:
                for value in _list(source.get(alias)):
                    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                        normalized = _normalize_ioc(kind, value)
                        if normalized and len(merged[kind]) < MAX_DIFF_ITEMS * 4:
                            merged[kind].add(normalized)

    add_source(report.get("iocs"))
    add_source(report.get("network_literals"))
    static = _dict(report.get("static_triage"))
    add_source(static.get("network_literals"))
    add_source(static.get("iocs"))
    aegis = _dict(report.get("aegis"))
    add_source(aegis.get("iocs"))
    add_source(_dict(aegis.get("engines")).get("iocs_found"))
    detonation = _dict(report.get("detonation"))
    add_source(detonation.get("iocs"))
    return {kind: sorted(values)[:MAX_DIFF_ITEMS] for kind, values in merged.items()}


def _collect_findings(report: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    found: Dict[str, Dict[str, Any]] = {}

    def add(item: Dict[str, Any]) -> None:
        if len(found) >= MAX_DIFF_ITEMS * 4:
            return
        source = _text(item.get("source"), 32)
        rule = _text(item.get("rule") or item.get("id") or item.get("type"), 160)
        if not source:
            source = "static"
        if not rule:
            rule = "finding"
        severity = _text(item.get("severity"), 32).lower() or "unknown"
        evidence = _text(item.get("evidence") or item.get("detail") or item.get("description"), 300)
        location = _text(item.get("location"), 120)
        key = "\x1f".join((source, rule, severity, evidence, location))
        found[key] = {
            "source": source,
            "rule": rule,
            "severity": severity,
            "evidence": evidence,
            "location": location,
        }

    static = _dict(report.get("static_triage"))
    for entry in _list(static.get("findings")):
        if not isinstance(entry, dict):
            continue
        location = ""
        if entry.get("line") is not None:
            location = f"line {entry.get('line')}"
            if entry.get("column") is not None:
                location += f":{entry.get('column')}"
        add({
            "source": "static",
            "rule": entry.get("rule") or entry.get("id"),
            "severity": entry.get("severity"),
            "evidence": entry.get("evidence") or entry.get("description"),
            "location": location,
        })
    aegis = _dict(report.get("aegis"))
    for entry in _list(aegis.get("findings")):
        if not isinstance(entry, dict):
            continue
        add({
            "source": "aegis",
            "rule": entry.get("type") or entry.get("rule"),
            "severity": entry.get("severity"),
            "evidence": entry.get("detail") or entry.get("description"),
            "location": _text(entry.get("path"), 120),
        })
    return {key: value for key, value in sorted(found.items())[:MAX_DIFF_ITEMS]}


def _collect_mitre(report: Dict[str, Any]) -> List[str]:
    techniques: Set[str] = set()

    def add(value: Any) -> None:
        if isinstance(value, dict):
            value = value.get("technique") or value.get("id") or value.get("attack_id")
        text = _text(value, 32).upper()
        if text:
            techniques.add(text)

    for item in _list(report.get("mitre")):
        add(item)
    for section in ("aegis", "static_triage", "detonation"):
        data = _dict(report.get(section))
        for item in _list(data.get("mitre")):
            add(item)
        for finding in _list(data.get("findings")):
            if isinstance(finding, dict) and finding.get("mitre"):
                add(finding.get("mitre"))
    return sorted(techniques)[:MAX_DIFF_ITEMS]


def _zip_writestr(zf: zipfile.ZipFile, name: str, text: str) -> None:
    info = zipfile.ZipInfo(filename=name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o600 << 16
    zf.writestr(info, text.encode("utf-8"))


def build_analysis_bundle(
    jobs: Iterable[Any],
    *,
    generated_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Build a deterministic ZIP bundle with manifest and report digests."""
    items = list(jobs)
    if not 1 <= len(items) <= MAX_BUNDLE_JOBS:
        raise ReportExportError(f"bundle must contain 1..{MAX_BUNDLE_JOBS} jobs")
    when = _utcnow(generated_at)
    manifests: List[Dict[str, Any]] = []
    entries: List[tuple[str, str]] = []
    seen_ids: Set[str] = set()
    seen_entries: Set[str] = set()
    total = 0
    for item in items:
        data = _dict(item)
        meta = _job_metadata(data)
        job_id = meta["job_id"]
        if not job_id or job_id in seen_ids:
            raise ReportExportError("bundle job_id values must be unique and non-empty")
        entry = safe_export_filename(job_id, "json")
        if entry in seen_entries:
            raise ReportExportError("bundle entry names collide")
        seen_ids.add(job_id)
        seen_entries.add(entry)
        envelope = build_export_envelope(data, data.get("report"), exported_at=when)
        text = export_envelope_json(envelope)
        total += len(text.encode("utf-8"))
        if total > MAX_BUNDLE_EXPORT_BYTES:
            raise ReportExportError("bundle exceeds the size limit")
        entries.append((entry, text))
        manifests.append({
            **envelope["job"],
            "entry": entry,
            "report_sha256": envelope["integrity"]["report_sha256"],
        })
    manifest = {
        "schema": BUNDLE_SCHEMA,
        "generated_at": when.isoformat().replace("+00:00", "Z"),
        "count": len(manifests),
        "jobs": manifests,
        "limits": {"max_jobs": MAX_BUNDLE_JOBS, "samples_included": False},
    }
    manifest_text = json.dumps(
        manifest, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False
    ) + "\n"
    manifest_digest = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _zip_writestr(zf, "manifest.json", manifest_text)
        for entry, text in entries:
            _zip_writestr(zf, entry, text)
    content = buffer.getvalue()
    if len(content) > MAX_BUNDLE_EXPORT_BYTES:
        raise ReportExportError("bundle exceeds the size limit")
    return {
        "content": content,
        "manifest": manifest,
        "manifest_sha256": manifest_digest,
        "bytes": len(content),
    }


def _diff_view(left: Any, right: Any) -> Dict[str, Any]:
    return {"left": left, "right": right, "changed": left != right}


def _added_removed(left: Iterable[str], right: Iterable[str]) -> Dict[str, List[str]]:
    left_set = set(left)
    right_set = set(right)
    return {
        "added": sorted(right_set - left_set)[:MAX_DIFF_ITEMS],
        "removed": sorted(left_set - right_set)[:MAX_DIFF_ITEMS],
    }


def build_analysis_diff(
    left_job: Any,
    right_job: Any,
    *,
    generated_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    left = _dict(left_job)
    right = _dict(right_job)
    left_report = sanitize_json(_dict(left.get("report")))
    right_report = sanitize_json(_dict(right.get("report")))
    left_meta = _job_metadata(left)
    right_meta = _job_metadata(right)
    left_iocs = _collect_iocs(left_report)
    right_iocs = _collect_iocs(right_report)
    ioc_diff: Dict[str, Any] = {
        "left": left_iocs,
        "right": right_iocs,
        "added": {},
        "removed": {},
        "changed": False,
    }
    for kind in _IOC_KINDS:
        delta = _added_removed(left_iocs.get(kind, []), right_iocs.get(kind, []))
        ioc_diff["added"][kind] = delta["added"]
        ioc_diff["removed"][kind] = delta["removed"]
        if delta["added"] or delta["removed"]:
            ioc_diff["changed"] = True

    left_findings = _collect_findings(left_report)
    right_findings = _collect_findings(right_report)
    added_findings = [right_findings[key] for key in sorted(set(right_findings) - set(left_findings))]
    removed_findings = [left_findings[key] for key in sorted(set(left_findings) - set(right_findings))]
    findings_diff = {
        "left_count": len(_list(_dict(left_report.get("static_triage")).get("findings")))
        + len(_list(_dict(left_report.get("aegis")).get("findings"))),
        "right_count": len(_list(_dict(right_report.get("static_triage")).get("findings")))
        + len(_list(_dict(right_report.get("aegis")).get("findings"))),
        "added": added_findings[:MAX_DIFF_ITEMS],
        "removed": removed_findings[:MAX_DIFF_ITEMS],
        "changed": bool(added_findings or removed_findings),
    }
    mitre_delta = _added_removed(_collect_mitre(left_report), _collect_mitre(right_report))
    mitre_diff = {
        "left": _collect_mitre(left_report),
        "right": _collect_mitre(right_report),
        "added": mitre_delta["added"],
        "removed": mitre_delta["removed"],
        "changed": bool(mitre_delta["added"] or mitre_delta["removed"]),
    }

    verdict_diff = _diff_view(_report_verdict(left_report), _report_verdict(right_report))
    status_diff = _diff_view(_analysis_status(left_report), _analysis_status(right_report))
    risk_diff = _diff_view(_risk_view(left_report), _risk_view(right_report))
    hybrid_diff = _diff_view(_hybrid_view(left_report), _hybrid_view(right_report))
    dynamic_diff = _diff_view(_dynamic_view(left_report), _dynamic_view(right_report))
    static_diff = _diff_view(_static_view(left_report), _static_view(right_report))

    summary: List[str] = []
    if left_meta["sha256"] != right_meta["sha256"]:
        summary.append("different samples (SHA-256 differs)")
    else:
        summary.append("same sample (SHA-256 matches)")
    if verdict_diff["changed"]:
        summary.append(f"verdict changed: {verdict_diff['left']} -> {verdict_diff['right']}")
    if status_diff["changed"]:
        summary.append(f"analysis status changed: {status_diff['left']} -> {status_diff['right']}")
    if risk_diff["changed"]:
        summary.append("risk assessment changed")
    if hybrid_diff["changed"]:
        summary.append(
            f"hybrid verdict changed: {hybrid_diff['left']['verdict']} -> {hybrid_diff['right']['verdict']}"
        )
    if dynamic_diff["changed"]:
        summary.append(
            f"dynamic status changed: {dynamic_diff['left']['status']} -> {dynamic_diff['right']['status']}"
        )
    if static_diff["changed"]:
        summary.append("static triage changed")
    for kind in _IOC_KINDS:
        added_count = len(ioc_diff["added"].get(kind, []))
        removed_count = len(ioc_diff["removed"].get(kind, []))
        if added_count or removed_count:
            summary.append(f"{kind}: +{added_count} / -{removed_count}")
    if findings_diff["changed"]:
        summary.append(
            f"findings: +{len(added_findings)} / -{len(removed_findings)}"
        )
    if mitre_diff["changed"]:
        summary.append(
            f"MITRE techniques: +{len(mitre_delta['added'])} / -{len(mitre_delta['removed'])}"
        )
    if not any((verdict_diff["changed"], status_diff["changed"], risk_diff["changed"],
                hybrid_diff["changed"], dynamic_diff["changed"], static_diff["changed"],
                ioc_diff["changed"], findings_diff["changed"], mitre_diff["changed"])):
        summary.append("no tracked changes")

    result = {
        "schema": DIFF_SCHEMA,
        "generated_at": _utcnow(generated_at).isoformat().replace("+00:00", "Z"),
        "same_sample": bool(left_meta["sha256"]) and left_meta["sha256"] == right_meta["sha256"],
        "left": left_meta,
        "right": right_meta,
        "summary": summary,
        "verdict": verdict_diff,
        "analysis_status": status_diff,
        "risk": risk_diff,
        "hybrid": hybrid_diff,
        "dynamic": dynamic_diff,
        "static": static_diff,
        "iocs": ioc_diff,
        "findings": findings_diff,
        "mitre": mitre_diff,
        "limits": {
            "max_items_per_list": MAX_DIFF_ITEMS,
            "samples_not_compared": True,
        },
    }
    return sanitize_json(result)
