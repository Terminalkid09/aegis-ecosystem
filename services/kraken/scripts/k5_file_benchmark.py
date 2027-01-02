"""Kraken 5.0 file-analysis benchmark harness (static + optional live CAPEv2).

Runs the same synthetic + OS-benign corpus through Kraken static triage and,
with ``--cape-live``, through the CAPEv2 adapter on the configured live guest
(``DETONATION_ENABLED=true DETONATION_PROVIDER=cape CAPE_URL=...``).
Raw results and CAPE reports are written under ``--out-dir``.  No sample bytes
are persisted; only the manifest (hash/size/label) and reports are saved.

Self-labeled synthetic corpus: quality numbers are experimental and not a
production detection-rate claim.
"""
from __future__ import annotations

import argparse
import asyncio
import gzip
import hashlib
import importlib.util
import io
import json
import platform
import statistics
import sys
import tarfile
import tempfile
import time
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.services import static_triage  # noqa: E402
from app.services.cape_adapter import run_cape_v2_adapter  # noqa: E402
from app.services.dynamic_assessment import build_hybrid_assessment  # noqa: E402

EICAR = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

FOLDER_TREE_FILES = {
    "bin/run.sh": "suspicious_shell",
    "src/loader.py": "suspicious_python",
    "docs/readme.txt": None,
    "dropper.exe": "suspicious_pe",
}
BENIGN_FOLDER_FILES = {
    "scripts/hello.py": "benign_python",
    "docs/readme.txt": None,
}


def _load_fixtures():
    path = ROOT / "tests" / "unit" / "static_fixtures.py"
    spec = importlib.util.spec_from_file_location("kraken_static_fixtures", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_FIX = _load_fixtures()


def _fixture(name: str) -> bytes:
    return _FIX.fixture_bytes(name)  # type: ignore[no-any-return]


def _zip_folder(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return buffer.getvalue()


def _targz_folder(files: dict[str, bytes]) -> bytes:
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    return gzip.compress(tar_buffer.getvalue(), mtime=0)


def _folder_bytes(spec: dict[str, str | None]) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for name, fixture in spec.items():
        out[name] = _fixture(fixture) if fixture else b"readme for the folder tree benchmark\n"
    return out


def build_corpus() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    samples: list[dict[str, Any]] = []

    def add(sample_id: str, filename: str, raw: bytes, label: str, source: str, note: str = ""):
        samples.append({
            "id": sample_id,
            "filename": filename,
            "raw": raw,
            "label": label,
            "source": source,
            "note": note,
        })

    fixture_specs = [
        ("benign_pe", "benign_pe.exe", "benign", "Synthetic benign PE fixture"),
        ("suspicious_pe", "suspicious_pe.exe", "suspicious", "Synthetic suspicious PE fixture"),
        ("suspicious_elf", "suspicious_elf.elf", "suspicious", "Synthetic suspicious ELF fixture"),
        ("suspicious_macho", "suspicious_macho.macho", "suspicious", "Synthetic suspicious Mach-O fixture"),
        ("suspicious_python", "suspicious_python.py", "suspicious", "Python code: os.system/subprocess/eval/requests"),
        ("suspicious_javascript", "suspicious_javascript.js", "suspicious", "JS code: child_process/eval/fetch"),
        ("suspicious_shell", "suspicious_shell.sh", "suspicious", "Shell code: curl|sh + crontab"),
        ("suspicious_powershell", "suspicious_powershell.ps1", "suspicious", "PowerShell: IEX DownloadString + Run key"),
        ("suspicious_batch", "suspicious_batch.bat", "suspicious", "Batch: powershell -enc + certutil download"),
        ("suspicious_pdf", "suspicious_pdf.pdf", "suspicious", "PDF: JavaScript/OpenAction fixture"),
        ("benign_pdf", "benign_pdf.pdf", "benign", "Benign PDF fixture"),
        ("ooxml_macro_docm", "macro.docm", "suspicious", "OOXML macro docm fixture"),
        ("malicious_zip_traversal_symlink", "traversal_symlink.zip", "suspicious", "ZIP traversal + symlink fixture"),
        ("malicious_tar_gz", "malicious.tar.gz", "suspicious", "TAR.GZ suspicious fixture"),
        ("benign_zip", "benign.zip", "benign", "Benign ZIP fixture"),
        ("seven_zip_header_valid", "header_valid.7z", "borderline", "7z header-only fixture (no runnable archive)"),
        ("ole_magic", "sample.doc", "unknown", "OLE magic only, not a full compound document"),
        ("binary_blob", "blob.bin", "unknown", "Unknown binary fallback"),
        ("benign_python", "benign_python.py", "benign", "Benign Python source"),
        ("benign_shell", "benign_shell.sh", "benign", "Benign shell source"),
        ("benign_batch", "benign_batch.bat", "benign", "Benign batch source"),
    ]
    for fixture, filename, label, note in fixture_specs:
        add(fixture, filename, _fixture(fixture), label, "synthetic_fixture", note)

    add("eicar", "eicar.com.txt", EICAR, "artifact", "eicar_test_string",
        "Standard EICAR antivirus test string, not malware")

    add(
        "folder_bundle_zip", "folder_bundle.zip",
        _zip_folder(_folder_bytes(FOLDER_TREE_FILES)), "suspicious", "synthetic_folder",
        "ZIP folder tree with suspicious shell/python/PE members",
    )
    add(
        "folder_bundle_targz", "folder_bundle.tar.gz",
        _targz_folder(_folder_bytes(FOLDER_TREE_FILES)), "suspicious", "synthetic_folder",
        "TAR.GZ folder tree with suspicious shell/python/PE members",
    )
    add(
        "folder_benign_zip", "benign_folder.zip",
        _zip_folder(_folder_bytes(BENIGN_FOLDER_FILES)), "benign", "synthetic_folder",
        "ZIP folder tree with benign Python member",
    )
    add("benign_text", "notes.txt", b"quarterly notes: nothing executable here\n", "benign", "synthetic_fixture",
        "Plain text file")
    add("empty_file", "empty.bin", b"", "unknown", "synthetic_fixture", "Empty file")

    os_note: dict[str, Any] = {"whoami_included": False}
    for candidate in (Path(r"C:\Windows\System32\whoami.exe"),):
        if candidate.is_file():
            raw = candidate.read_bytes()
            add("os_whoami", "whoami.exe", raw, "benign", "os_sample",
                "Real Windows whoami.exe from the benchmark host")
            os_note = {"whoami_included": True, "whoami_size": len(raw)}
            break

    return samples, os_note


def _live_only_samples() -> list[dict[str, Any]]:
    """Synthetic samples used only for live CAPE runs (not in the static corpus)."""
    return [
        {
            "id": "benign_batch_run",
            "filename": "benign_batch_run.bat",
            "raw": b"@echo off\r\necho kraken-benign-batch\r\nwhoami\r\nver\r\nexit /b 0\r\n",
            "label": "benign",
            "source": "live_only_synthetic",
            "note": "Clean batch: prints host identity and exits; live dynamic control",
        },
        {
            "id": "network_probe_batch",
            "filename": "network_probe_batch.bat",
            "raw": (
                b"@echo off\r\nnslookup example.com > %TEMP%\\kraken_nslookup.txt\r\n"
                b"ping -n 1 example.com > %TEMP%\\kraken_ping.txt\r\n"
                b"curl -s -m 10 http://example.com/ -o %TEMP%\\kraken_probe.html\r\n"
                b"echo done\r\n"
            ),
            "label": "benign",
            "source": "live_only_synthetic",
            "note": "DNS/HTTP probe batch for network evidence coverage",
        },
        {
            "id": "persistence_batch",
            "filename": "persistence_batch.bat",
            "raw": (
                b"@echo off\r\n"
                b"reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" "
                b"/v KrakenBench /t REG_SZ /d \"cmd.exe /c echo kraken\" /f\r\n"
                b"schtasks /Create /SC ONCE /TN KrakenBench /TR \"cmd.exe /c echo kraken\" /ST 23:59 /F\r\n"
                b"reg query \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v KrakenBench\r\n"
                b"echo done\r\n"
            ),
            "label": "suspicious",
            "source": "live_only_synthetic",
            "note": "Harmless HKCU Run + scheduled task persistence behaviour; clean snapshot required",
        },
    ]


def _finding_summary(result: dict[str, Any]) -> dict[str, Any]:
    findings = result.get("findings") if isinstance(result.get("findings"), list) else []
    sources = Counter(str(item.get("source") or "unknown") for item in findings if isinstance(item, dict))
    kinds = Counter(
        str((item.get("provenance") or {}).get("kind") or "unknown")
        for item in findings if isinstance(item, dict)
    )
    rules: list[str] = []
    for item in findings:
        if isinstance(item, dict):
            rule = str(item.get("rule") or "")
            if rule and rule not in rules:
                rules.append(rule)
    return {
        "findings_count": len(findings),
        "distinct_rules": rules[:20],
        "finding_sources": dict(sources),
        "finding_provenance_kinds": dict(kinds),
        "code_findings": int(sources.get("code", 0)),
        "finding_explanations_present": all(
            bool(item.get("explanation")) for item in findings if isinstance(item, dict)
        ) if findings else True,
    }


def _run_static(samples: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for sample in samples:
        raw: bytes = sample["raw"]
        sha = hashlib.sha256(raw).hexdigest()
        started = time.perf_counter()
        result = static_triage.triage_sample(raw, sample["filename"])
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        risk = result.get("risk") if isinstance(result.get("risk"), dict) else {}
        coverage = result.get("coverage") if isinstance(result.get("coverage"), dict) else {}
        indicators = result.get("indicators") if isinstance(result.get("indicators"), dict) else {}
        summary = result.get("summary") if isinstance(result.get("summary"), dict) else {}
        checks_run = summary.get("checks_run") if isinstance(summary.get("checks_run"), list) else []
        if not checks_run:
            checks = coverage.get("checks") if isinstance(coverage.get("checks"), list) else []
            checks_run = [
                str(item.get("name")) for item in checks
                if isinstance(item, dict) and item.get("status") == "ran" and item.get("name")
            ]
        checks_limited = summary.get("checks_limited") if isinstance(summary.get("checks_limited"), list) else []
        checks_skipped = summary.get("checks_skipped") if isinstance(summary.get("checks_skipped"), list) else []
        ioc_counts = indicators.get("iocs_counts") if isinstance(indicators.get("iocs_counts"), dict) else {}
        network_literals = result.get("network_literals") if isinstance(result.get("network_literals"), dict) else {}
        network_literal_counts = {
            str(key): len(value) for key, value in network_literals.items()
            if isinstance(value, (list, tuple))
        }
        archive = result.get("archive") if isinstance(result.get("archive"), dict) else None
        archive_row = None
        if archive:
            tree = archive.get("folder_tree") if isinstance(archive.get("folder_tree"), dict) else None
            archive_row = {
                "kind": archive.get("format") or archive.get("kind"),
                "status": archive.get("status"),
                "entries": len(archive.get("entries") or []) if isinstance(archive.get("entries"), list) else archive.get("entry_count"),
                "bomb_suspected": archive.get("bomb_suspected"),
                "folder_tree_present": bool(tree),
                "folder_verdict": (tree.get("root") or {}).get("verdict") if tree else None,
                "folder_files": (tree.get("root") or {}).get("files") if tree else None,
                "folders_count": len(tree.get("folders") or []) if tree else None,
                "members_deep_scanned": (tree.get("root") or {}).get("members_deep_scanned") if tree else None,
                "max_member_score": (tree.get("root") or {}).get("max_member_score") if tree else None,
            }
        finding_summary = _finding_summary(result)
        row = {
            "id": sample["id"],
            "filename": sample["filename"],
            "label": sample["label"],
            "source": sample["source"],
            "sha256": sha,
            "size": len(raw),
            "elapsed_ms": elapsed_ms,
            "file_type": result.get("file_type"),
            "language": result.get("language"),
            "status": result.get("status"),
            "verdict": result.get("verdict"),
            "verdict_reason": str(result.get("verdict_reason") or "")[:400],
            "risk_status": risk.get("status"),
            "risk_score": risk.get("score"),
            "risk_band": risk.get("band"),
            "risk_raw_score": risk.get("raw_score"),
            "risk_capped": risk.get("capped"),
            "risk_methodology": (risk.get("methodology") or {}).get("id"),
            "risk_explanation_count": len(risk.get("explanation") or []),
            "risk_contributors": len(risk.get("contributors") or []),
            "checks_count": len(checks_run),
            "checks_run": [str(item) for item in checks_run][:30],
            "checks_limited": [str(item) for item in checks_limited][:20],
            "checks_skipped": [str(item) for item in checks_skipped][:20],
            "statement": str(summary.get("statement") or "")[:400],
            "ioc_counts": ioc_counts,
            "network_literal_counts": network_literal_counts,
            "archive": archive_row,
            "hash_lookup_performed": False,
            "detected": result.get("verdict") == "indicators_observed",
            **finding_summary,
            "error": result.get("error"),
        }
        if archive and archive.get("folder_tree"):
            tree = archive["folder_tree"]
            row["folder_tree_files"] = [
                {
                    "path": item.get("path"),
                    "member_type": item.get("member_type"),
                    "verdict": item.get("verdict"),
                    "score": item.get("score"),
                    "rules": (item.get("rules") or [])[:10],
                    "deep_scan": item.get("deep_scan"),
                }
                for item in (tree.get("files") or [])[:50] if isinstance(item, dict)
            ]
        rows.append(row)

    times = [row["elapsed_ms"] for row in rows]
    positives = [row for row in rows if row["label"] == "suspicious"]
    negatives = [row for row in rows if row["label"] == "benign"]
    artifacts = [row for row in rows if row["label"] == "artifact"]
    tp = sum(1 for row in positives if row["detected"])
    fn = len(positives) - tp
    fp = sum(1 for row in negatives if row["detected"])
    tn = len(negatives) - fp
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)) if precision is not None and recall is not None and (precision + recall) else None
    summary = {
        "samples": len(rows),
        "elapsed_ms": {
            "total": round(sum(times), 3),
            "mean": round(statistics.mean(times), 3) if times else 0.0,
            "median": round(statistics.median(times), 3) if times else 0.0,
            "p95": round(sorted(times)[max(0, int(0.95 * len(times)) - 1)] if times else 0.0, 3),
            "max": round(max(times), 3) if times else 0.0,
        },
        "verdicts": dict(Counter(str(row["verdict"]) for row in rows)),
        "risk_bands": dict(Counter(str(row["risk_band"] or "not_assessed") for row in rows)),
        "checks_run_union": sorted({
            check for row in rows for check in (row.get("checks_run") or [])
        }),
        "samples_with_checks_run": sum(1 for row in rows if row.get("checks_run")),
        "labeled_counts": {"suspicious": len(positives), "benign": len(negatives), "artifact": len(artifacts)},
        "confusion_self_labeled": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
        "eicar_detected": bool(artifacts and all(row["detected"] for row in artifacts)),
        "findings_from_code": sum(row["code_findings"] for row in rows),
        "samples_with_code_findings": sum(1 for row in rows if row["code_findings"] > 0),
        "samples_with_any_findings": sum(1 for row in rows if row["findings_count"] > 0),
        "samples_with_risk_score": sum(1 for row in rows if row["risk_score"] is not None),
        "samples_with_explanations": sum(1 for row in rows if row["risk_explanation_count"] > 0),
        "folder_tree_samples": sum(1 for row in rows if row.get("archive") and row["archive"].get("folder_tree_present")),
        "deep_scanned_members": sum(
            int((row.get("archive") or {}).get("members_deep_scanned") or 0) for row in rows
        ),
        "hash_lookup_performed": False,
        "not_production_claim": True,
    }
    return rows, summary


async def _fetch_report(base: str, run_id: str, headers: dict[str, str]) -> dict[str, Any] | None:
    try:
        async with httpx.AsyncClient(timeout=60.0, follow_redirects=False) as client:
            status = await client.get(f"{base}/apiv2/tasks/status/{run_id}/", headers=headers)
            report = await client.get(f"{base}/apiv2/tasks/get/report/{run_id}/json/", headers=headers)
    except (httpx.HTTPError, OSError):
        return None
    out: dict[str, Any] = {
        "status_http": status.status_code,
        "status_json": status.json() if status.status_code == 200 else None,
        "report_http": report.status_code,
        "report_bytes": len(report.content),
    }
    if report.status_code == 200:
        try:
            out["report_json"] = report.json()
        except Exception:
            out["report_json"] = None
    return out


async def _run_cape_live(
    samples: list[dict[str, Any]],
    static_rows: list[dict[str, Any]],
    selected: list[str],
    out_dir: Path,
    timeout_s: float,
    poll_interval_s: float,
) -> list[dict[str, Any]]:
    base = (settings.CAPE_URL or "").rstrip("/")
    headers = {}
    if settings.CAPE_API_TOKEN:
        headers["Authorization"] = f"Token {settings.CAPE_API_TOKEN}"
    by_id = {sample["id"]: sample for sample in samples}
    by_id.update({sample["id"]: sample for sample in _live_only_samples()})
    static_by_id = {row["id"]: row for row in static_rows}
    cape_dir = out_dir / "cape-live"
    cape_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for sample_id in selected:
        sample = by_id.get(sample_id)
        if sample is None:
            rows.append({"id": sample_id, "status": "skipped", "reason": "sample id not in corpus"})
            continue
        raw: bytes = sample["raw"]
        sha = hashlib.sha256(raw).hexdigest()
        sample_dir = cape_dir / sample_id
        sample_dir.mkdir(parents=True, exist_ok=True)
        started = time.perf_counter()
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir) / "input.bin"
            tmp_path.write_bytes(raw)
            adapter_result = await run_cape_v2_adapter(
                str(tmp_path), sample["filename"], sha,
                timeout_s=timeout_s, poll_interval_s=poll_interval_s,
            )
        elapsed_s = round(time.perf_counter() - started, 3)
        (sample_dir / "adapter-result.json").write_text(
            json.dumps(adapter_result, indent=2) + "\n", encoding="utf-8"
        )
        fetched = None
        run_id = adapter_result.get("run_id")
        if run_id and base:
            fetched = await _fetch_report(base, str(run_id), headers)
            if fetched:
                if fetched.get("report_json") is not None:
                    (sample_dir / "cape-report.json").write_text(
                        json.dumps(fetched["report_json"], indent=1) + "\n", encoding="utf-8"
                    )
                if fetched.get("status_json") is not None:
                    (sample_dir / "cape-status.json").write_text(
                        json.dumps(fetched["status_json"], indent=2) + "\n", encoding="utf-8"
                    )
        report_json = (fetched or {}).get("report_json") if fetched else None
        cape_native: dict[str, Any] | None = None
        if isinstance(report_json, dict):
            info = report_json.get("info") if isinstance(report_json.get("info"), dict) else {}
            machine = info.get("machine") if isinstance(info.get("machine"), dict) else {}
            signatures = report_json.get("signatures") if isinstance(report_json.get("signatures"), list) else []
            cape_native = {
                "malscore": report_json.get("malscore"),
                "signatures_count": len(signatures),
                "signature_names": [str(s.get("name")) for s in signatures[:15] if isinstance(s, dict)],
                "machine_status": machine.get("status"),
                "machine_name": machine.get("name"),
                "duration_s": info.get("duration"),
                "report_bytes": (fetched or {}).get("report_bytes"),
                "report_keys": sorted(str(key) for key in report_json.keys()),
            }
        static_row = static_by_id.get(sample_id, {})
        assessment = adapter_result.get("assessment") if isinstance(adapter_result.get("assessment"), dict) else {}
        hybrid = build_hybrid_assessment(
            static_verdict=str(static_row.get("verdict")) if static_row.get("verdict") else None,
            static_score=static_row.get("risk_score") if isinstance(static_row.get("risk_score"), int) else None,
            static_band=str(static_row.get("risk_band")) if static_row.get("risk_band") else None,
            detonation_status=str(adapter_result.get("status") or "unknown"),
            dynamic_verdict=adapter_result.get("verdict") if isinstance(adapter_result.get("verdict"), str) else None,
            dynamic_assessment=assessment or None,
            dynamic_score=adapter_result.get("score") if isinstance(adapter_result.get("score"), int) and adapter_result.get("status") == "completed" else None,
        )
        record = {
            "id": sample_id,
            "filename": sample["filename"],
            "label": sample["label"],
            "sha256": sha,
            "size": len(raw),
            "adapter_status": adapter_result.get("status"),
            "adapter_reason": adapter_result.get("reason"),
            "run_id": run_id,
            "elapsed_s": elapsed_s,
            "timeout_s": timeout_s,
            "verdict": adapter_result.get("verdict"),
            "raw_verdict": adapter_result.get("raw_verdict"),
            "confidence": adapter_result.get("confidence"),
            "confidence_score": adapter_result.get("confidence_score"),
            "assessment": assessment or None,
            "hybrid_assessment": hybrid,
            "score": adapter_result.get("score"),
            "score_available": adapter_result.get("score_available"),
            "malscore": adapter_result.get("malscore"),
            "verdict_reason": adapter_result.get("verdict_reason") or adapter_result.get("reason"),
            "explanation": adapter_result.get("explanation") or [],
            "limits": adapter_result.get("limits") or [],
            "signature_count": adapter_result.get("signature_count"),
            "signature_names": adapter_result.get("signature_names") or [],
            "signature_categories": adapter_result.get("signature_categories") or {},
            "commands_count": len(adapter_result.get("commands") or []),
            "behavior_summary": adapter_result.get("behavior_summary") or {},
            "api_call_count": adapter_result.get("api_call_count"),
            "high_signal_apis": adapter_result.get("high_signal_apis") or [],
            "dropped_files_count": len(adapter_result.get("dropped_files") or []),
            "process_tree_count": len(adapter_result.get("process_tree") or []),
            "dns_history_count": len(adapter_result.get("dns_history") or []),
            "behavior_count": len(adapter_result.get("behavior") or []),
            "mitre_count": len(adapter_result.get("mitre") or []),
            "behavior_actions": [
                str(item.get("action")) for item in (adapter_result.get("behavior") or [])[:20]
                if isinstance(item, dict)
            ],
            "iocs": {
                key: len(value) for key, value in (adapter_result.get("iocs") or {}).items()
                if isinstance(value, (list, tuple))
            },
            "evidence_counts": adapter_result.get("evidence_counts"),
            "machine_status": adapter_result.get("machine_status"),
            "score_methodology": adapter_result.get("score_methodology"),
            "report_summary": adapter_result.get("report_summary"),
            "cape_native": cape_native,
            "status_http": (fetched or {}).get("status_http"),
            "report_http": (fetched or {}).get("report_http"),
            "lifecycle_events": len(adapter_result.get("lifecycle") or []),
            "lifecycle_retries": sum(
                1 for event in (adapter_result.get("lifecycle") or [])
                if isinstance(event, dict) and event.get("status") == "retry"
            ),
            "artifacts": len(adapter_result.get("artifacts") or []),
            "static_compare": {
                "static_verdict": static_row.get("verdict"),
                "static_detected": static_row.get("detected"),
                "static_risk_score": static_row.get("risk_score"),
                "static_risk_band": static_row.get("risk_band"),
                "cape_flagged": (adapter_result.get("malscore") or 0) >= 3.0
                if isinstance(adapter_result.get("malscore"), (int, float)) else None,
                "hybrid_verdict": hybrid.get("verdict"),
                "hybrid_confidence": hybrid.get("confidence"),
                "score_delta_cape_minus_static": (
                    (adapter_result.get("score") - static_row.get("risk_score"))
                    if isinstance(adapter_result.get("score"), int) and isinstance(static_row.get("risk_score"), int)
                    else None
                ),
            },
        }
        rows.append(record)
        print(
            f"[cape-live] {sample_id}: status={record['adapter_status']} run_id={run_id} "
            f"verdict={record['verdict']} score={record['score']} elapsed_s={elapsed_s}",
            flush=True,
        )
    return rows


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--cape-live", action="store_true")
    parser.add_argument(
        "--cape-samples",
        default="benign_batch_run,network_probe_batch,persistence_batch",
    )
    parser.add_argument("--cape-timeout", type=float, default=420.0)
    parser.add_argument("--cape-poll-interval", type=float, default=3.0)
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    samples, os_note = build_corpus()
    manifest = {
        "schema": "kraken.file_benchmark.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "machine": platform.machine(),
        },
        "static_engine": {
            "version": static_triage.ENGINE_VERSION,
            "methodology_id": static_triage.RISK_METHODOLOGY_ID,
            "methodology_version": static_triage.RISK_METHODOLOGY_VERSION,
        },
        "corpus": [
            {
                "id": s["id"],
                "filename": s["filename"],
                "sha256": hashlib.sha256(s["raw"]).hexdigest(),
                "size": len(s["raw"]),
                "label": s["label"],
                "source": s["source"],
                "note": s["note"],
            }
            for s in samples
        ],
        "os_note": os_note,
        "not_production_claim": True,
        "labeled_corpus": False,
        "sample_bytes_persisted": False,
        "cape_live": {
            "requested": bool(args.cape_live),
            "provider": settings.DETONATION_PROVIDER,
            "enabled": bool(settings.DETONATION_ENABLED),
            "cape_url_configured": bool(settings.CAPE_URL),
            "cape_machine": settings.CAPE_MACHINE,
            "selected": [item.strip() for item in args.cape_samples.split(",") if item.strip()],
            "timeout_s": args.cape_timeout,
            "poll_interval_s": args.cape_poll_interval,
        },
    }
    _write_json(out_dir / "manifest.json", manifest)

    static_rows, static_summary = _run_static(samples)
    _write_json(out_dir / "static-results.json", {"summary": static_summary, "samples": static_rows})
    print(json.dumps({"static_summary": static_summary}, indent=2), flush=True)

    cape_rows: list[dict[str, Any]] = []
    cape_summary: dict[str, Any] | None = None
    if args.cape_live:
        if not settings.DETONATION_ENABLED or settings.DETONATION_PROVIDER != "cape" or not settings.CAPE_URL:
            print(
                "ERROR: --cape-live requires DETONATION_ENABLED=true, DETONATION_PROVIDER=cape and CAPE_URL set",
                file=sys.stderr,
            )
            return 2
        selected = [item.strip() for item in args.cape_samples.split(",") if item.strip()]
        cape_rows = await _run_cape_live(
            samples, static_rows, selected, out_dir, args.cape_timeout, args.cape_poll_interval
        )
        completed = [row for row in cape_rows if row.get("adapter_status") == "completed"]
        cape_summary = {
            "requested": len(selected),
            "completed": len(completed),
            "statuses": dict(Counter(str(row.get("adapter_status")) for row in cape_rows)),
            "elapsed_s_total": round(sum(float(row.get("elapsed_s") or 0.0) for row in cape_rows), 3),
            "score_available": sum(1 for row in completed if row.get("score_available")),
            "machine_statuses": dict(Counter(str(row.get("machine_status")) for row in cape_rows)),
            "verdicts": dict(Counter(str(row.get("verdict")) for row in cape_rows)),
            "confidences": dict(Counter(str(row.get("confidence")) for row in cape_rows)),
            "adjusted_count": sum(1 for row in completed if (row.get("assessment") or {}).get("adjusted")),
            "hybrid_verdicts": dict(Counter(str((row.get("hybrid_assessment") or {}).get("verdict")) for row in cape_rows)),
            "hybrid_confidences": dict(Counter(str((row.get("hybrid_assessment") or {}).get("confidence")) for row in cape_rows)),
            "signature_count_total": sum(int(row.get("signature_count") or 0) for row in completed),
            "process_tree_total": sum(int(row.get("process_tree_count") or 0) for row in completed),
            "dns_history_total": sum(int(row.get("dns_history_count") or 0) for row in completed),
            "behavior_total": sum(int(row.get("behavior_count") or 0) for row in completed),
            "mitre_total": sum(int(row.get("mitre_count") or 0) for row in completed),
            "verdict_reason_present": sum(1 for row in completed if row.get("verdict_reason")),
            "explanation_present": sum(1 for row in completed if row.get("explanation")),
            "limits_present": sum(1 for row in completed if row.get("limits")),
            "lifecycle_retries": sum(int(row.get("lifecycle_retries") or 0) for row in cape_rows),
            "not_production_claim": True,
        }
        _write_json(out_dir / "cape-live-results.json", {"summary": cape_summary, "samples": cape_rows})
        print(json.dumps({"cape_summary": cape_summary}, indent=2), flush=True)

    _write_json(out_dir / "benchmark-results.json", {
        "schema": "kraken.file_benchmark.results.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "static": {"summary": static_summary, "samples": static_rows},
        "cape_live": {"summary": cape_summary, "samples": cape_rows} if args.cape_live else None,
    })
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
