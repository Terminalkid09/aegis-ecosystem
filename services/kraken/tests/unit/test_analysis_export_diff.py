"""Export integrity and comparison contract tests for file-analysis reports."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
import zipfile
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.models.models import AnalysisJob, AuditLog
from app.services import analysis_export
from app.services.analysis_export import (
    BUNDLE_SCHEMA,
    CANONICALIZATION,
    DIFF_SCHEMA,
    EXPORT_SCHEMA,
    INTEGRITY_SCHEMA,
    MAX_BUNDLE_JOBS,
    ReportExportError,
    build_analysis_bundle,
    build_analysis_diff,
    build_export_envelope,
    export_envelope_json,
    export_envelope_markdown,
    export_iocs_csv,
    export_iocs_stix,
    report_sha256,
    safe_export_filename,
    sanitize_json,
)

SHA_LEFT = "a" * 64
SHA_RIGHT = "b" * 64


def _job(job_id: str, sha: str, report: dict, *, status: str = "completed", filename: str = "sample.bin"):
    return {
        "job_id": job_id,
        "sha256": sha,
        "filename": filename,
        "size": 1234,
        "status": status,
        "created_at": "2027-01-01T10:00:00Z",
        "finished_at": "2027-01-01T10:00:05Z",
        "expires_at": "2027-04-01T10:00:00Z",
        "report": report,
    }


def _left_report():
    return {
        "sha256": SHA_LEFT,
        "analysis_status": "complete",
        "static_triage": {
            "status": "complete",
            "verdict": "indicators_observed",
            "indicators": {"findings_count": 1, "rules": ["r1"]},
            "findings": [{
                "rule": "r1", "severity": "medium",
                "evidence": "cmd.exe /c whoami", "line": 3, "column": 1,
            }],
            "risk": {"status": "scored", "score": 40, "band": "medium"},
        },
        "aegis": {
            "status": "completed", "verdict": "unknown", "score": 10,
            "findings": [{
                "type": "yara_match", "severity": "medium",
                "detail": "rule A", "path": "x.exe", "mitre": "T1055",
            }],
            "iocs": {
                "ips": ["198.51.100.1"], "domains": ["old.example"],
                "urls": [], "sha256": [], "emails": [],
            },
        },
        "detonation": {
            "status": "completed", "verdict": "suspicious", "raw_verdict": "suspicious",
            "score": 44, "confidence_score": 70,
        },
        "hybrid_assessment": {
            "verdict": "suspicious", "confidence": "medium", "confidence_score": 69,
            "dynamic": {"status": "completed"},
        },
        "iocs": {
            "ips": ["198.51.100.1"], "domains": ["old.example"],
            "urls": ["https://Old.Example/a"], "sha256": [], "emails": [],
        },
        "mitre": [{"technique": "T1055"}],
        "limitations": ["lab only"],
    }


def _right_report():
    return {
        "sha256": SHA_RIGHT,
        "analysis_status": "complete",
        "static_triage": {
            "status": "complete",
            "verdict": "indicators_observed",
            "indicators": {"findings_count": 2},
            "findings": [
                {"rule": "r1", "severity": "medium", "evidence": "cmd.exe /c whoami", "line": 3, "column": 1},
                {"rule": "r2", "severity": "high", "evidence": "dropper", "line": 9, "column": 2},
            ],
            "risk": {"status": "scored", "score": 70, "band": "high"},
        },
        "aegis": {
            "status": "completed", "verdict": "malicious", "score": 80, "findings": [],
            "iocs": {
                "ips": ["203.0.113.9"], "domains": ["new.example"],
                "urls": [], "sha256": [], "emails": [],
            },
        },
        "detonation": {
            "status": "completed", "verdict": "malicious", "raw_verdict": "malicious",
            "score": 80, "confidence_score": 88,
        },
        "hybrid_assessment": {
            "verdict": "malicious", "confidence": "high", "confidence_score": 90,
            "dynamic": {"status": "completed"},
        },
        "iocs": {
            "ips": ["203.0.113.9"], "domains": ["new.example"],
            "urls": ["https://new.example/b"], "sha256": [], "emails": ["SOC@Example.com"],
        },
        "mitre": [{"technique": "T1055"}, {"technique": "T1105"}],
        "limitations": ["lab only"],
    }


def test_export_envelope_binds_report_digest_and_excludes_undefined_fields():
    report = _left_report()
    envelope = build_export_envelope(
        _job("analysis-left", SHA_LEFT, report), report,
        exported_at=datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
    )
    canonical = json.dumps(
        sanitize_json(report), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    )
    expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert envelope["schema"] == EXPORT_SCHEMA
    assert envelope["exported_at"] == "2027-01-02T03:04:05Z"
    assert envelope["integrity"]["report_sha256"] == expected
    assert envelope["job"]["job_id"] == "analysis-left"
    assert "report" not in envelope["job"] and "error" not in envelope["job"]
    assert envelope["report"] == sanitize_json(report)
    rendered = export_envelope_json(envelope)
    parsed = json.loads(rendered)
    assert parsed == envelope
    assert parsed["integrity"]["report_sha256"] == expected


def test_export_sanitizes_non_finite_and_deep_values_fail_closed(monkeypatch):
    report = {"nan": float("nan"), "inf": float("inf"), "neg": float("-inf"),
              "nested": [1.5, {"ok": True}], "text": "value"}
    envelope = build_export_envelope(_job("analysis-nan", SHA_LEFT, report), report)
    clean = envelope["report"]
    assert clean["nan"] is None and clean["inf"] is None and clean["neg"] is None
    assert clean["nested"] == [1.5, {"ok": True}]
    json.dumps(envelope, allow_nan=False)

    deep = current = {}
    for _ in range(70):
        nxt = {}
        current["next"] = nxt
        current = nxt
    with pytest.raises(ReportExportError, match="nesting"):
        sanitize_json(deep)

    monkeypatch.setattr(analysis_export, "MAX_REPORT_EXPORT_BYTES", 20)
    with pytest.raises(ReportExportError, match="size limit"):
        build_export_envelope(_job("analysis-big", SHA_LEFT, {"text": "x" * 100}), {"text": "x" * 100})


def test_markdown_export_escapes_metadata_and_uses_safe_code_fence():
    report = {"text": "contains ``` three backticks and <script>alert(1)</script>"}
    envelope = build_export_envelope(
        _job("analysis-md", SHA_LEFT, report, filename="<img src=x onerror=alert(1)>.bin"),
        report,
    )
    markdown = export_envelope_markdown(envelope)
    assert markdown.startswith("# Kraken analysis report analysis-md")
    assert "&lt;img src=x onerror=alert(1)&gt;.bin" in markdown
    assert "<img src=x" not in markdown
    assert "````json" in markdown
    assert "\n````\n" in markdown
    assert envelope["integrity"]["report_sha256"] in markdown
    assert "not an antivirus verdict" in markdown


def test_safe_export_filename_rejects_untrusted_job_ids():
    assert safe_export_filename("analysis-abc123", "json") == "kraken-analysis-analysis-abc123.json"
    assert safe_export_filename("analysis-abc123", "markdown") == "kraken-analysis-analysis-abc123.md"
    assert safe_export_filename("analysis-abc123", "ioc-csv") == "kraken-analysis-analysis-abc123-iocs.csv"
    assert safe_export_filename("analysis-abc123", "stix") == "kraken-analysis-analysis-abc123.stix.json"
    assert safe_export_filename("../evil\r\nX: y", "json") == "kraken-analysis-analysis.json"
    assert safe_export_filename("", "md") == "kraken-analysis-analysis.md"


def _ioc_report():
    return {
        "analysis_status": "complete",
        "static_triage": {"status": "complete", "verdict": "indicators_observed"},
        "iocs": {
            "ips": ["198.51.100.1", "2001:db8::1"],
            "domains": ["=evil.example", "plain.example"],
            "urls": ["https://evil.example/o'brien?x=1,2"],
            "sha256": ["c" * 64],
            "emails": ["@evil.example"],
        },
        "limitations": ["lab only"],
    }


def test_export_iocs_csv_and_stix_are_bounded_and_escaped():
    report = _ioc_report()
    envelope = build_export_envelope(
        _job("analysis-iocs", SHA_LEFT, report), report,
        exported_at=datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
    )
    digest = envelope["integrity"]["report_sha256"]

    csv_text = export_iocs_csv(envelope)
    parsed = list(csv.reader(io.StringIO(csv_text)))
    assert parsed[0] == [
        "kind", "value", "job_id", "sample_sha256", "report_sha256", "exported_at",
    ]
    assert len(parsed) == 8
    body_rows = parsed[1:]
    for row in body_rows:
        assert row[1][0] not in ("=", "+", "-", "@", "\t", "\r")
        assert row[2] == "analysis-iocs"
        assert row[3] == SHA_LEFT
        assert row[4] == digest
        assert row[5] == "2027-01-02T03:04:05Z"
    values = {(row[0], row[1]) for row in body_rows}
    assert ("ips", "198.51.100.1") in values
    assert ("ips", "2001:db8::1") in values
    assert ("domains", "'=evil.example") in values
    assert ("domains", "plain.example") in values
    assert ("urls", "https://evil.example/o'brien?x=1,2") in values
    assert ("sha256", "c" * 64) in values
    assert ("emails", "'@evil.example") in values
    assert export_iocs_csv(envelope) == csv_text
    assert "lab only" not in csv_text

    stix_text = export_iocs_stix(envelope)
    bundle = json.loads(stix_text)
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    uuid.UUID(bundle["id"].split("--", 1)[1])
    objects = bundle["objects"]
    identity, meta = objects[0], objects[1]
    indicators = objects[2:]
    assert identity["type"] == "identity" and identity["identity_class"] == "system"
    assert meta["type"] == "x-kraken-analysis-export"
    assert meta["report_sha256"] == digest
    assert meta["job_id"] == "analysis-iocs"
    assert meta["sample_sha256"] == SHA_LEFT
    assert meta["ioc_count"] == 7 and len(indicators) == 7
    assert meta["limits"] == {"max_items_per_list": 200, "samples_included": False}
    patterns = {item["pattern"]: item for item in indicators}
    assert "[ipv4-addr:value = '198.51.100.1']" in patterns
    assert "[ipv6-addr:value = '2001:db8::1']" in patterns
    assert "[domain-name:value = '=evil.example']" in patterns
    assert "[domain-name:value = 'plain.example']" in patterns
    assert "[url:value = 'https://evil.example/o\\'brien?x=1,2']" in patterns
    assert f"[file:hashes.'SHA-256' = '{'c' * 64}']" in patterns
    assert "[email-addr:value = '@evil.example']" in patterns
    for item in indicators:
        assert item["type"] == "indicator" and item["spec_version"] == "2.1"
        assert item["pattern_type"] == "stix"
        assert item["indicator_types"] == ["unknown"]
        assert item["created_by_ref"] == identity["id"]
        assert item["id"].startswith("indicator--")
        uuid.UUID(item["id"].split("--", 1)[1])
    assert "malicious-activity" not in stix_text
    assert "lab only" not in stix_text
    assert export_iocs_stix(envelope) == stix_text

    weird = {"iocs": {"domains": ["bad\nexample.com"]}}
    weird_envelope = build_export_envelope(_job("analysis-weird", SHA_LEFT, weird), weird)
    weird_bundle = json.loads(export_iocs_stix(weird_envelope))
    pattern = weird_bundle["objects"][2]["pattern"]
    assert "\n" not in pattern
    assert pattern == "[domain-name:value = 'badexample.com']"

def test_analysis_diff_reports_changes_added_removed_and_is_deterministic():
    left = _job("analysis-left", SHA_LEFT, _left_report())
    right = _job("analysis-right", SHA_RIGHT, _right_report())
    diff = build_analysis_diff(
        left, right, generated_at=datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    )
    again = build_analysis_diff(
        left, right, generated_at=datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    )
    assert diff == again
    assert diff["schema"] == DIFF_SCHEMA
    assert diff["same_sample"] is False
    assert diff["verdict"] == {"left": "unknown", "right": "malicious", "changed": True}
    assert diff["hybrid"]["changed"] is True
    assert diff["risk"]["changed"] is True
    assert diff["dynamic"]["changed"] is True
    assert diff["static"]["changed"] is True
    assert diff["iocs"]["added"]["ips"] == ["203.0.113.9"]
    assert diff["iocs"]["removed"]["ips"] == ["198.51.100.1"]
    assert diff["iocs"]["added"]["domains"] == ["new.example"]
    assert diff["iocs"]["removed"]["domains"] == ["old.example"]
    assert diff["iocs"]["added"]["urls"] == ["https://new.example/b"]
    assert diff["iocs"]["removed"]["urls"] == ["https://old.example/a"]
    assert diff["iocs"]["added"]["emails"] == ["soc@example.com"]
    assert diff["iocs"]["changed"] is True
    assert [item["rule"] for item in diff["findings"]["added"]] == ["r2"]
    assert [item["rule"] for item in diff["findings"]["removed"]] == ["yara_match"]
    assert diff["findings"]["changed"] is True
    assert diff["mitre"]["added"] == ["T1105"]
    assert diff["mitre"]["removed"] == []
    assert diff["mitre"]["changed"] is True
    assert "verdict changed: unknown -> malicious" in diff["summary"]
    assert diff["limits"]["max_items_per_list"] == 200
    assert "report" not in diff
    json.dumps(diff, allow_nan=False)


def test_analysis_diff_same_sample_without_changes_is_stable_and_sanitizes_nan():
    report = _left_report()
    report["unstable"] = float("nan")
    job = _job("analysis-same", SHA_LEFT, report)
    diff = build_analysis_diff(job, job, generated_at=datetime(2027, 1, 2, 0, 0, 0, tzinfo=timezone.utc))
    assert diff["same_sample"] is True
    assert diff["verdict"]["changed"] is False
    assert diff["iocs"]["changed"] is False
    assert diff["findings"]["changed"] is False
    assert diff["mitre"]["changed"] is False
    assert diff["summary"] == ["same sample (SHA-256 matches)", "no tracked changes"]
    json.dumps(diff, allow_nan=False)


@pytest.mark.asyncio
async def test_export_api_json_markdown_permissions_and_audit(
    client, analyst_auth_headers, viewer_auth_headers, db_session,
):
    report = _left_report()
    job = AnalysisJob(
        job_id="analysis-export", sha256=SHA_LEFT, filename="sample<1>.bin",
        size=1234, storage_path=None, status="completed", report=report,
    )
    db_session.add(job)
    await db_session.commit()

    anonymous = await client.get("/api/v1/ops/analysis-jobs/analysis-export/export")
    assert anonymous.status_code == 401
    viewer = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-export/export", headers=viewer_auth_headers,
    )
    assert viewer.status_code == 403
    bad_format = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-export/export?format=xml",
        headers=analyst_auth_headers,
    )
    assert bad_format.status_code == 422

    response = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-export/export",
        headers=analyst_auth_headers,
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/json")
    assert response.headers["content-disposition"] == 'attachment; filename="kraken-analysis-analysis-export.json"'
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    digest = response.headers["x-kraken-report-sha256"]
    expected = build_export_envelope({"job_id": "analysis-export", "sha256": SHA_LEFT}, report)["integrity"]["report_sha256"]
    assert digest == expected
    body = response.json()
    assert body["schema"] == EXPORT_SCHEMA
    assert body["integrity"]["report_sha256"] == digest
    assert body["report"] == report
    assert body["job"]["filename"] == "sample<1>.bin"
    assert "deleted" not in body["report"]

    markdown = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-export/export?format=markdown",
        headers=analyst_auth_headers,
    )
    assert markdown.status_code == 200, markdown.text
    assert markdown.headers["content-type"].startswith("text/markdown")
    assert markdown.headers["content-disposition"] == 'attachment; filename="kraken-analysis-analysis-export.md"'
    assert markdown.headers["x-kraken-report-sha256"] == digest
    assert "# Kraken analysis report analysis-export" in markdown.text
    assert "sample&lt;1&gt;.bin" in markdown.text

    alias = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-export/export?format=md",
        headers=analyst_auth_headers,
    )
    assert alias.status_code == 200
    assert alias.headers["content-type"].startswith("text/markdown")
    assert alias.headers["content-disposition"] == 'attachment; filename="kraken-analysis-analysis-export.md"'
    assert alias.headers["x-kraken-report-sha256"] == digest

    audits = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "analysis_job.export")
    )).scalars().all()
    assert len(audits) == 3
    assert [row.detail["format"] for row in audits] == ["json", "markdown", "markdown"]
    assert all(row.detail["report_sha256"] == digest for row in audits)


@pytest.mark.asyncio
async def test_export_api_fail_closed_states_and_size_limit(
    client, analyst_auth_headers, db_session, monkeypatch,
):
    rows = [
        AnalysisJob(job_id="analysis-ok", sha256=SHA_LEFT, filename="ok.bin", size=1,
                    storage_path=None, status="completed", report=_left_report()),
        AnalysisJob(job_id="analysis-deleted", sha256=SHA_LEFT, filename="del.bin", size=1,
                    storage_path=None, status="deleted", report={"deleted": True}),
        AnalysisJob(job_id="analysis-queued", sha256=SHA_LEFT, filename="wait.bin", size=1,
                    storage_path=None, status="queued", report={}),
        AnalysisJob(job_id="analysis-running", sha256=SHA_LEFT, filename="run.bin", size=1,
                    storage_path=None, status="running", report={"requested_engines": ["kraken"]}),
        AnalysisJob(job_id="analysis-empty", sha256=SHA_LEFT, filename="empty.bin", size=1,
                    storage_path=None, status="completed", report={}),
        AnalysisJob(job_id="analysis-failed", sha256=SHA_LEFT, filename="fail.bin", size=1,
                    storage_path=None, status="failed",
                    report={"analysis_status": "error", "error": "engine unavailable"}),
    ]
    db_session.add_all(rows)
    await db_session.commit()

    missing = await client.get("/api/v1/ops/analysis-jobs/missing/export", headers=analyst_auth_headers)
    assert missing.status_code == 404
    for job_id in ("analysis-deleted", "analysis-queued", "analysis-running", "analysis-empty"):
        response = await client.get(
            f"/api/v1/ops/analysis-jobs/{job_id}/export", headers=analyst_auth_headers,
        )
        assert response.status_code == 409, job_id
        assert "detail" in response.json()
    failed = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-failed/export", headers=analyst_auth_headers,
    )
    assert failed.status_code == 200
    assert failed.json()["report"]["analysis_status"] == "error"

    monkeypatch.setattr(analysis_export, "MAX_REPORT_EXPORT_BYTES", 10)
    too_big = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-ok/export", headers=analyst_auth_headers,
    )
    assert too_big.status_code == 413
    assert "size limit" in too_big.json()["detail"]
    digest_too_big = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-ok/integrity", headers=analyst_auth_headers,
    )
    assert digest_too_big.status_code == 413
    assert "size limit" in digest_too_big.json()["detail"]


@pytest.mark.asyncio
async def test_export_iocs_api_and_integrity_endpoint(
    client, analyst_auth_headers, viewer_auth_headers, db_session,
):
    report = _ioc_report()
    rows = [
        AnalysisJob(job_id="analysis-iocs", sha256=SHA_LEFT, filename="ioc.bin", size=42,
                    storage_path=None, status="completed", report=report),
        AnalysisJob(job_id="analysis-failed-ioc", sha256=SHA_LEFT, filename="fail.bin", size=1,
                    storage_path=None, status="failed",
                    report={"analysis_status": "error", "error": "engine unavailable"}),
        AnalysisJob(job_id="analysis-deleted-ioc", sha256=SHA_LEFT, filename="del.bin", size=1,
                    storage_path=None, status="deleted", report={"deleted": True}),
        AnalysisJob(job_id="analysis-queued-ioc", sha256=SHA_LEFT, filename="wait.bin", size=1,
                    storage_path=None, status="queued", report={}),
    ]
    db_session.add_all(rows)
    await db_session.commit()
    expected_digest = report_sha256(report)

    anonymous = await client.get("/api/v1/ops/analysis-jobs/analysis-iocs/integrity")
    assert anonymous.status_code == 401
    viewer = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-iocs/integrity", headers=viewer_auth_headers,
    )
    assert viewer.status_code == 403
    integrity = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-iocs/integrity", headers=analyst_auth_headers,
    )
    assert integrity.status_code == 200, integrity.text
    payload = integrity.json()
    assert payload["schema"] == INTEGRITY_SCHEMA
    assert payload["job_id"] == "analysis-iocs"
    assert payload["sample_sha256"] == SHA_LEFT
    assert payload["algorithm"] == "sha256"
    assert payload["canonicalization"] == CANONICALIZATION
    assert payload["report_sha256"] == expected_digest

    missing = await client.get(
        "/api/v1/ops/analysis-jobs/missing/integrity", headers=analyst_auth_headers,
    )
    assert missing.status_code == 404
    for bad_state in ("analysis-deleted-ioc", "analysis-queued-ioc"):
        rejected = await client.get(
            f"/api/v1/ops/analysis-jobs/{bad_state}/integrity", headers=analyst_auth_headers,
        )
        assert rejected.status_code == 409, bad_state
    failed_state = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-failed-ioc/integrity", headers=analyst_auth_headers,
    )
    assert failed_state.status_code == 200
    assert failed_state.json()["report_sha256"] == report_sha256(
        {"analysis_status": "error", "error": "engine unavailable"}
    )

    csv_response = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-iocs/export?format=ioc-csv",
        headers=analyst_auth_headers,
    )
    assert csv_response.status_code == 200, csv_response.text
    assert csv_response.headers["content-type"].startswith("text/csv")
    assert csv_response.headers["content-disposition"] == 'attachment; filename="kraken-analysis-analysis-iocs-iocs.csv"'
    assert csv_response.headers["x-kraken-report-sha256"] == expected_digest
    assert csv_response.headers["cache-control"] == "no-store"
    csv_rows = list(csv.reader(io.StringIO(csv_response.text)))
    assert csv_rows[0][0] == "kind" and len(csv_rows) == 8
    assert {row[4] for row in csv_rows[1:]} == {expected_digest}

    stix_response = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-iocs/export?format=stix",
        headers=analyst_auth_headers,
    )
    assert stix_response.status_code == 200, stix_response.text
    assert stix_response.headers["content-type"].startswith("application/stix+json")
    assert stix_response.headers["content-disposition"] == 'attachment; filename="kraken-analysis-analysis-iocs.stix.json"'
    assert stix_response.headers["x-kraken-report-sha256"] == expected_digest
    bundle = stix_response.json()
    assert bundle["type"] == "bundle"
    assert bundle["objects"][1]["report_sha256"] == expected_digest
    assert bundle["objects"][1]["ioc_count"] == 7

    audits = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "analysis_job.export")
    )).scalars().all()
    assert [row.detail["format"] for row in audits] == ["ioc-csv", "stix"]
    assert all(row.detail["report_sha256"] == expected_digest for row in audits)
    assert all(row.detail["sha256"] == SHA_LEFT for row in audits)


def test_build_analysis_bundle_is_deterministic_manifested_and_bounded(monkeypatch):
    fixed = datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    left = _job("analysis-left", SHA_LEFT, _left_report())
    right = _job("analysis-right", SHA_RIGHT, _right_report())
    bundle = build_analysis_bundle([left, right], generated_at=fixed)
    manifest = bundle["manifest"]
    assert manifest["schema"] == BUNDLE_SCHEMA
    assert manifest["count"] == 2 and manifest["limits"] == {"max_jobs": 10, "samples_included": False}
    assert manifest["generated_at"] == "2027-01-02T03:04:05Z"
    by_id = {item["job_id"]: item for item in manifest["jobs"]}
    assert set(by_id) == {"analysis-left", "analysis-right"}
    assert by_id["analysis-left"]["entry"] == "kraken-analysis-analysis-left.json"
    assert by_id["analysis-left"]["report_sha256"] == build_export_envelope(
        left, left["report"], exported_at=fixed,
    )["integrity"]["report_sha256"]
    assert len(bundle["manifest_sha256"]) == 64
    assert bundle["bytes"] == len(bundle["content"])

    with zipfile.ZipFile(io.BytesIO(bundle["content"])) as zf:
        names = zf.namelist()
        assert names == [
            "manifest.json",
            "kraken-analysis-analysis-left.json",
            "kraken-analysis-analysis-right.json",
        ]
        manifest_bytes = zf.read("manifest.json")
        assert hashlib.sha256(manifest_bytes).hexdigest() == bundle["manifest_sha256"]
        assert json.loads(manifest_bytes) == manifest
        entry = json.loads(zf.read("kraken-analysis-analysis-left.json"))
        assert entry["schema"] == EXPORT_SCHEMA
        assert entry["integrity"]["report_sha256"] == by_id["analysis-left"]["report_sha256"]
        assert entry["report"] == _left_report()
        assert "sample_binary" not in zf.read("kraken-analysis-analysis-left.json").decode("utf-8")
    again = build_analysis_bundle([left, right], generated_at=fixed)
    assert again["content"] == bundle["content"]
    assert again["manifest_sha256"] == bundle["manifest_sha256"]

    with pytest.raises(ReportExportError, match="unique"):
        build_analysis_bundle([left, left], generated_at=fixed)
    with pytest.raises(ReportExportError, match="1..10"):
        build_analysis_bundle([], generated_at=fixed)
    with pytest.raises(ReportExportError, match="1..10"):
        build_analysis_bundle([left] * (MAX_BUNDLE_JOBS + 1), generated_at=fixed)
    with pytest.raises(ReportExportError, match="unique"):
        build_analysis_bundle([left] * 2, generated_at=fixed)
    small = {"job_id": "analysis-small", "sha256": SHA_LEFT, "filename": "small.bin",
             "size": 1, "status": "completed", "report": {"ok": True}}
    other = {"job_id": "analysis-small2", "sha256": SHA_LEFT, "filename": "small2.bin",
             "size": 1, "status": "completed", "report": {"ok": True}}
    monkeypatch.setattr(analysis_export, "MAX_BUNDLE_EXPORT_BYTES", 10)
    with pytest.raises(ReportExportError, match="size limit"):
        build_analysis_bundle([small, other], generated_at=fixed)


@pytest.mark.asyncio
async def test_export_bundle_api_zip_manifest_audit_and_errors(
    client, analyst_auth_headers, viewer_auth_headers, db_session, monkeypatch,
):
    rows = [
        AnalysisJob(job_id="analysis-left", sha256=SHA_LEFT, filename="left.bin", size=10,
                    storage_path=None, status="completed", report=_left_report()),
        AnalysisJob(job_id="analysis-right", sha256=SHA_RIGHT, filename="right.bin", size=11,
                    storage_path=None, status="completed", report=_right_report()),
        AnalysisJob(job_id="analysis-failed-bundle", sha256=SHA_RIGHT, filename="failed.bin", size=11,
                    storage_path=None, status="failed",
                    report={"analysis_status": "error", "error": "engine unavailable"}),
        AnalysisJob(job_id="analysis-deleted-bundle", sha256=SHA_RIGHT, filename="deleted.bin", size=11,
                    storage_path=None, status="deleted", report={"deleted": True}),
        AnalysisJob(job_id="analysis-queued-bundle", sha256=SHA_RIGHT, filename="queued.bin", size=11,
                    storage_path=None, status="queued", report={}),
    ]
    db_session.add_all(rows)
    await db_session.commit()
    payload = {"job_ids": ["analysis-left", "analysis-right"]}

    anonymous = await client.post("/api/v1/ops/analysis-jobs/export-bundle", json=payload)
    assert anonymous.status_code == 401
    viewer = await client.post(
        "/api/v1/ops/analysis-jobs/export-bundle", json=payload, headers=viewer_auth_headers,
    )
    assert viewer.status_code == 403

    response = await client.post(
        "/api/v1/ops/analysis-jobs/export-bundle", json=payload, headers=analyst_auth_headers,
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/zip")
    digest = response.headers["x-kraken-bundle-manifest-sha256"]
    assert len(digest) == 64 and response.headers["x-kraken-bundle-count"] == "2"
    assert response.headers["content-disposition"] == f'attachment; filename="kraken-analysis-bundle-{digest[:12]}.zip"'
    assert response.headers["cache-control"] == "no-store"
    with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
        manifest_bytes = zf.read("manifest.json")
        assert hashlib.sha256(manifest_bytes).hexdigest() == digest
        manifest = json.loads(manifest_bytes)
        assert manifest["schema"] == BUNDLE_SCHEMA and manifest["count"] == 2
        assert set(zf.namelist()) == {
            "manifest.json", "kraken-analysis-analysis-left.json", "kraken-analysis-analysis-right.json",
        }
        for item in manifest["jobs"]:
            entry = json.loads(zf.read(item["entry"]))
            assert entry["integrity"]["report_sha256"] == item["report_sha256"]
            assert entry["report"]["sha256"] == item["sha256"]

    audits = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "analysis_job.export_bundle")
    )).scalars().all()
    assert len(audits) == 1
    detail = audits[0].detail
    assert detail["count"] == 2 and detail["job_ids"] == ["analysis-left", "analysis-right"]
    assert detail["manifest_sha256"] == digest
    assert len(detail["reports"]) == 2

    accepted_failed = await client.post(
        "/api/v1/ops/analysis-jobs/export-bundle",
        json={"job_ids": ["analysis-left", "analysis-failed-bundle"]},
        headers=analyst_auth_headers,
    )
    assert accepted_failed.status_code == 200

    for bad_payload in (
        {"job_ids": ["analysis-left"]},
        {"job_ids": ["analysis-left", "analysis-left"]},
        {"job_ids": ["analysis-left", " "]},
        {"job_ids": [f"job-{index}" for index in range(11)]},
        {},
    ):
        bad = await client.post(
            "/api/v1/ops/analysis-jobs/export-bundle", json=bad_payload,
            headers=analyst_auth_headers,
        )
        assert bad.status_code == 422, bad_payload
    missing = await client.post(
        "/api/v1/ops/analysis-jobs/export-bundle",
        json={"job_ids": ["analysis-left", "missing-bundle"]}, headers=analyst_auth_headers,
    )
    assert missing.status_code == 404
    for bad_id in ("analysis-deleted-bundle", "analysis-queued-bundle"):
        rejected = await client.post(
            "/api/v1/ops/analysis-jobs/export-bundle",
            json={"job_ids": ["analysis-left", bad_id]}, headers=analyst_auth_headers,
        )
        assert rejected.status_code == 409, bad_id
        assert bad_id in rejected.json()["detail"]

    audits_before = len((await db_session.execute(
        select(AuditLog).where(AuditLog.action == "analysis_job.export_bundle")
    )).scalars().all())
    monkeypatch.setattr(analysis_export, "MAX_BUNDLE_EXPORT_BYTES", 10)
    too_big = await client.post(
        "/api/v1/ops/analysis-jobs/export-bundle", json=payload, headers=analyst_auth_headers,
    )
    assert too_big.status_code == 413
    assert "size limit" in too_big.json()["detail"]
    audits_after = len((await db_session.execute(
        select(AuditLog).where(AuditLog.action == "analysis_job.export_bundle")
    )).scalars().all())
    assert audits_after == audits_before


@pytest.mark.asyncio
async def test_compare_api_permissions_diff_contract_and_errors(
    client, analyst_auth_headers, viewer_auth_headers, db_session,
):
    rows = [
        AnalysisJob(job_id="analysis-left", sha256=SHA_LEFT, filename="left.bin", size=10,
                    storage_path=None, status="completed", report=_left_report()),
        AnalysisJob(job_id="analysis-right", sha256=SHA_RIGHT, filename="right.bin", size=11,
                    storage_path=None, status="completed", report=_right_report()),
        AnalysisJob(job_id="analysis-failed", sha256=SHA_RIGHT, filename="failed.bin", size=11,
                    storage_path=None, status="failed",
                    report={"analysis_status": "error", "error": "engine unavailable"}),
        AnalysisJob(job_id="analysis-deleted", sha256=SHA_RIGHT, filename="deleted.bin", size=11,
                    storage_path=None, status="deleted", report={"deleted": True}),
        AnalysisJob(job_id="analysis-queued", sha256=SHA_RIGHT, filename="queued.bin", size=11,
                    storage_path=None, status="queued", report={}),
    ]
    db_session.add_all(rows)
    await db_session.commit()

    anonymous = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-left/compare/analysis-right",
    )
    assert anonymous.status_code == 401
    viewer = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-left/compare/analysis-right",
        headers=viewer_auth_headers,
    )
    assert viewer.status_code == 403

    response = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-left/compare/analysis-right",
        headers=analyst_auth_headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["schema"] == DIFF_SCHEMA
    assert body["verdict"]["changed"] is True
    assert body["iocs"]["added"]["domains"] == ["new.example"]
    assert body["iocs"]["removed"]["domains"] == ["old.example"]
    assert "report" not in body
    assert "verdict changed: unknown -> malicious" in body["summary"]

    failed = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-left/compare/analysis-failed",
        headers=analyst_auth_headers,
    )
    assert failed.status_code == 200
    assert failed.json()["analysis_status"]["left"] == "complete"
    assert failed.json()["analysis_status"]["right"] == "error"

    missing = await client.get(
        "/api/v1/ops/analysis-jobs/analysis-left/compare/missing",
        headers=analyst_auth_headers,
    )
    assert missing.status_code == 404
    for bad in ("analysis-deleted", "analysis-queued"):
        rejected = await client.get(
            f"/api/v1/ops/analysis-jobs/analysis-left/compare/{bad}",
            headers=analyst_auth_headers,
        )
        assert rejected.status_code == 409, bad
