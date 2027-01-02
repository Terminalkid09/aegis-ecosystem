"""Filtered listing of analysis jobs (status + literal text query)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints import ops as ops_module
from app.core.config import settings
from app.models.models import AnalysisJob

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64


def _job(job_id: str, filename: str, sha: str, status: str, report: dict | None = None,
         created_at: datetime | None = None):
    data = {
        "job_id": job_id, "sha256": sha, "filename": filename, "size": 100,
        "storage_path": None, "status": status,
        "report": report if report is not None else {"analysis_status": "complete"},
    }
    if created_at is not None:
        data["created_at"] = created_at
    return AnalysisJob(**data)


@pytest.mark.asyncio
async def test_list_analysis_jobs_filters_status_text_and_reports_filtered_total(
    client, analyst_auth_headers, viewer_auth_headers, db_session,
):
    rows = [
        _job("analysis-alpha", "Invoice.pdf", SHA_A, "completed"),
        _job("analysis-beta", "dropper.exe", SHA_B, "failed", {"analysis_status": "error"}),
        _job("analysis-gamma", "invoice_2026.doc", SHA_C, "queued", {}),
        _job("analysis-deleted", "invoice_deleted.bin", SHA_D, "deleted", {"deleted": True}),
    ]
    db_session.add_all(rows)
    await db_session.commit()

    anonymous = await client.get("/api/v1/ops/analysis-jobs")
    assert anonymous.status_code == 401
    viewer = await client.get("/api/v1/ops/analysis-jobs", headers=viewer_auth_headers)
    assert viewer.status_code == 403

    async def listed(params: dict):
        response = await client.get(
            "/api/v1/ops/analysis-jobs", params=params, headers=analyst_auth_headers,
        )
        assert response.status_code == 200, response.text
        return [item["job_id"] for item in response.json()], response

    all_ids, _ = await listed({})
    assert set(all_ids) == {"analysis-alpha", "analysis-beta", "analysis-gamma", "analysis-deleted"}

    completed, response = await listed({"status": "completed"})
    assert completed == ["analysis-alpha"]
    assert response.headers["x-total-count"] == "1"
    assert response.headers["x-page"] == "1" and response.headers["x-page-size"] == "200"

    failed, _ = await listed({"status": "failed"})
    assert failed == ["analysis-beta"]

    by_text, _ = await listed({"q": "InVoIcE"})
    assert set(by_text) == {"analysis-alpha", "analysis-gamma", "analysis-deleted"}

    combined, _ = await listed({"q": "invoice", "status": "queued"})
    assert combined == ["analysis-gamma"]

    by_sha, _ = await listed({"q": SHA_C[:12]})
    assert by_sha == ["analysis-gamma"]

    by_job_id, _ = await listed({"q": "analysis-beta"})
    assert by_job_id == ["analysis-beta"]

    # LIKE metacharacters are treated literally, not as wildcards.
    percent, _ = await listed({"q": "%"})
    assert percent == []
    underscore, _ = await listed({"q": "_"})
    assert set(underscore) == {"analysis-gamma", "analysis-deleted"}

    spaced, _ = await listed({"q": "   "})
    assert len(spaced) == 4

    paged, response = await listed({"status": "failed", "limit": 1, "offset": 0})
    assert paged == ["analysis-beta"]
    assert response.headers["x-total-count"] == "1"


@pytest.mark.asyncio
async def test_list_analysis_jobs_filters_verdict_and_expiry(
    client, analyst_auth_headers, db_session, monkeypatch,
):
    now = datetime.now(timezone.utc)
    retention = settings.FILE_ANALYSIS_RETENTION_DAYS
    expired_at = now - timedelta(days=retention + 1)
    soon_at = now - timedelta(days=max(0, retention - 2))
    active_at = now - timedelta(days=max(0, retention - 30))
    rows = [
        _job("v-static", "static.bin", SHA_A, "completed",
             {"static_triage": {"status": "complete", "verdict": "indicators_observed"}},
             created_at=active_at),
        _job("v-noind", "noind.bin", SHA_B, "completed",
             {"static_triage": {"status": "complete", "verdict": "no_indicators_in_declared_checks"}},
             created_at=soon_at),
        _job("v-malicious", "mal.bin", SHA_C, "completed",
             {"aegis": {"status": "completed", "verdict": "malicious"}},
             created_at=expired_at),
        _job("v-suspicious", "susp.bin", SHA_D, "completed",
             {"detonation": {"status": "completed", "verdict": "suspicious"}},
             created_at=active_at),
        _job("v-failed", "failed.bin", "e" * 64, "failed",
             {"analysis_status": "error", "error": "engine unavailable"},
             created_at=expired_at),
    ]
    db_session.add_all(rows)
    await db_session.commit()

    async def listed(params: dict):
        response = await client.get(
            "/api/v1/ops/analysis-jobs", params=params, headers=analyst_auth_headers,
        )
        assert response.status_code == 200, response.text
        return [item["job_id"] for item in response.json()], response

    assert (await listed({"verdict": "indicators_observed"}))[0] == ["v-static"]
    assert (await listed({"verdict": "no_indicators_in_declared_checks"}))[0] == ["v-noind"]
    assert (await listed({"verdict": "malicious"}))[0] == ["v-malicious"]
    assert (await listed({"verdict": "suspicious"}))[0] == ["v-suspicious"]
    unknowns, response = await listed({"verdict": "unknown"})
    assert set(unknowns) == {"v-failed"}
    assert response.headers["x-total-count"] == "1"
    failed_unknown, _ = await listed({"verdict": "unknown", "status": "failed"})
    assert failed_unknown == ["v-failed"]

    expired, response = await listed({"expiry": "expired"})
    assert set(expired) == {"v-malicious", "v-failed"}
    assert response.headers["x-total-count"] == "2"
    soon, _ = await listed({"expiry": "soon"})
    assert soon == ["v-noind"]
    active, _ = await listed({"expiry": "active"})
    assert set(active) == {"v-static", "v-suspicious", "v-noind"}
    combined, _ = await listed({"expiry": "expired", "verdict": "malicious"})
    assert combined == ["v-malicious"]
    paged, response = await listed({"verdict": "indicators_observed", "limit": 1})
    assert paged == ["v-static"] and response.headers["x-total-count"] == "1"

    invalid_verdict = await client.get(
        "/api/v1/ops/analysis-jobs", params={"verdict": "weird"},
        headers=analyst_auth_headers,
    )
    assert invalid_verdict.status_code == 422
    invalid_expiry = await client.get(
        "/api/v1/ops/analysis-jobs", params={"expiry": "later"},
        headers=analyst_auth_headers,
    )
    assert invalid_expiry.status_code == 422

    monkeypatch.setattr(ops_module, "_MAX_VERDICT_FILTER_SCAN", 0)
    too_broad = await client.get(
        "/api/v1/ops/analysis-jobs", params={"verdict": "indicators_observed"},
        headers=analyst_auth_headers,
    )
    assert too_broad.status_code == 422
    assert "too broad" in too_broad.json()["detail"]


@pytest.mark.asyncio
async def test_list_analysis_jobs_rejects_invalid_filters(client, analyst_auth_headers, db_session):
    db_session.add(_job("analysis-alpha", "Invoice.pdf", SHA_A, "completed"))
    await db_session.commit()

    bad_status = await client.get(
        "/api/v1/ops/analysis-jobs", params={"status": "weird"},
        headers=analyst_auth_headers,
    )
    assert bad_status.status_code == 422

    long_query = await client.get(
        "/api/v1/ops/analysis-jobs", params={"q": "x" * 129},
        headers=analyst_auth_headers,
    )
    assert long_query.status_code == 422
