"""Regression tests for analysis upload limits (body size, rate limit)."""
from pathlib import Path

import pytest
from sqlalchemy import delete

from app.api.v1.endpoints import ops
from app.core.config import settings
from app.models.models import AnalysisJob

NGINX = Path(__file__).resolve().parents[2] / "nginx" / "nginx.conf"


def _noop_job(*args, **kwargs):
    async def _done():
        return True
    return _done()


@pytest.mark.asyncio
async def test_analysis_upload_accepts_file_above_generic_body_limit(
    client, admin_auth_headers, db_session, tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "MAX_BODY_SIZE", 65_536)
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_BYTES", 256 * 1024)
    monkeypatch.setattr(ops, "run_analysis_job", _noop_job)

    payload = b"A" * 100_000
    response = await client.post(
        "/api/v1/ops/analysis-jobs",
        files={"file": ("large.cpp", payload, "text/x-c++src")},
        headers=admin_auth_headers,
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["size"] == len(payload)
    try:
        assert any(path.is_file() for path in tmp_path.rglob("*"))
    finally:
        await db_session.execute(
            delete(AnalysisJob).where(AnalysisJob.job_id == body["job_id"])
        )
        await db_session.commit()


@pytest.mark.asyncio
async def test_analysis_upload_rejects_content_above_upload_allowance(
    client, admin_auth_headers, monkeypatch
):
    monkeypatch.setattr(settings, "MAX_BODY_SIZE", 1024)
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_BYTES", 1024)
    response = await client.post(
        "/api/v1/ops/analysis-jobs",
        files={"file": ("too-large.bin", b"B" * 4096, "application/octet-stream")},
        headers=admin_auth_headers,
    )
    assert response.status_code == 413, response.text


@pytest.mark.asyncio
async def test_generic_json_body_limit_is_unchanged(client):
    response = await client.post(
        "/api/v1/events/ingest",
        content=b"x" * 70_000,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert "Request body too large" in response.text


@pytest.mark.asyncio
async def test_analysis_upload_is_rate_limited(
    client, admin_auth_headers, db_session, tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(ops, "run_analysis_job", _noop_job)

    created = []
    statuses = []
    try:
        for index in range(61):
            response = await client.post(
                "/api/v1/ops/analysis-jobs",
                files={"file": (f"r{index}.txt", b"x", "text/plain")},
                headers=admin_auth_headers,
            )
            statuses.append(response.status_code)
            if response.status_code == 202:
                created.append(response.json()["job_id"])
        assert statuses[:60] == [202] * 60, statuses
        assert statuses[60] == 429, statuses
    finally:
        if created:
            await db_session.execute(
                delete(AnalysisJob).where(AnalysisJob.job_id.in_(created))
            )
            await db_session.commit()


def test_nginx_allows_configured_analysis_upload_size():
    text = NGINX.read_text(encoding="utf-8")
    assert "client_max_body_size 64k;" in text
    assert "location = /api/v1/ops/analysis-jobs" in text
    upload_block = text.split("location = /api/v1/ops/analysis-jobs", 1)[1].split("}", 1)[0]
    assert "client_max_body_size 65m;" in upload_block
