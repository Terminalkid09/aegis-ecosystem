"""Regression tests for analysis upload limits (body size, auth, rate limit)."""
from pathlib import Path

import pytest
from sqlalchemy import delete, select

from app.api.v1.endpoints import ops
from app.core.config import settings
from app.main import app
from app.models.models import AnalysisJob

NGINX = Path(__file__).resolve().parents[2] / "nginx" / "nginx.conf"


def _noop_job(*args, **kwargs):
    async def _done():
        return True
    return _done()


async def _raw_post(path, headers, body=b""):
    """Send one ASGI POST and count how often the app reads the request body."""
    raw_headers = [(b"content-type", b"multipart/form-data; boundary=----test")]
    names = set()
    for name, value in headers.items():
        lower = name.lower()
        names.add(lower)
        raw_headers.append((lower.encode(), str(value).encode()))
    if "content-length" not in names and "transfer-encoding" not in names:
        raw_headers.append((b"content-length", str(len(body)).encode()))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": raw_headers,
        "client": ("127.0.0.1", 51000),
        "server": ("testserver", 80),
    }
    state = {"receive_calls": 0, "status": None, "body": b""}
    sent = {"done": False}

    async def receive():
        state["receive_calls"] += 1
        if not sent["done"]:
            sent["done"] = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        if message["type"] == "http.response.start":
            state["status"] = message["status"]
        elif message["type"] == "http.response.body":
            state["body"] += message.get("body", b"")

    await app(scope, receive, send)
    return state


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
async def test_analysis_upload_accepts_exact_64_mib_with_default_limit(
    client, admin_auth_headers, db_session, tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "MAX_BODY_SIZE", 65_536)
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_BYTES", 64 * 1024 * 1024)
    monkeypatch.setattr(ops, "run_analysis_job", _noop_job)

    payload = b"\x00" * (64 * 1024 * 1024)
    response = await client.post(
        "/api/v1/ops/analysis-jobs",
        files={"file": ("max.bin", payload, "application/octet-stream")},
        headers=admin_auth_headers,
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["size"] == len(payload)
    assert len(body["sha256"]) == 64
    try:
        stored = [path for path in tmp_path.rglob("*") if path.is_file()]
        assert len(stored) == 1
        assert stored[0].stat().st_size == len(payload)
        assert not any(path.name.startswith("upload-") for path in tmp_path.rglob("*"))
    finally:
        await db_session.execute(
            delete(AnalysisJob).where(AnalysisJob.job_id == body["job_id"])
        )
        await db_session.commit()


@pytest.mark.asyncio
async def test_analysis_upload_rejects_content_above_upload_allowance(
    client, admin_auth_headers, tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "MAX_BODY_SIZE", 1024)
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_BYTES", 1024)
    response = await client.post(
        "/api/v1/ops/analysis-jobs",
        files={"file": ("too-large.bin", b"B" * 4096, "application/octet-stream")},
        headers=admin_auth_headers,
    )
    assert response.status_code == 413, response.text
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_analysis_upload_file_over_limit_cleans_temp_and_leaves_no_job(
    client, admin_auth_headers, db_session, tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "MAX_BODY_SIZE", 65_536)
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_BYTES", 1024)
    response = await client.post(
        "/api/v1/ops/analysis-jobs",
        files={"file": ("over-limit.bin", b"B" * 2048, "application/octet-stream")},
        headers=admin_auth_headers,
    )
    assert response.status_code == 413, response.text
    assert list(tmp_path.iterdir()) == []
    rows = (await db_session.execute(
        select(AnalysisJob).where(AnalysisJob.filename == "over-limit.bin")
    )).scalars().all()
    assert rows == []


@pytest.mark.asyncio
async def test_body_above_upload_allowance_rejected_before_parsing(
    client, admin_auth_headers, monkeypatch
):
    monkeypatch.setattr(settings, "MAX_BODY_SIZE", 65_536)
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_BYTES", 64 * 1024 * 1024)
    oversized = 64 * 1024 * 1024 + 65_536 + 1
    result = await _raw_post(
        "/api/v1/ops/analysis-jobs",
        {**admin_auth_headers, "Content-Length": str(oversized)},
        body=b"ignored",
    )
    assert result["status"] == 413, result
    assert result["receive_calls"] == 0


@pytest.mark.asyncio
async def test_malformed_content_length_is_rejected_without_reading_body():
    result = await _raw_post(
        "/api/v1/ops/analysis-jobs",
        {"Content-Length": "not-a-number"},
        body=b"ignored",
    )
    assert result["status"] == 400, result
    assert result["receive_calls"] == 0


@pytest.mark.asyncio
async def test_forbidden_upload_does_not_read_body_or_consume_rate_limit(
    client, admin_auth_headers, viewer_auth_headers, db_session, tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "MAX_BODY_SIZE", 65_536)
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_BYTES", 64 * 1024 * 1024)
    monkeypatch.setattr(ops, "run_analysis_job", _noop_job)

    headers = {**viewer_auth_headers, "Content-Length": "1000000"}
    for _ in range(61):
        result = await _raw_post("/api/v1/ops/analysis-jobs", headers)
        assert result["status"] == 403, result
        assert result["receive_calls"] == 0
    assert list(tmp_path.iterdir()) == []

    created = []
    try:
        response = await client.post(
            "/api/v1/ops/analysis-jobs",
            files={"file": ("allowed.txt", b"x", "text/plain")},
            headers=admin_auth_headers,
        )
        assert response.status_code == 202, response.text
        created.append(response.json()["job_id"])
    finally:
        if created:
            await db_session.execute(
                delete(AnalysisJob).where(AnalysisJob.job_id.in_(created))
            )
            await db_session.commit()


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
        for index in range(60):
            response = await client.post(
                "/api/v1/ops/analysis-jobs",
                files={"file": (f"r{index}.txt", b"x", "text/plain")},
                headers=admin_auth_headers,
            )
            statuses.append(response.status_code)
            if response.status_code == 202:
                created.append(response.json()["job_id"])
        assert statuses == [202] * 60, statuses
        blocked = await _raw_post(
            "/api/v1/ops/analysis-jobs",
            {**admin_auth_headers, "Content-Length": "1000000"},
        )
        assert blocked["status"] == 429, blocked
        assert blocked["receive_calls"] == 0
        assert len(created) == 60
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
    assert "proxy_request_buffering off;" in upload_block


def test_openapi_keeps_multipart_upload_contract():
    schema = app.openapi()
    operation = schema["paths"]["/api/v1/ops/analysis-jobs"]["post"]
    assert "multipart/form-data" in operation["requestBody"]["content"]
