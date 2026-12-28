"""A failed analysis-job commit must not leave an untracked stored object."""
import io
from types import SimpleNamespace

import pytest
from fastapi import UploadFile
from starlette.datastructures import FormData
from starlette.requests import Request

from app.api.v1.endpoints import ops
from app.core.config import settings


class _FormRequest(Request):
    def __init__(self, scope, form_data):
        super().__init__(scope)
        self._form_data = form_data

    async def form(self, **kwargs):
        return self._form_data


@pytest.mark.asyncio
async def test_analysis_upload_cleans_object_when_db_commit_fails(monkeypatch):
    stored_path = "s3://kraken-samples/analysis-x/" + "a" * 64
    deleted = []
    rollback = {"called": False}

    class FailingDB:
        def add(self, obj):
            return None

        async def commit(self):
            raise RuntimeError("db commit failed")

        async def rollback(self):
            rollback["called"] = True

        async def refresh(self, obj):
            return None

    async def fake_store_upload(file, job_id):
        return stored_path, "a" * 64, 4

    async def fake_record_audit(*args, **kwargs):
        return None

    async def fake_delete(path):
        deleted.append(path)
        return True

    monkeypatch.setattr(settings, "FILE_ANALYSIS_ENABLED", True)
    monkeypatch.setattr(ops, "store_upload", fake_store_upload)
    monkeypatch.setattr(ops, "record_audit", fake_record_audit)
    monkeypatch.setattr(ops, "delete_stored_sample", fake_delete)

    upload = UploadFile(filename="x.bin", file=io.BytesIO(b"test"))
    admin = SimpleNamespace(username="admin", role="admin")
    request = _FormRequest({
        "type": "http",
        "method": "POST",
        "path": "/api/v1/ops/analysis-jobs",
        "headers": [],
        "query_string": b"",
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
        "scheme": "http",
        "root_path": "",
    }, FormData({"file": upload, "engines": None}))
    with pytest.raises(RuntimeError, match="db commit failed"):
        await ops.create_analysis_job(
            request=request, db=FailingDB(), admin=admin
        )

    assert rollback["called"] is True
    assert deleted == [stored_path]


@pytest.mark.asyncio
async def test_delete_analysis_job_keeps_evidence_when_storage_delete_unverified(
    client, admin_auth_headers, db_session, tmp_path, monkeypatch
):
    from sqlalchemy import delete, select

    from app.models.models import AnalysisJob, AuditLog

    job_id = "analysis-delete-unverified"
    sample = tmp_path / "keep.bin"
    sample.write_bytes(b"keep")
    db_session.add(AnalysisJob(
        job_id=job_id,
        sha256="c" * 64,
        filename="keep.bin",
        size=4,
        storage_path=str(sample),
        status="completed",
        report={"ok": True},
    ))
    await db_session.commit()

    async def fake_delete(path):
        return False

    monkeypatch.setattr(ops, "delete_stored_sample", fake_delete)
    try:
        response = await client.delete(
            f"/api/v1/ops/analysis-jobs/{job_id}", headers=admin_auth_headers
        )
        assert response.status_code == 500
        row = (await db_session.execute(
            select(AnalysisJob).where(AnalysisJob.job_id == job_id)
        )).scalars().first()
        assert row.status == "completed"
        assert row.storage_path == str(sample)
        assert row.report == {"ok": True}
        assert sample.exists()
        audits = (await db_session.execute(
            select(AuditLog).where(
                AuditLog.action == "analysis_job.delete",
                AuditLog.target_id == job_id,
            )
        )).scalars().all()
        assert audits == []
    finally:
        await db_session.execute(delete(AnalysisJob).where(AnalysisJob.job_id == job_id))
        await db_session.commit()
