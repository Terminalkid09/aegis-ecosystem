"""A failed analysis-job commit must not leave an untracked stored object."""
import io
from types import SimpleNamespace

import pytest
from fastapi import UploadFile
from starlette.requests import Request

from app.api.v1.endpoints import ops
from app.core.config import settings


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
    request = Request({
        "type": "http",
        "method": "POST",
        "path": "/api/v1/ops/analysis-jobs",
        "headers": [],
        "query_string": b"",
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
        "scheme": "http",
        "root_path": "",
    })
    with pytest.raises(RuntimeError, match="db commit failed"):
        await ops.create_analysis_job(
            request=request, file=upload, engines=None, db=FailingDB(), admin=admin
        )

    assert rollback["called"] is True
    assert deleted == [stored_path]
