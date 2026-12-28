"""Regression tests: upload-* temp files are removed on every outcome."""
import asyncio
import io

import pytest
from starlette.datastructures import UploadFile

from app.core.config import settings
from app.services import object_store
from app.services.file_analysis import store_upload
from app.services.object_store import ObjectStoreError


def _upload(payload=b"data", filename="sample.bin"):
    return UploadFile(filename=filename, file=io.BytesIO(payload))


class _FailingStore:
    def __init__(self, exc):
        self.exc = exc

    async def put_file(self, source, key):
        raise self.exc


@pytest.mark.asyncio
async def test_upload_cancellation_cleans_local_temp_file(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))

    class CancellingUpload:
        def __init__(self):
            self.calls = 0

        async def read(self, size=-1):
            self.calls += 1
            if self.calls == 1:
                return b"partial"
            raise asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        await store_upload(CancellingUpload(), "job-cancel")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_upload_over_limit_cleans_local_temp_file(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_BYTES", 10)
    with pytest.raises(ValueError, match="FILE_ANALYSIS_MAX_BYTES"):
        await store_upload(_upload(b"x" * 11), "job-over")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("exc_cls", [ObjectStoreError, asyncio.CancelledError])
async def test_upload_store_failure_or_cancellation_cleans_temp_file(
    tmp_path, monkeypatch, exc_cls
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    failing = _FailingStore(exc_cls("storage down"))
    monkeypatch.setattr(object_store, "get_object_store", lambda: failing)
    with pytest.raises(exc_cls):
        await store_upload(_upload(), "job-store-fail")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_upload_success_leaves_only_the_stored_object(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    ref, sha, size = await store_upload(_upload(b"hello"), "analysis-0123456789ab")
    assert size == 5
    assert len(sha) == 64
    files = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert files == [tmp_path / "analysis-0123456789ab" / sha]
    assert ref == str(files[0])
    assert not any(path.name.startswith("upload-") for path in tmp_path.rglob("*"))
