"""Regression test: upload cancellation must remove the local temp file."""
import asyncio

import pytest

from app.core.config import settings
from app.services.file_analysis import store_upload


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
