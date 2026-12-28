"""Kraken-owned security regressions for storage path boundaries and RBAC."""
import os

import pytest

from app.core.config import settings
from app.services.object_store import LocalObjectStore, ObjectStoreError


@pytest.mark.asyncio
async def test_local_store_refuses_delete_outside_storage_root(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    outside = tmp_path.parent / f"{tmp_path.name}-outside.bin"
    outside.write_bytes(b"keep me")
    try:
        with pytest.raises(ObjectStoreError):
            await LocalObjectStore().delete(str(outside))
        assert outside.exists()
    finally:
        try:
            outside.unlink()
        except OSError:
            pass


@pytest.mark.asyncio
async def test_local_store_refuses_key_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    source = tmp_path / "upload-source"
    source.write_bytes(b"payload")
    with pytest.raises(ObjectStoreError):
        await LocalObjectStore().put_file(str(source), "../escape.bin")
    assert source.exists()


@pytest.mark.asyncio
async def test_local_store_cross_drive_ref_is_rejected_as_store_error(tmp_path, monkeypatch):
    if os.name != "nt":
        pytest.skip("cross-drive paths only exist on Windows")
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    drive = "Z:" if tmp_path.drive.upper() != "Z:" else "Y:"
    with pytest.raises(ObjectStoreError):
        await LocalObjectStore().delete(f"{drive}\\outside.bin")


@pytest.mark.asyncio
async def test_analyst_cannot_upload_or_delete_analysis_jobs(
    client, analyst_auth_headers, db_session, tmp_path, monkeypatch
):
    from sqlalchemy import delete

    from app.models.models import AnalysisJob

    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    upload = await client.post(
        "/api/v1/ops/analysis-jobs",
        files={"file": ("denied.txt", b"x", "text/plain")},
        headers=analyst_auth_headers,
    )
    assert upload.status_code == 403
    assert list(tmp_path.iterdir()) == []

    job = AnalysisJob(
        job_id="analysis-rbac-delete",
        sha256="b" * 64,
        filename="denied.txt",
        size=1,
        storage_path=str(tmp_path / "not-there"),
        status="queued",
        report={},
    )
    db_session.add(job)
    await db_session.commit()
    try:
        denied = await client.delete(
            "/api/v1/ops/analysis-jobs/analysis-rbac-delete",
            headers=analyst_auth_headers,
        )
        assert denied.status_code == 403
    finally:
        await db_session.execute(
            delete(AnalysisJob).where(AnalysisJob.job_id == "analysis-rbac-delete")
        )
        await db_session.commit()
