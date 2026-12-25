"""Regression test: a stale analysis worker must not overwrite an admin delete."""
import asyncio
import threading
import time

import pytest
from sqlalchemy import delete, select

from app.core.config import settings
from app.models.models import AnalysisJob, AuditLog
from app.services import file_analysis
from app.services.file_analysis import run_analysis_job


class FakeLease:
    def __init__(self):
        self.keys = set()

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.keys:
            return None
        self.keys.add(key)
        return True

    async def delete(self, key):
        self.keys.discard(key)
        return 1


@pytest.mark.asyncio
async def test_delete_during_running_analysis_is_not_overwritten(
    client, admin_auth_headers, db_session, test_session_factory, tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    job_id = "analysis-race-delete"
    sample = tmp_path / "race.bin"
    sample.write_bytes(b"race sample bytes")
    db_session.add(AnalysisJob(
        job_id=job_id,
        sha256="a" * 64,
        filename="race.bin",
        size=sample.stat().st_size,
        storage_path=str(sample),
        status="queued",
        report={},
    ))
    await db_session.commit()

    original = file_analysis.analyze_sample
    started = threading.Event()
    release = threading.Event()

    def blocking_analyze(path, filename):
        report = original(path, filename)
        started.set()
        release.wait(3.0)
        return report

    monkeypatch.setattr(file_analysis, "analyze_sample", blocking_analyze)
    task = asyncio.create_task(run_analysis_job(job_id, test_session_factory, FakeLease()))
    try:
        deadline = time.monotonic() + 3.0
        while not started.is_set() and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        assert started.is_set(), "analysis did not start"

        async with test_session_factory() as db:
            row = (await db.execute(
                select(AnalysisJob).where(AnalysisJob.job_id == job_id)
            )).scalars().first()
            assert row.status == "running"

        response = await client.delete(
            f"/api/v1/ops/analysis-jobs/{job_id}", headers=admin_auth_headers
        )
        assert response.status_code == 200, response.text
        assert not sample.exists()

        release.set()
        assert await asyncio.wait_for(task, timeout=5) is True
        async with test_session_factory() as db:
            row = (await db.execute(
                select(AnalysisJob).where(AnalysisJob.job_id == job_id)
            )).scalars().first()
            assert row.status == "deleted"
            assert row.report == {"deleted": True}
            assert row.storage_path is None
        audits = (await db_session.execute(
            select(AuditLog).where(
                AuditLog.action == "analysis_job.delete",
                AuditLog.target_id == job_id,
            )
        )).scalars().all()
        assert len(audits) == 1
    finally:
        release.set()
        if not task.done():
            await asyncio.gather(task, return_exceptions=True)
        await db_session.execute(delete(AnalysisJob).where(AnalysisJob.job_id == job_id))
        await db_session.execute(
            delete(AuditLog).where(
                AuditLog.action == "analysis_job.delete",
                AuditLog.target_id == job_id,
            )
        )
        await db_session.commit()
