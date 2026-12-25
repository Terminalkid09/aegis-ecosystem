"""Regression test: analysis jobs are bounded by FILE_ANALYSIS_MAX_CONCURRENT."""
import asyncio
import threading
import time

import pytest
from sqlalchemy import delete, select

from app.core.config import settings
from app.models.models import AnalysisJob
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
async def test_analysis_concurrency_is_bounded(
    tmp_path, monkeypatch, test_session_factory, db_session
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_CONCURRENT", 2, raising=False)
    job_ids = [f"analysis-conc-{index}" for index in range(4)]
    for job_id in job_ids:
        sample = tmp_path / f"{job_id}.bin"
        sample.write_bytes(b"sample bytes")
        db_session.add(AnalysisJob(
            job_id=job_id,
            sha256="c" * 64,
            filename=sample.name,
            size=sample.stat().st_size,
            storage_path=str(sample),
            status="queued",
            report={},
        ))
    await db_session.commit()

    original = file_analysis.analyze_sample
    state = {"active": 0, "peak": 0}
    guard = threading.Lock()

    def slow_analyze(path, filename):
        with guard:
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
        try:
            time.sleep(0.15)
            return original(path, filename)
        finally:
            with guard:
                state["active"] -= 1

    monkeypatch.setattr(file_analysis, "analyze_sample", slow_analyze)
    lease = FakeLease()
    try:
        await asyncio.gather(*(
            run_analysis_job(job_id, test_session_factory, lease) for job_id in job_ids
        ))
        assert state["peak"] <= 2, state
        async with test_session_factory() as db:
            rows = (await db.execute(
                select(AnalysisJob).where(AnalysisJob.job_id.in_(job_ids))
            )).scalars().all()
            assert len(rows) == 4
            assert all(row.status == "completed" for row in rows)
    finally:
        await db_session.execute(
            delete(AnalysisJob).where(AnalysisJob.job_id.in_(job_ids))
        )
        await db_session.commit()
