"""Regression tests: analysis jobs are bounded by FILE_ANALYSIS_MAX_CONCURRENT."""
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


class FailingLease:
    async def set(self, key, value, ex=None, nx=False):
        raise ConnectionError("redis down")

    async def delete(self, key):
        return 1


async def _wait_until(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("timed out waiting for condition")


async def _add_jobs(db_session, tmp_path, job_ids):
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


async def _load_jobs(factory, job_ids):
    async with factory() as db:
        rows = (await db.execute(
            select(AnalysisJob).where(AnalysisJob.job_id.in_(job_ids))
        )).scalars().all()
        return {row.job_id: row for row in rows}


@pytest.mark.asyncio
async def test_analysis_concurrency_is_bounded(
    tmp_path, monkeypatch, test_session_factory, db_session
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_CONCURRENT", 2, raising=False)
    job_ids = [f"analysis-conc-{index}" for index in range(4)]
    await _add_jobs(db_session, tmp_path, job_ids)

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
        rows = await _load_jobs(test_session_factory, job_ids)
        assert len(rows) == 4
        assert all(row.status == "completed" for row in rows.values())
    finally:
        await db_session.execute(
            delete(AnalysisJob).where(AnalysisJob.job_id.in_(job_ids))
        )
        await db_session.commit()


@pytest.mark.asyncio
async def test_analysis_error_releases_slot_and_records_failure(
    tmp_path, monkeypatch, test_session_factory, db_session
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_CONCURRENT", 1, raising=False)
    job_ids = ["analysis-err-0", "analysis-err-1"]
    await _add_jobs(db_session, tmp_path, job_ids)

    original = file_analysis.analyze_sample
    state = {"active": 0, "peak": 0}
    guard = threading.Lock()

    def failing_analyze(path, filename):
        with guard:
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
        try:
            if filename == "analysis-err-0.bin":
                raise RuntimeError("boom")
            return original(path, filename)
        finally:
            with guard:
                state["active"] -= 1

    monkeypatch.setattr(file_analysis, "analyze_sample", failing_analyze)
    try:
        await asyncio.wait_for(
            asyncio.gather(*(
                run_analysis_job(job_id, test_session_factory, FakeLease())
                for job_id in job_ids
            )),
            timeout=5,
        )
        assert state["peak"] == 1
        rows = await _load_jobs(test_session_factory, job_ids)
        assert rows["analysis-err-0"].status == "failed"
        assert "boom" in (rows["analysis-err-0"].error or "")
        assert rows["analysis-err-1"].status == "completed"
    finally:
        await db_session.execute(
            delete(AnalysisJob).where(AnalysisJob.job_id.in_(job_ids))
        )
        await db_session.commit()


@pytest.mark.asyncio
async def test_timeout_keeps_thread_execution_bounded_and_releases_later(
    tmp_path, monkeypatch, test_session_factory, db_session
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_CONCURRENT", 2, raising=False)
    monkeypatch.setattr(settings, "FILE_ANALYSIS_TIMEOUT_S", 0.05)
    job_ids = ["analysis-to-0", "analysis-to-1", "analysis-to-2"]
    await _add_jobs(db_session, tmp_path, job_ids)

    original = file_analysis.analyze_sample
    release = threading.Event()
    state = {"active": 0, "peak": 0}
    guard = threading.Lock()

    def controlled_analyze(path, filename):
        with guard:
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
        try:
            if filename in ("analysis-to-0.bin", "analysis-to-1.bin"):
                release.wait(3.0)
                return {"filename": filename, "sha256": "d" * 64, "iocs": {}}
            return original(path, filename)
        finally:
            with guard:
                state["active"] -= 1

    monkeypatch.setattr(file_analysis, "analyze_sample", controlled_analyze)
    third_task = None
    try:
        await asyncio.wait_for(
            asyncio.gather(*(
                run_analysis_job(job_id, test_session_factory, FakeLease())
                for job_id in job_ids[:2]
            )),
            timeout=5,
        )
        await _wait_until(lambda: state["active"] == 2)
        rows = await _load_jobs(test_session_factory, job_ids[:2])
        assert all(row.status == "failed" for row in rows.values())
        assert all(row.error == "analysis timeout" for row in rows.values())

        monkeypatch.setattr(settings, "FILE_ANALYSIS_TIMEOUT_S", 2.0)
        third_task = asyncio.create_task(
            run_analysis_job(job_ids[2], test_session_factory, FakeLease())
        )
        await asyncio.sleep(0.1)
        assert not third_task.done(), "third job must wait for a freed worker"
        assert state["active"] == 2
        assert state["peak"] == 2

        release.set()
        assert await asyncio.wait_for(third_task, timeout=5) is True
        assert state["peak"] <= 2
        rows = await _load_jobs(test_session_factory, [job_ids[2]])
        assert rows[job_ids[2]].status == "completed"
    finally:
        release.set()
        if third_task is not None and not third_task.done():
            await asyncio.gather(third_task, return_exceptions=True)
        await db_session.execute(
            delete(AnalysisJob).where(AnalysisJob.job_id.in_(job_ids))
        )
        await db_session.commit()


@pytest.mark.asyncio
async def test_lease_error_releases_slot_for_next_worker(
    tmp_path, monkeypatch, test_session_factory, db_session
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_CONCURRENT", 1, raising=False)
    job_id = "analysis-lease-err"
    await _add_jobs(db_session, tmp_path, [job_id])
    try:
        assert await asyncio.wait_for(
            run_analysis_job(job_id, test_session_factory, FailingLease()), timeout=5
        ) is False
        rows = await _load_jobs(test_session_factory, [job_id])
        assert rows[job_id].status == "queued"

        assert await asyncio.wait_for(
            run_analysis_job(job_id, test_session_factory, FakeLease()), timeout=5
        ) is True
        rows = await _load_jobs(test_session_factory, [job_id])
        assert rows[job_id].status == "completed"
    finally:
        await db_session.execute(delete(AnalysisJob).where(AnalysisJob.job_id == job_id))
        await db_session.commit()
