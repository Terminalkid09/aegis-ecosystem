"""K2 retention: analysis jobs/objects, reports, partial uploads, quota, audit."""
import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import delete, select

from app.core import metrics as kraken_metrics
from app.core.config import settings
from app.models.models import AnalysisJob, AuditLog
from app.services import object_store, report_pro
from app.services.object_store import ObjectStoreError, S3ObjectStore
from app.services.retention import (
    enforce_analysis_retention,
    get_last_cycle,
    prune_partial_uploads,
    prune_reports,
    run_retention_cycle,
    storage_status,
)


def _job(job_id, created_at, *, size=10, storage_path=None, status="completed"):
    return AnalysisJob(
        job_id=job_id,
        sha256="a" * 64,
        filename=f"{job_id}.bin",
        size=size,
        storage_path=storage_path,
        status=status,
        report={},
        created_at=created_at,
    )


async def _wipe(db):
    await db.execute(delete(AuditLog).where(AuditLog.action.like("retention.%")))
    await db.execute(delete(AnalysisJob).where(AnalysisJob.job_id.like("k2-%")))
    await db.commit()


@pytest.fixture(autouse=True)
async def _clean_k2_rows(db_session):
    await _wipe(db_session)
    yield
    await _wipe(db_session)


def _metric(name, labels=None):
    return kraken_metrics.registry.get_sample_value(name, labels) or 0.0


@pytest.mark.asyncio
async def test_analysis_age_threshold_and_idempotency(
    db_session, tmp_path, monkeypatch
):
    samples = tmp_path / "samples"
    samples.mkdir()
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(samples))
    monkeypatch.setattr(settings, "OBJECT_STORE_BACKEND", "local")
    now = datetime.now(timezone.utc)
    old_file = samples / "old.bin"
    fresh_file = samples / "fresh.bin"
    old_file.write_bytes(b"old-data")
    fresh_file.write_bytes(b"fresh-data")
    db_session.add_all([
        _job("k2-age-old", now - timedelta(days=91), size=8, storage_path=str(old_file)),
        _job("k2-age-fresh", now - timedelta(days=89), size=10, storage_path=str(fresh_file)),
        _job("k2-age-boundary", now - timedelta(days=90), size=1, storage_path=None, status="deleted"),
    ])
    await db_session.commit()

    report = await enforce_analysis_retention(
        db_session, retention_days=90, max_total_bytes=1024 * 1024, now=now
    )
    await db_session.commit()

    assert report["deleted_job_ids"] == ["k2-age-old"]
    assert report["deleted_objects"] == 1
    assert report["deleted_bytes"] == 8
    assert report["errors"] == []
    assert not old_file.exists()
    assert fresh_file.exists()
    remaining = set((await db_session.scalars(select(AnalysisJob.job_id))).all())
    assert "k2-age-old" not in remaining
    assert {"k2-age-fresh", "k2-age-boundary"} <= remaining
    audits = (
        await db_session.scalars(
            select(AuditLog).where(
                AuditLog.action == "retention.analysis_job.delete",
                AuditLog.target_id == "k2-age-old",
            )
        )
    ).all()
    assert len(audits) == 1
    assert audits[0].actor == "system"
    assert audits[0].detail["reason"] == "age"
    assert audits[0].detail["sha256"] == "a" * 64

    again = await enforce_analysis_retention(
        db_session, retention_days=90, max_total_bytes=1024 * 1024, now=now
    )
    await db_session.commit()
    assert again["deleted_job_ids"] == []
    assert again["deleted_objects"] == 0
    assert again["errors"] == []


@pytest.mark.asyncio
async def test_analysis_quota_boundary_and_running_protection(
    db_session, tmp_path, monkeypatch
):
    samples = tmp_path / "samples"
    samples.mkdir()
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(samples))
    monkeypatch.setattr(settings, "OBJECT_STORE_BACKEND", "local")
    now = datetime.now(timezone.utc)
    paths = {}
    for name, size in (
        ("k2-q-oldest", 100), ("k2-q-newest", 100),
        ("k2-q-running", 100), ("k2-q-stale-running", 50),
    ):
        p = samples / f"{name}.bin"
        p.write_bytes(b"x" * size)
        paths[name] = p
    db_session.add_all([
        _job("k2-q-oldest", now - timedelta(days=10), size=100, storage_path=str(paths["k2-q-oldest"])),
        _job("k2-q-stale-running", now - timedelta(days=5), size=50, storage_path=str(paths["k2-q-stale-running"]), status="running"),
        _job("k2-q-newest", now - timedelta(days=2), size=100, storage_path=str(paths["k2-q-newest"])),
        _job("k2-q-running", now - timedelta(days=1), size=100, storage_path=str(paths["k2-q-running"]), status="running"),
    ])
    await db_session.commit()

    # Usage == quota: no deletion.
    exact = await enforce_analysis_retention(
        db_session, retention_days=90, max_total_bytes=350, now=now
    )
    await db_session.commit()
    assert exact["deleted_job_ids"] == []
    assert exact["quota"]["used_bytes"] == 350
    assert exact["quota"]["over_quota"] is False

    # Quota 300: delete oldest until <= 300.
    report = await enforce_analysis_retention(
        db_session, retention_days=90, max_total_bytes=300, now=now
    )
    await db_session.commit()
    assert report["deleted_job_ids"] == ["k2-q-oldest"]
    assert report["deleted_jobs_quota"] == ["k2-q-oldest"]
    assert report["quota"]["used_bytes"] == 250
    assert report["quota"]["over_quota"] is False
    assert not paths["k2-q-oldest"].exists()
    assert paths["k2-q-running"].exists()

    # Quota 150: the recent running job is skipped, the next oldest goes.
    report_mid = await enforce_analysis_retention(
        db_session, retention_days=90, max_total_bytes=150, now=now
    )
    await db_session.commit()
    assert report_mid["deleted_job_ids"] == ["k2-q-newest"]
    assert report_mid["protected_running"] == ["k2-q-stale-running"]
    assert report_mid["quota"]["used_bytes"] == 150
    assert report_mid["quota"]["over_quota"] is False
    assert paths["k2-q-running"].exists()
    assert paths["k2-q-stale-running"].exists()

    # Stale running job (older than retention) is archived by age.
    age = await enforce_analysis_retention(
        db_session, retention_days=2, max_total_bytes=1024 * 1024, now=now
    )
    await db_session.commit()
    assert age["deleted_jobs_age"] == ["k2-q-stale-running"]
    assert not paths["k2-q-stale-running"].exists()
    remaining = set((await db_session.scalars(select(AnalysisJob.job_id))).all())
    assert "k2-q-running" in remaining


@pytest.mark.asyncio
async def test_missing_sample_is_deleted_idempotently(
    db_session, tmp_path, monkeypatch
):
    samples = tmp_path / "samples"
    samples.mkdir()
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(samples))
    monkeypatch.setattr(settings, "OBJECT_STORE_BACKEND", "local")
    now = datetime.now(timezone.utc)
    missing = samples / "k2-missing.bin"  # referenced, never written
    db_session.add(_job("k2-missing", now - timedelta(days=120), size=5, storage_path=str(missing)))
    await db_session.commit()

    report = await enforce_analysis_retention(
        db_session, retention_days=90, max_total_bytes=1024, now=now
    )
    await db_session.commit()
    assert report["deleted_job_ids"] == ["k2-missing"]
    assert report["errors"] == []


@pytest.mark.asyncio
async def test_storage_failures_keep_job_and_are_visible(
    db_session, tmp_path, monkeypatch
):
    samples = tmp_path / "samples"
    samples.mkdir()
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(samples))
    monkeypatch.setattr(settings, "OBJECT_STORE_BACKEND", "local")
    now = datetime.now(timezone.utc)
    sample = samples / "k2-err.bin"
    sample.write_bytes(b"payload")
    db_session.add(_job("k2-err", now - timedelta(days=120), size=7, storage_path=str(sample)))
    await db_session.commit()

    errors_before = _metric(
        "kraken_retention_errors_total", {"area": "file_analysis", "reason": "storage_delete_unverified"}
    )
    exc_before = _metric(
        "kraken_retention_errors_total", {"area": "file_analysis", "reason": "storage_error"}
    )
    use_before = _metric(
        "kraken_retention_errors_total", {"area": "file_analysis", "reason": "usage_unavailable"}
    )

    async def _delete_none(ref):
        return False

    async def _delete_boom(ref):
        raise ObjectStoreError("s3 down")

    async def _usage_boom():
        raise ObjectStoreError("s3 down")

    monkeypatch.setattr(object_store, "delete_stored_sample", _delete_none)
    report = await enforce_analysis_retention(
        db_session, retention_days=90, max_total_bytes=1024, now=now
    )
    await db_session.commit()
    assert report["deleted_job_ids"] == []
    assert [e["reason"] for e in report["errors"]] == ["storage_delete_unverified"]
    still_there = (
        await db_session.scalars(select(AnalysisJob.job_id).where(AnalysisJob.job_id == "k2-err"))
    ).all()
    assert still_there == ["k2-err"]
    assert sample.exists()
    audit_err = (
        await db_session.scalars(
            select(AuditLog).where(
                AuditLog.action == "retention.error", AuditLog.target_id == "k2-err"
            )
        )
    ).all()
    assert len(audit_err) == 1
    assert audit_err[0].outcome == "error"
    assert _metric(
        "kraken_retention_errors_total", {"area": "file_analysis", "reason": "storage_delete_unverified"}
    ) == errors_before + 1

    monkeypatch.setattr(object_store, "delete_stored_sample", _delete_boom)
    monkeypatch.setattr(object_store, "usage_bytes", _usage_boom)
    report = await enforce_analysis_retention(
        db_session, retention_days=90, max_total_bytes=1024, now=now
    )
    await db_session.commit()
    reasons = [e["reason"] for e in report["errors"]]
    assert "storage_error: ObjectStoreError" in reasons
    assert any(r.startswith("usage_unavailable") for r in reasons)
    assert report["quota"]["used_bytes"] is None
    assert report["quota"]["over_quota"] is False
    assert _metric(
        "kraken_retention_errors_total", {"area": "file_analysis", "reason": "storage_error"}
    ) == exc_before + 1
    assert _metric(
        "kraken_retention_errors_total", {"area": "file_analysis", "reason": "usage_unavailable"}
    ) == use_before + 1

    # Recovery: storage works again, next cycle removes the job.
    monkeypatch.undo()
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(samples))
    monkeypatch.setattr(settings, "OBJECT_STORE_BACKEND", "local")
    report = await enforce_analysis_retention(
        db_session, retention_days=90, max_total_bytes=1024, now=now
    )
    await db_session.commit()
    assert report["deleted_job_ids"] == ["k2-err"]
    assert not sample.exists()


def test_prune_reports_age_orphans_and_corrupt_index(tmp_path):
    now = time.time()
    old_created = (datetime.now(timezone.utc) - timedelta(days=100)).isoformat()
    fresh_created = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
    entries = [
        {"id": "r-old", "created_at": old_created},
        {"id": "r-fresh", "created_at": fresh_created},
        {"id": "../escape", "created_at": old_created},
    ]
    (tmp_path / "index.json").write_text(json.dumps(entries), encoding="utf-8")
    (tmp_path / "r-old.json").write_text("{}", encoding="utf-8")
    (tmp_path / "r-fresh.json").write_text("{}", encoding="utf-8")
    orphan_old = tmp_path / "orphan-old.json"
    orphan_new = tmp_path / "orphan-new.json"
    orphan_old.write_text("{}", encoding="utf-8")
    orphan_new.write_text("{}", encoding="utf-8")
    os.utime(orphan_old, (now - 100 * 86400, now - 100 * 86400))
    os.utime(orphan_new, (now - 86400, now - 86400))

    result = prune_reports(str(tmp_path), 90, now=now)

    deleted = {item["id"]: item["reason"] for item in result["deleted"]}
    assert deleted == {"r-old": "retention", "orphan-old": "orphan"}
    assert not (tmp_path / "r-old.json").exists()
    assert not orphan_old.exists()
    assert (tmp_path / "r-fresh.json").exists()
    assert orphan_new.exists()
    assert any(e["reason"] == "invalid_report_id" for e in result["errors"])
    index = json.loads((tmp_path / "index.json").read_text(encoding="utf-8"))
    assert [e["id"] for e in index] == ["r-fresh", "../escape"]

    # Corrupt index: reported, nothing deleted.
    (tmp_path / "index.json").write_text("{not json", encoding="utf-8")
    before = sorted(p.name for p in tmp_path.glob("*.json"))
    corrupt = prune_reports(str(tmp_path), 1, now=now)
    assert corrupt["deleted"] == []
    assert corrupt["errors"][0]["reason"] == "index_unreadable"
    assert sorted(p.name for p in tmp_path.glob("*.json")) == before

    # Missing directory is safe.
    assert prune_reports(str(tmp_path / "nope"), 90, now=now) == {
        "deleted": [], "errors": [], "kept": 0
    }


def test_prune_partial_uploads_threshold(tmp_path):
    now = time.time()
    stale = tmp_path / "upload-stale"
    fresh = tmp_path / "upload-fresh"
    sample = tmp_path / "sample.bin"
    for p in (stale, fresh, sample):
        p.write_bytes(b"1234")
    os.utime(stale, (now - 25 * 3600, now - 25 * 3600))
    os.utime(fresh, (now - 3600, now - 3600))
    os.utime(sample, (now - 100 * 86400, now - 100 * 86400))

    result = prune_partial_uploads(str(tmp_path), 24, now=now)

    assert [item["name"] for item in result["deleted"]] == ["upload-stale"]
    assert result["errors"] == []
    assert not stale.exists()
    assert fresh.exists()
    assert sample.exists()
    assert prune_partial_uploads(str(tmp_path / "missing"), 24, now=now) == {
        "deleted": [], "errors": []
    }


class _FakeS3Client:
    def __init__(self, pages=None, delete_error=None, head_error=None):
        self.pages = pages or []
        self.calls = []
        self.delete_error = delete_error
        self.head_error = head_error

    def list_objects_v2(self, **kwargs):
        self.calls.append(("list", kwargs))
        idx = int(kwargs.get("ContinuationToken") or 0)
        return self.pages[idx]

    def delete_object(self, **kwargs):
        self.calls.append(("delete", kwargs))
        if self.delete_error:
            raise self.delete_error

    def head_object(self, **kwargs):
        self.calls.append(("head", kwargs))
        if self.head_error:
            raise self.head_error


def _fake_store(client, prefix="kraken-samples", bucket="k2-bucket"):
    store = S3ObjectStore.__new__(S3ObjectStore)
    store.bucket = bucket
    store.prefix = prefix
    store.client = client
    return store


def _client_error(code):
    exc = RuntimeError(code)
    exc.response = {"Error": {"Code": code}}
    return exc


@pytest.mark.asyncio
async def test_s3_usage_is_paginated_and_prefixed():
    client = _FakeS3Client(pages=[
        {"Contents": [{"Size": 100}, {"Size": 200}], "IsTruncated": True, "NextContinuationToken": "1"},
        {"Contents": [{"Size": 50}], "IsTruncated": False},
    ])
    store = _fake_store(client)
    assert await store.usage_bytes() == 350
    assert client.calls[0] == ("list", {"Bucket": "k2-bucket", "Prefix": "kraken-samples/"})
    assert client.calls[1][1]["ContinuationToken"] == "1"

    broken = _FakeS3Client(pages=[])
    broken.list_objects_v2 = lambda **kwargs: (_ for _ in ()).throw(RuntimeError("denied"))
    with pytest.raises(ObjectStoreError):
        await _fake_store(broken).usage_bytes()


@pytest.mark.asyncio
async def test_s3_delete_contract_and_job_with_s3_ref(
    db_session, tmp_path, monkeypatch
):
    store_ok = _fake_store(_FakeS3Client(head_error=_client_error("NoSuchKey")))
    assert await store_ok.delete("s3://k2-bucket/kraken-samples/job/sha") is True

    store_still = _fake_store(_FakeS3Client())
    assert await store_still.delete("s3://k2-bucket/kraken-samples/job/sha") is False

    store_denied = _fake_store(_FakeS3Client(delete_error=_client_error("AccessDenied")))
    assert await store_denied.delete("s3://k2-bucket/kraken-samples/job/sha") is False

    with pytest.raises(ObjectStoreError):
        await store_ok.delete("s3://other-bucket/kraken-samples/job/sha")

    # Job row with an S3 ref: delete verified through the S3 store object.
    usage = {"bytes": 50}
    store_job = _fake_store(_FakeS3Client(head_error=_client_error("404")))

    async def _usage():
        return usage["bytes"]

    store_job.usage_bytes = _usage
    monkeypatch.setattr(object_store, "get_object_store", lambda: store_job)
    now = datetime.now(timezone.utc)
    db_session.add(_job(
        "k2-s3", now - timedelta(days=120), size=50,
        storage_path="s3://k2-bucket/kraken-samples/k2-s3/aaaa",
    ))
    await db_session.commit()

    report = await enforce_analysis_retention(
        db_session, retention_days=90, max_total_bytes=1024, now=now
    )
    await db_session.commit()
    assert report["deleted_job_ids"] == ["k2-s3"]
    assert report["deleted_objects"] == 1
    assert usage["bytes"] == 50  # fake store not changed by retention logic

    # S3 head still exists after delete -> not verified -> job kept.
    usage["bytes"] = 60
    monkeypatch.setattr(object_store, "get_object_store", lambda: _fake_store(_FakeS3Client()))
    db_session.add(_job(
        "k2-s3-stuck", now - timedelta(days=120), size=60,
        storage_path="s3://k2-bucket/kraken-samples/k2-s3-stuck/bbbb",
    ))
    await db_session.commit()
    report = await enforce_analysis_retention(
        db_session, retention_days=90, max_total_bytes=1024, now=now
    )
    await db_session.commit()
    assert report["deleted_job_ids"] == []
    assert any(e["reason"] == "storage_delete_unverified" for e in report["errors"])


@pytest.mark.asyncio
async def test_full_cycle_audit_metrics_and_storage_status(
    db_session, test_session_factory, tmp_path, monkeypatch
):
    samples = tmp_path / "samples"
    samples.mkdir()
    malware = tmp_path / "malware"
    malware.mkdir()
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(samples))
    monkeypatch.setattr(settings, "MALWARE_DIR", str(malware))
    monkeypatch.setattr(settings, "OBJECT_STORE_BACKEND", "local")
    monkeypatch.setattr(settings, "RETENTION_INTERVAL_S", 3600)
    monkeypatch.setattr(report_pro, "REPORTS_DIR", reports)

    # Shared test DB: start from a clean analysis_jobs table so counts and
    # next_expiry reflect only the jobs created by this test.
    await db_session.execute(delete(AnalysisJob))
    await db_session.commit()
    now = datetime.now(timezone.utc)
    old_sample = samples / "k2-cycle-job" / "sha.bin"
    old_sample.parent.mkdir(parents=True)
    old_sample.write_bytes(b"old-sample")
    db_session.add(_job(
        "k2-cycle-job", now - timedelta(days=120), size=10, storage_path=str(old_sample)
    ))
    # Fresh job so file_analysis.next_expiry is future and stays after cycle.
    fresh = samples / "k2-cycle-fresh.bin"
    fresh.write_bytes(b"fresh")
    db_session.add(_job("k2-cycle-fresh", now - timedelta(days=1), size=5, storage_path=str(fresh)))
    await db_session.commit()

    stale_upload = samples / "upload-stale-k2"
    stale_upload.write_bytes(b"partial")
    old_ts = now.timestamp() - 48 * 3600
    os.utime(stale_upload, (old_ts, old_ts))
    stale_upload_fresh = samples / "upload-fresh-k2"
    stale_upload_fresh.write_bytes(b"partial")

    malware_old = malware / "k2-old.bin"
    malware_old.write_bytes(b"malware")
    os.utime(malware_old, (now.timestamp() - 40 * 86400, now.timestamp() - 40 * 86400))

    old_report = {"id": "k2-report-old", "created_at": (now - timedelta(days=120)).isoformat()}
    fresh_report = {"id": "k2-report-fresh", "created_at": (now - timedelta(days=2)).isoformat()}
    (reports / "index.json").write_text(json.dumps([old_report, fresh_report]), encoding="utf-8")
    (reports / "k2-report-old.json").write_text("{}", encoding="utf-8")
    (reports / "k2-report-fresh.json").write_text("{}", encoding="utf-8")

    del_before = _metric(
        "kraken_retention_deleted_total", {"area": "file_analysis", "reason": "age"}
    )

    report = await run_retention_cycle(now=now, session_factory=test_session_factory)

    assert report["analysis"]["deleted_job_ids"] == ["k2-cycle-job"]
    assert report["reports"]["deleted"][0]["id"] == "k2-report-old"
    assert [i["name"] for i in report["partial_uploads"]["deleted"]] == ["upload-stale-k2"]
    assert [i["path"] for i in report["malware_files"]] == [str(malware_old)]
    assert report["errors"] == []
    assert get_last_cycle() is report
    assert _metric(
        "kraken_retention_deleted_total", {"area": "file_analysis", "reason": "age"}
    ) == del_before + 1
    assert _metric(
        "kraken_retention_deleted_total", {"area": "reports", "reason": "retention"}
    ) >= 1
    assert _metric(
        "kraken_retention_deleted_total", {"area": "partial_uploads", "reason": "retention"}
    ) >= 1
    assert _metric(
        "kraken_retention_deleted_total", {"area": "malware", "reason": "retention"}
    ) >= 1
    assert _metric("kraken_retention_last_run_timestamp_seconds") > 0
    assert _metric("kraken_samples_storage_bytes", {"area": "file_analysis"}) >= 5

    actions = set(
        (await db_session.scalars(
            select(AuditLog.action).where(AuditLog.action.like("retention.%"))
        )).all()
    )
    assert {
        "retention.analysis_job.delete",
        "retention.malware.delete",
        "retention.partial_upload.delete",
        "retention.report.delete",
    } <= actions

    status = await storage_status(db_session, now=now)
    assert status["policy"]["file_analysis_retention_days"] == 90
    assert status["policy"]["report_retention_days"] == 90
    assert status["policy"]["file_analysis_upload_stale_hours"] == 24
    assert status["file_analysis"]["backend"] == "local"
    # Fresh sample (5 bytes) plus the fresh partial upload (7 bytes).
    assert status["file_analysis"]["used_bytes"] == 12
    assert status["file_analysis"]["quota_bytes"] == settings.FILE_ANALYSIS_MAX_TOTAL_BYTES
    assert status["file_analysis"]["jobs"] == 1
    assert status["file_analysis"]["next_expiry"] == (
        now - timedelta(days=1) + timedelta(days=settings.FILE_ANALYSIS_RETENTION_DAYS)
    ).isoformat()
    assert status["reports"]["count"] == 1
    assert status["reports"]["next_expiry"] == (
        now - timedelta(days=2) + timedelta(days=settings.REPORT_RETENTION_DAYS)
    ).isoformat()
    assert status["last_cycle"] is report


@pytest.mark.asyncio
async def test_storage_endpoint_auth_and_fields(client, viewer_auth_headers, monkeypatch, tmp_path):
    monkeypatch.setattr(report_pro, "REPORTS_DIR", tmp_path)
    unauth = await client.get("/api/v1/ops/storage")
    assert unauth.status_code == 401
    bad = await client.get("/api/v1/ops/storage", headers={"Authorization": "Bearer bad"})
    assert bad.status_code == 401
    resp = await client.get("/api/v1/ops/storage", headers=viewer_auth_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert set(body) >= {"checked_at", "policy", "malware", "file_analysis", "reports", "last_cycle"}
    assert body["policy"]["file_analysis_retention_days"] == settings.FILE_ANALYSIS_RETENTION_DAYS
    assert body["policy"]["report_retention_days"] == settings.REPORT_RETENTION_DAYS
    assert body["file_analysis"]["backend"] in {"local", "s3"}
    assert body["malware"]["over_quota"] is False


def test_job_out_includes_expires_at():
    from app.api.v1.endpoints.ops import _job_out

    created = datetime(2026, 1, 1, tzinfo=timezone.utc)
    out = _job_out(_job("k2-out", created))
    assert out["created_at"] == created.isoformat()
    assert out["expires_at"] == (
        created + timedelta(days=settings.FILE_ANALYSIS_RETENTION_DAYS)
    ).isoformat()
    naive = _job_out(_job("k2-out-naive", datetime(2026, 1, 1)))
    assert naive["expires_at"] == (
        datetime(2026, 1, 1, tzinfo=timezone.utc)
        + timedelta(days=settings.FILE_ANALYSIS_RETENTION_DAYS)
    ).isoformat()


def test_list_reports_backfills_expires_at(tmp_path, monkeypatch):
    monkeypatch.setattr(report_pro, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(report_pro, "REPORT_INDEX_FILE", tmp_path / "index.json")
    created = "2026-01-01T00:00:00+00:00"
    entries = ["not-a-dict", {"id": "k2-legacy", "created_at": created}]
    (tmp_path / "index.json").write_text(json.dumps(entries), encoding="utf-8")
    reports = report_pro.report_pro_service.list_reports()
    assert len(reports) == 1
    assert reports[0]["expires_at"] == (
        datetime(2026, 1, 1, tzinfo=timezone.utc)
        + timedelta(days=settings.REPORT_RETENTION_DAYS)
    ).isoformat()
    (tmp_path / "index.json").write_text("{broken", encoding="utf-8")
    assert report_pro.report_pro_service.list_reports() == []


@pytest.mark.asyncio
async def test_local_orphan_objects_are_reclaimed_after_grace(
    db_session, tmp_path, monkeypatch
):
    samples = tmp_path / "samples"
    samples.mkdir()
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(samples))
    monkeypatch.setattr(settings, "OBJECT_STORE_BACKEND", "local")
    now = datetime.now(timezone.utc)
    orphan_key = f"analysis-0123456789ab/{'b' * 64}"
    referenced_key = f"analysis-ba9876543210/{'c' * 64}"
    fresh_key = f"analysis-aaaaaaaaaaaa/{'d' * 64}"
    unrelated_key = "analysis-ffffffffffff/notes.txt"
    orphan = samples / orphan_key
    referenced = samples / referenced_key
    fresh = samples / fresh_key
    unrelated = samples / unrelated_key
    for path, data in (
        (orphan, b"orphan-old"),
        (referenced, b"referenced"),
        (fresh, b"orphan-fresh"),
        (unrelated, b"not-an-object"),
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    old_ts = (now - timedelta(hours=48)).timestamp()
    fresh_ts = (now - timedelta(hours=1)).timestamp()
    for path in (orphan, referenced, unrelated):
        os.utime(path, (old_ts, old_ts))
    os.utime(fresh, (fresh_ts, fresh_ts))
    db_session.add(_job(
        "k2-orphan-ref", now, size=10, storage_path=str(referenced)
    ))
    await db_session.commit()

    report = await enforce_analysis_retention(
        db_session,
        retention_days=90,
        max_total_bytes=1024 * 1024,
        now=now,
        orphan_grace_hours=24,
    )
    await db_session.commit()

    assert not orphan.exists()
    assert referenced.exists()
    assert fresh.exists()
    assert unrelated.exists()
    assert report["orphan_objects_deleted"] == [
        {"key": orphan_key, "size": len(b"orphan-old")}
    ]
    assert report["orphan_bytes_deleted"] == len(b"orphan-old")
    assert report["errors"] == []
    audits = (await db_session.scalars(
        select(AuditLog).where(
            AuditLog.action == "retention.analysis_orphan.delete",
            AuditLog.target_id == orphan_key,
        )
    )).all()
    assert len(audits) == 1
    assert audits[0].actor == "system"


@pytest.mark.asyncio
async def test_s3_orphan_objects_are_reclaimed_after_grace(db_session, monkeypatch):
    now = datetime.now(timezone.utc)
    prefix = "kraken-samples"
    orphan_key = f"{prefix}/analysis-0123456789ab/{'e' * 64}"
    referenced_key = f"{prefix}/analysis-ba9876543210/{'f' * 64}"
    fresh_key = f"{prefix}/analysis-aaaaaaaaaaaa/{'1' * 64}"
    pages = [{
        "Contents": [
            {"Key": orphan_key, "Size": 11, "LastModified": now - timedelta(hours=48)},
            {"Key": referenced_key, "Size": 12, "LastModified": now - timedelta(hours=48)},
            {"Key": fresh_key, "Size": 13, "LastModified": now - timedelta(hours=1)},
        ],
        "IsTruncated": False,
    }]
    client = _FakeS3Client(pages=pages, head_error=_client_error("NoSuchKey"))
    store = _fake_store(client, prefix=prefix, bucket="k2-bucket")
    monkeypatch.setattr(object_store, "get_object_store", lambda: store)
    db_session.add(_job(
        "k2-s3-orphan-ref",
        now,
        size=12,
        storage_path=f"s3://k2-bucket/{referenced_key}",
    ))
    await db_session.commit()

    report = await enforce_analysis_retention(
        db_session,
        retention_days=90,
        max_total_bytes=1024 * 1024,
        now=now,
        orphan_grace_hours=24,
    )
    await db_session.commit()

    deleted_keys = [
        kwargs["Key"] for call, kwargs in client.calls if call == "delete"
    ]
    assert deleted_keys == [orphan_key]
    assert report["orphan_objects_deleted"] == [
        {"key": f"analysis-0123456789ab/{'e' * 64}", "size": 11}
    ]
    assert report["orphan_bytes_deleted"] == 11
    assert report["errors"] == []
    audits = (await db_session.scalars(
        select(AuditLog).where(
            AuditLog.action == "retention.analysis_orphan.delete",
            AuditLog.target_id == f"analysis-0123456789ab/{'e' * 64}",
        )
    )).all()
    assert len(audits) == 1
    assert audits[0].actor == "system"


@pytest.mark.asyncio
async def test_s3_orphan_delete_failure_is_kept_audited_and_counted(
    db_session, monkeypatch
):
    now = datetime.now(timezone.utc)
    prefix = "kraken-samples"
    relative_key = f"analysis-0123456789ab/{'7' * 64}"
    key = f"{prefix}/{relative_key}"
    client = _FakeS3Client(pages=[{
        "Contents": [{"Key": key, "Size": 9, "LastModified": now - timedelta(hours=48)}],
        "IsTruncated": False,
    }])
    store = _fake_store(client, prefix=prefix, bucket="k2-bucket")
    monkeypatch.setattr(object_store, "get_object_store", lambda: store)
    err_before = _metric(
        "kraken_retention_errors_total",
        {"area": "file_analysis", "reason": "storage_delete_unverified"},
    )
    report = await enforce_analysis_retention(
        db_session,
        retention_days=90,
        max_total_bytes=1024 * 1024,
        now=now,
        orphan_grace_hours=24,
    )
    await db_session.commit()
    assert report["orphan_objects_deleted"] == []
    assert any(
        e["stage"] == "orphan" and e["reason"] == "storage_delete_unverified"
        for e in report["errors"]
    )
    assert _metric(
        "kraken_retention_errors_total",
        {"area": "file_analysis", "reason": "storage_delete_unverified"},
    ) == err_before + 1
    audits = (await db_session.scalars(
        select(AuditLog).where(
            AuditLog.action == "retention.error",
            AuditLog.target_id == relative_key,
        )
    )).all()
    assert len(audits) == 1
    assert audits[0].detail["stage"] == "orphan"


@pytest.mark.asyncio
async def test_s3_list_failure_is_visible_and_does_not_abort_quota(
    db_session, monkeypatch
):
    now = datetime.now(timezone.utc)

    class _ListFailingStore:
        async def list_objects(self):
            raise ObjectStoreError("listing denied")

        async def usage_bytes(self):
            return 0

        async def delete_stored_sample(self, ref):
            raise AssertionError("nothing should be deleted")

    monkeypatch.setattr(object_store, "get_object_store", lambda: _ListFailingStore())
    err_before = _metric(
        "kraken_retention_errors_total", {"area": "file_analysis", "reason": "other"}
    )
    report = await enforce_analysis_retention(
        db_session,
        retention_days=90,
        max_total_bytes=1024 * 1024,
        now=now,
        orphan_grace_hours=24,
    )
    await db_session.commit()
    assert any(
        e["stage"] == "orphan" and e["reason"].startswith("object_list_unavailable")
        for e in report["errors"]
    )
    assert report["quota"]["used_bytes"] == 0
    assert report["quota"]["over_quota"] is False
    assert _metric(
        "kraken_retention_errors_total", {"area": "file_analysis", "reason": "other"}
    ) == err_before + 1
    audits = (await db_session.scalars(
        select(AuditLog).where(
            AuditLog.action == "retention.error",
            AuditLog.target_id == "file_analysis",
        )
    )).all()
    assert any(a.detail.get("stage") == "orphan" for a in audits)


@pytest.mark.asyncio
async def test_s3_list_objects_paginates_and_filters_keys():
    from app.services.object_store import StoredObject

    now = datetime.now(timezone.utc)
    prefix = "kraken-samples"
    good_one = f"analysis-0123456789ab/{'a' * 64}"
    good_two = f"analysis-ba9876543210/{'b' * 64}"
    second = now - timedelta(hours=2)
    client = _FakeS3Client(pages=[
        {
            "Contents": [
                {"Key": f"{prefix}/{good_one}", "Size": 3, "LastModified": now},
                {"Key": f"{prefix}/notes.txt", "Size": 1, "LastModified": now},
                {"Key": f"{prefix}/analysis-0123456789ab/not-a-sha", "Size": 1},
            ],
            "IsTruncated": True,
            "NextContinuationToken": "1",
        },
        {
            "Contents": [
                {"Key": f"{prefix}/{good_two}", "Size": 4, "LastModified": second},
                {"Key": f"other/{good_one}", "Size": 5, "LastModified": now},
            ],
            "IsTruncated": False,
        },
    ])
    store = _fake_store(client, prefix=prefix, bucket="k2-bucket")
    objects = await store.list_objects()
    assert [item.key for item in objects] == [good_one, good_two]
    assert objects[0].size == 3 and objects[0].modified_at == now
    assert isinstance(objects[1], StoredObject)
    assert objects[0].ref == f"s3://k2-bucket/{prefix}/{good_one}"
    list_calls = [kwargs for call, kwargs in client.calls if call == "list"]
    assert list_calls[0] == {"Bucket": "k2-bucket", "Prefix": f"{prefix}/"}
    assert list_calls[1]["ContinuationToken"] == "1"


@pytest.mark.asyncio
async def test_full_cycle_orphan_delete_records_metric_and_audit(
    db_session, test_session_factory, tmp_path, monkeypatch
):
    samples = tmp_path / "samples"
    samples.mkdir()
    malware = tmp_path / "malware"
    malware.mkdir()
    reports = tmp_path / "reports"
    reports.mkdir()
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(samples))
    monkeypatch.setattr(settings, "MALWARE_DIR", str(malware))
    monkeypatch.setattr(settings, "OBJECT_STORE_BACKEND", "local")
    monkeypatch.setattr(report_pro, "REPORTS_DIR", reports)
    now = datetime.now(timezone.utc)
    key = f"analysis-0123456789ab/{'9' * 64}"
    orphan = samples / key
    orphan.parent.mkdir(parents=True)
    orphan.write_bytes(b"orphan-data")
    old_ts = (now - timedelta(hours=48)).timestamp()
    os.utime(orphan, (old_ts, old_ts))
    before = _metric(
        "kraken_retention_deleted_total", {"area": "file_analysis", "reason": "orphan"}
    )

    report = await run_retention_cycle(now=now, session_factory=test_session_factory)

    assert not orphan.exists()
    assert report["analysis"]["orphan_objects_deleted"] == [
        {"key": key, "size": len(b"orphan-data")}
    ]
    assert _metric(
        "kraken_retention_deleted_total", {"area": "file_analysis", "reason": "orphan"}
    ) == before + 1
    audits = (await db_session.scalars(
        select(AuditLog).where(
            AuditLog.action == "retention.analysis_orphan.delete",
            AuditLog.target_id == key,
        )
    )).all()
    assert len(audits) == 1
    assert audits[0].actor == "system"

