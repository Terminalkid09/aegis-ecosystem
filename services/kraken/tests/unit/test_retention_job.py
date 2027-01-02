import asyncio
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest
from loguru import logger
from sqlalchemy import delete, select

from app.core.config import settings
from app.models.models import (
    AttackCommand,
    AttackEvent,
    CredentialAttempt,
    LabRun,
    MalwareSample,
)
from app.services.retention import (
    enforce_event_retention,
    retention_worker_loop,
    run_retention_cycle,
)


def _event(session_id, timestamp_start):
    return AttackEvent(
        session_id=session_id,
        attacker_ip="198.51.100.10",
        attacker_port=44444,
        sensor_type="ssh",
        sensor_port=2222,
        timestamp_start=timestamp_start,
    )


async def _cleanup(db, prefix="ret-job-"):
    event_ids = (
        await db.scalars(
            select(AttackEvent.id).where(AttackEvent.session_id.like(f"{prefix}%"))
        )
    ).all()
    if event_ids:
        await db.execute(
            delete(AttackCommand).where(AttackCommand.event_id.in_(event_ids))
        )
        await db.execute(
            delete(CredentialAttempt).where(
                CredentialAttempt.event_id.in_(event_ids)
            )
        )
        await db.execute(
            delete(MalwareSample).where(MalwareSample.event_id.in_(event_ids))
        )
        await db.execute(delete(AttackEvent).where(AttackEvent.id.in_(event_ids)))
    await db.execute(delete(LabRun).where(LabRun.scenario_id.like(f"{prefix}%")))
    await db.commit()


@pytest.mark.asyncio
async def test_retention_deletes_old_rows_but_keeps_fresh_and_scenario_evidence(
    db_session,
):
    now = datetime.now(timezone.utc)
    old = _event("ret-job-old", now - timedelta(days=120))
    fresh = _event("ret-job-fresh", now - timedelta(days=5))
    protected = _event("ret-job-protected", now - timedelta(days=120))
    db_session.add_all([old, fresh, protected])
    await db_session.flush()
    db_session.add(AttackCommand(event_id=old.id, command="id"))
    db_session.add(
        CredentialAttempt(event_id=old.id, username="root", password="x", success=False)
    )
    db_session.add(
        LabRun(
            run_id="ret-job-run",
            scenario_id="ret-job-scenario",
            mode="shadow",
            status="completed",
            evidence={"event_ids": [protected.id]},
        )
    )
    await db_session.commit()

    logs = []
    sink_id = logger.add(lambda message: logs.append(str(message)), level="INFO")
    try:
        report = await enforce_event_retention(
            db_session, retention_days=90, now=now
        )
        await db_session.commit()
    finally:
        logger.remove(sink_id)

    assert report["deleted_event_ids"] == [old.id]
    assert protected.id in report["protected_old_event_ids"]
    assert report["deleted_events"] == 1
    remaining_ids = set(
        (await db_session.scalars(select(AttackEvent.id))).all()
    )
    assert old.id not in remaining_ids
    assert fresh.id in remaining_ids
    assert protected.id in remaining_ids
    old_commands = await db_session.scalars(
        select(AttackCommand.id).where(AttackCommand.event_id == old.id)
    )
    assert old_commands.all() == []
    assert any(f"id={old.id}" in line for line in logs)
    await _cleanup(db_session)


@pytest.mark.asyncio
async def test_retention_cycle_enforces_age_and_disk_quota(
    db_session, test_session_factory, tmp_path, monkeypatch
):
    now = datetime.now(timezone.utc)
    old = _event("ret-job-cycle-old", now - timedelta(days=120))
    fresh = _event("ret-job-cycle-fresh", now - timedelta(days=5))
    db_session.add_all([old, fresh])
    await db_session.commit()

    malware_dir = tmp_path / "malware"
    malware_dir.mkdir()
    old_file = malware_dir / "old.bin"
    fresh_file = malware_dir / "fresh.bin"
    old_file.write_bytes(b"old")
    fresh_file.write_bytes(b"fresh")
    old_ts = now.timestamp() - 31 * 86400
    os.utime(old_file, (old_ts, old_ts))

    monkeypatch.setattr(settings, "EVENT_RETENTION_DAYS", 90)
    monkeypatch.setattr(settings, "MALWARE_DIR", str(malware_dir))
    monkeypatch.setattr(settings, "MALWARE_RETENTION_DAYS", 30)
    monkeypatch.setattr(settings, "MALWARE_MAX_TOTAL_BYTES", 1024)

    report = await run_retention_cycle(
        now=now, session_factory=test_session_factory
    )
    assert report["events"]["deleted_event_ids"] == [old.id]
    assert [item["path"] for item in report["malware_files"]] == [str(old_file)]
    assert not old_file.exists()
    assert fresh_file.exists()
    remaining = set((await db_session.scalars(select(AttackEvent.id))).all())
    assert old.id not in remaining
    assert fresh.id in remaining
    await _cleanup(db_session)


@pytest.mark.asyncio
async def test_retention_worker_runs_scheduled_cycle(
    db_session, test_session_factory, tmp_path, monkeypatch
):
    now = datetime.now(timezone.utc)
    old = _event("ret-job-worker-old", now - timedelta(days=120))
    db_session.add(old)
    await db_session.commit()

    malware_dir = tmp_path / "malware"
    malware_dir.mkdir()
    monkeypatch.setattr(settings, "EVENT_RETENTION_DAYS", 90)
    monkeypatch.setattr(settings, "MALWARE_DIR", str(malware_dir))
    monkeypatch.setattr(settings, "RETENTION_INTERVAL_S", 3600)

    stop = asyncio.Event()
    task = asyncio.create_task(
        retention_worker_loop(stop, interval_s=0.05, session_factory=test_session_factory)
    )
    try:
        deadline = asyncio.get_running_loop().time() + 3.0
        deleted = False
        while asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.05)
            remaining_ids = set(
                (await db_session.scalars(select(AttackEvent.id))).all()
            )
            if old.id not in remaining_ids:
                deleted = True
                break
        assert deleted, "scheduled retention worker did not delete the old event"
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=2.0)
        await _cleanup(db_session)


def test_retention_imports_without_sqlalchemy_for_broker():
    """The sandbox broker imports prune_malware without SQLAlchemy installed."""
    code = (
        "import sys\n"
        "sys.modules['sqlalchemy'] = None\n"
        "sys.modules['sqlalchemy.ext'] = None\n"
        "sys.modules['sqlalchemy.ext.asyncio'] = None\n"
        "import app.services.retention as r\n"
        "assert callable(r.prune_malware)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.asyncio
async def test_audit_retention_bounds_old_rows_and_keeps_recent(db_session):
    from app.models.models import AuditLog
    from app.services.retention import enforce_audit_retention

    now = datetime.now(timezone.utc)
    old = AuditLog(
        occurred_at=now - timedelta(days=400),
        actor="ret-audit",
        actor_role="admin",
        action="test.old",
        outcome="success",
        detail={},
    )
    recent = AuditLog(
        occurred_at=now - timedelta(days=5),
        actor="ret-audit",
        actor_role="admin",
        action="test.recent",
        outcome="success",
        detail={},
    )
    db_session.add_all([old, recent])
    await db_session.commit()

    report = await enforce_audit_retention(
        db_session, retention_days=365, now=now
    )
    await db_session.commit()
    remaining = set(
        (await db_session.scalars(select(AuditLog.action).where(AuditLog.actor == "ret-audit"))).all()
    )
    assert "test.old" not in remaining
    assert "test.recent" in remaining
    assert report["deleted_audit_rows"] == 1
    assert report["retention_days"] == 365
    marker = await db_session.scalar(
        select(AuditLog.id).where(AuditLog.action == "retention.audit.delete").order_by(AuditLog.id.desc())
    )
    assert marker is not None
    await db_session.execute(
        delete(AuditLog).where(AuditLog.action.in_(["test.recent", "retention.audit.delete"]))
    )
    await db_session.commit()
