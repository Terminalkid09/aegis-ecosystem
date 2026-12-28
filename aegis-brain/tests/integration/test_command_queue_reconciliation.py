"""Dead-lettered agent commands reconcile queued remediations without replay."""
import json
import time
import uuid

import pytest
import redis.asyncio as redis
from sqlalchemy import select

from app.core.config import settings
from app.core.redis_utils import get_redis_url
from app.database.models import Alert, AuditLog, RemediationAction
from app.services import playbook_engine
from app.services.command_queue import (
    bind_delivery_remediation,
    command_queue_name,
    dead_letter_queue_name,
    enqueue_command,
    list_pending_reconciliation_ids,
    processing_queue_name,
    reconciliation_queue_name,
)

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def app_redis():
    client = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        await client.ping()
    except Exception:
        await client.aclose()
        pytest.skip("real Redis is required for command queue integration")
    yield client
    await client.aclose()


async def _await_dead_lettered_command(
    client, db_session, app_redis, test_agent, agent_auth_headers, monkeypatch, label
):
    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", pid=4242,
        process_name="mimikatz.exe", event_type="PROCESS_CREATED",
        description=f"queue reconciliation {label}", is_resolved=False,
    )
    db_session.add(alert)
    await db_session.flush()
    rem = RemediationAction(
        alert_id=alert.id, agent_id=test_agent.agent_id, action="kill_process",
        target="4242", status="queued", details="queued by playbook",
    )
    db_session.add(rem)
    await db_session.commit()
    await db_session.refresh(rem)

    agent_ref = str(test_agent.agent_id)
    delivery_id = f"dlv-{label}-{uuid.uuid4().hex}"
    await enqueue_command(
        app_redis, agent_ref, {"command": "KILL_PROCESS", "pid": 4242},
        max_length=10, delivery_id=delivery_id,
    )
    assert await bind_delivery_remediation(
        app_redis, delivery_id, remediation_id=rem.id, alert_id=alert.id,
        agent_id=agent_ref,
    )

    first = await client.get("/api/v1/telemetry/commands", headers=agent_auth_headers)
    assert first.status_code == 200, first.text
    assert first.json()["delivery_id"] == delivery_id

    # Simulate a lease that expired while the command sits in processing.
    proc_key = processing_queue_name(agent_ref)
    raw_items = await app_redis.lrange(proc_key, 0, -1)
    assert len(raw_items) == 1
    item = json.loads(raw_items[0])
    item["claimed_at"] = int(time.time()) - 3600
    await app_redis.lrem(proc_key, 0, raw_items[0])
    await app_redis.rpush(proc_key, json.dumps(item, separators=(",", ":")))

    monkeypatch.setattr(settings, "COMMAND_VISIBILITY_TIMEOUT_S", 1)
    monkeypatch.setattr(settings, "COMMAND_MAX_DELIVERIES", 1)
    return alert, rem, delivery_id, agent_ref


async def _cleanup(app_redis, agent_ref):
    await app_redis.delete(
        command_queue_name(agent_ref),
        processing_queue_name(agent_ref),
        dead_letter_queue_name(agent_ref),
        reconciliation_queue_name(agent_ref),
    )


async def test_dead_lettered_command_marks_queued_remediation_failed_with_audit(
    client, db_session, app_redis, test_agent, agent_auth_headers, monkeypatch
):
    alert, rem, delivery_id, agent_ref = await _await_dead_lettered_command(
        client, db_session, app_redis, test_agent, agent_auth_headers, monkeypatch, "normal"
    )
    try:
        second = await client.get(
            "/api/v1/telemetry/commands", headers=agent_auth_headers
        )
        assert second.status_code == 200, second.text
        assert second.json() is None

        await db_session.refresh(rem)
        await db_session.refresh(alert)
        assert rem.status == "failed"
        assert "[dead_lettered" in (rem.details or "")
        assert delivery_id in (rem.details or "")
        assert alert.is_resolved is False
        assert await app_redis.llen(dead_letter_queue_name(agent_ref)) == 1
        assert await list_pending_reconciliation_ids(app_redis, agent_ref) == []

        audit = (await db_session.execute(
            select(AuditLog).where(
                AuditLog.action == "remediation_dead_lettered",
                AuditLog.resource_id == str(alert.id),
            )
        )).scalars().first()
        assert audit is not None
        assert audit.details["remediation_id"] == rem.id
        assert audit.details["delivery_id"] == delivery_id
        assert audit.details["previous_status"] == "queued"
        assert audit.details["status"] == "failed"

        # Repeated poll is idempotent: no replay, no second audit/change.
        third = await client.get(
            "/api/v1/telemetry/commands", headers=agent_auth_headers
        )
        assert third.status_code == 200 and third.json() is None
        await db_session.refresh(rem)
        assert rem.status == "failed"
        audits = (await db_session.execute(
            select(AuditLog).where(
                AuditLog.action == "remediation_dead_lettered",
                AuditLog.resource_id == str(alert.id),
            )
        )).scalars().all()
        assert len(audits) == 1
    finally:
        await _cleanup(app_redis, agent_ref)


async def test_reconciliation_db_failure_keeps_delivery_pending_for_retry(
    client, db_session, app_redis, test_agent, agent_auth_headers, monkeypatch
):
    alert, rem, delivery_id, agent_ref = await _await_dead_lettered_command(
        client, db_session, app_redis, test_agent, agent_auth_headers, monkeypatch, "retry"
    )
    original = playbook_engine.reconcile_dead_lettered_remediations
    calls = {"count": 0}

    async def flaky(db, redis_client, agent_id, delivery_ids):
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("simulated database outage")
        return await original(db, redis_client, agent_id, delivery_ids)

    monkeypatch.setattr(
        playbook_engine, "reconcile_dead_lettered_remediations", flaky
    )
    try:
        failed = await client.get(
            "/api/v1/telemetry/commands", headers=agent_auth_headers
        )
        assert failed.status_code == 200, failed.text
        assert failed.json() is None
        await db_session.refresh(rem)
        assert rem.status == "queued"
        assert await list_pending_reconciliation_ids(app_redis, agent_ref) == [delivery_id]
        assert await app_redis.llen(dead_letter_queue_name(agent_ref)) == 1

        retried = await client.get(
            "/api/v1/telemetry/commands", headers=agent_auth_headers
        )
        assert retried.status_code == 200, retried.text
        assert retried.json() is None
        await db_session.refresh(rem)
        assert rem.status == "failed"
        assert await list_pending_reconciliation_ids(app_redis, agent_ref) == []
        assert await app_redis.llen(dead_letter_queue_name(agent_ref)) == 1
    finally:
        await _cleanup(app_redis, agent_ref)
