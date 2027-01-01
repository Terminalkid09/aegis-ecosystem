"""Containment remediation end-to-end on disposable Postgres/Redis.

Path: malware alert -> containment request (no command) -> explicit approval ->
real Redis queue -> agent poll/ACK -> operator attestation -> alert resolve.
No agent process, firewall, DNS or host command is executed.
"""
from datetime import datetime, timezone

import pytest
import redis.asyncio as redis
from sqlalchemy import func, select

from app.core.config import settings
from app.core.redis_utils import get_redis_url
from app.database.models import Alert, AuditLog, RemediationAction
from app.services.command_queue import (
    command_queue_name,
    dead_letter_queue_name,
    delivery_remediation_key,
    processing_queue_name,
    reconciliation_queue_name,
)
from tests.attestation_helpers import attestation_evidence

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def app_redis():
    client = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        await client.ping()
    except Exception:
        await client.aclose()
        pytest.skip("real Redis is required for containment e2e")
    yield client
    await client.aclose()


def _malware_evidence():
    return {
        "rule_id": "S001",
        "rule_name": "Known attack tool",
        "confidence": "high",
        "command_line": (
            "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run "
            "/v updater /d C:\\Users\\vic\\AppData\\Local\\Temp\\dropper.exe"
        ),
        "rules": [{
            "id": "S001", "description": "Known attack tool: mimikatz",
            "confidence": "high", "technique_id": "T1547.001",
        }],
    }


async def _mk_malware_alert(db_session, test_agent):
    alert = Alert(
        agent_id=test_agent.agent_id,
        severity="HIGH",
        pid=4343,
        process_name="dropper.exe",
        process_path=r"C:\Users\vic\AppData\Local\Temp\dropper.exe",
        parent_process_name="cmd.exe",
        event_type="PROCESS_CREATED",
        description="[TEST] containment e2e malware persistence",
        evidence=_malware_evidence(),
        mitre_technique_id="T1547.001",
        timestamp=datetime.now(timezone.utc),
        is_resolved=False,
    )
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    return alert


async def _cleanup_agent_queue(app_redis, agent_ref, delivery_ids=()):
    await app_redis.delete(
        command_queue_name(agent_ref),
        processing_queue_name(agent_ref),
        dead_letter_queue_name(agent_ref),
        reconciliation_queue_name(agent_ref),
    )
    for delivery_id in delivery_ids:
        await app_redis.delete(delivery_remediation_key(delivery_id))


async def test_containment_request_approval_queue_ack_attest_resolve_e2e(
    client, admin_auth_headers, agent_auth_headers, db_session, test_agent,
    app_redis,
):
    test_agent.last_seen = datetime.now(timezone.utc)
    await db_session.commit()
    alert = await _mk_malware_alert(db_session, test_agent)
    agent_ref = str(test_agent.agent_id)
    delivery_ids = []
    try:
        # Request two actions: nothing is queued until each is approved.
        r = await client.post(
            f"/api/v1/telemetry/alerts/{alert.id}/containment-request",
            json={
                "confirm": True,
                "reason": "malware persistence confirmed on host",
                "actions": ["kill_process_tree", "remove_persistence"],
            },
            headers=admin_auth_headers,
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] == "pending_approval"
        assert body["no_command_sent"] is True
        assert await app_redis.llen(command_queue_name(agent_ref)) == 0

        rows = (await db_session.execute(
            select(RemediationAction).where(RemediationAction.alert_id == alert.id)
        )).scalars().all()
        by_action = {row.action: row for row in rows}
        assert set(by_action) == {"kill_process_tree", "remove_persistence"}
        assert all(row.status == "pending_approval" for row in rows)

        # Pending approval alone blocks resolution and cannot be ACKed away.
        r = await client.patch(
            f"/api/v1/telemetry/alerts/{alert.id}/resolve",
            json={"resolved": True}, headers=admin_auth_headers,
        )
        assert r.status_code == 409, r.text
        assert "unverified remediation" in r.json()["detail"]

        # Explicit approval of both actions queues both real Redis commands.
        for action in ("kill_process_tree", "remove_persistence"):
            r = await client.post(
                f"/api/v1/telemetry/remediations/{by_action[action].id}/approval",
                json={"decision": "approved", "reason": f"approved {action}"},
                headers=admin_auth_headers,
            )
            assert r.status_code == 200, r.text
            assert r.json()["status"] == "queued"
        # Re-approval is idempotent and does not enqueue a duplicate command.
        r = await client.post(
            f"/api/v1/telemetry/remediations/{by_action['kill_process_tree'].id}/approval",
            json={"decision": "approved", "reason": "replay"},
            headers=admin_auth_headers,
        )
        assert r.status_code == 200, r.text
        assert await app_redis.llen(command_queue_name(agent_ref)) == 2

        # The agent claims both commands from the real queue.
        r = await client.get(
            "/api/v1/telemetry/commands/batch?n=5", headers=agent_auth_headers
        )
        assert r.status_code == 200, r.text
        commands = r.json()
        assert len(commands) == 2
        by_command = {item["command"]: item for item in commands}
        assert set(by_command) == {"KILL_PROCESS_TREE", "REMOVE_PERSISTENCE"}
        assert by_command["KILL_PROCESS_TREE"]["pid"] == alert.pid
        assert by_command["REMOVE_PERSISTENCE"]["process_name"] == alert.process_name
        assert by_command["KILL_PROCESS_TREE"]["delivery_id"] != by_command[
            "REMOVE_PERSISTENCE"
        ]["delivery_id"]
        assert await app_redis.llen(command_queue_name(agent_ref)) == 0
        assert await app_redis.llen(processing_queue_name(agent_ref)) == 2
        delivery_ids = [item["delivery_id"] for item in commands]

        # Resolve stays blocked while commands are only claimed.
        r = await client.patch(
            f"/api/v1/telemetry/alerts/{alert.id}/resolve",
            json={"resolved": True}, headers=admin_auth_headers,
        )
        assert r.status_code == 409, r.text
        assert "unverified remediation" in r.json()["detail"]

        # ACK each command with its delivery_id: ack_ok is not verified success.
        for name, action in (
            ("KILL_PROCESS_TREE", "kill_process_tree"),
            ("REMOVE_PERSISTENCE", "remove_persistence"),
        ):
            item = by_command[name]
            r = await client.post(
                "/api/v1/telemetry/commands/ack",
                headers=agent_auth_headers,
                json={
                    "command": name,
                    "status": "ok",
                    "alert_id": alert.id,
                    "delivery_id": item["delivery_id"],
                },
            )
            assert r.status_code == 200, r.text
            await db_session.refresh(by_action[action])
            assert by_action[action].status == "ack_ok"
        assert await app_redis.llen(processing_queue_name(agent_ref)) == 0
        r = await client.patch(
            f"/api/v1/telemetry/alerts/{alert.id}/resolve",
            json={"resolved": True}, headers=admin_auth_headers,
        )
        assert r.status_code == 409, "positive ACK alone must not close the alert"
        assert "unverified remediation" in r.json()["detail"]

        # Operator attests each outcome with fresh target-bound evidence.
        for action in ("kill_process_tree", "remove_persistence"):
            rem = by_action[action]
            await db_session.refresh(rem)
            r = await client.post(
                f"/api/v1/telemetry/remediations/{rem.id}/verify",
                json={
                    "outcome": "attested",
                    "reason": "operator confirmed endpoint state",
                    "evidence": attestation_evidence(rem),
                },
                headers=admin_auth_headers,
            )
            assert r.status_code == 200, r.text
            assert r.json()["status"] == "operator_attested"
            assert r.json()["verified"] is False
        r = await client.patch(
            f"/api/v1/telemetry/alerts/{alert.id}/resolve",
            json={
                "resolved": True,
                "confirm_risk": True,
                "reason": "operator attested containment outcome",
            },
            headers=admin_auth_headers,
        )
        assert r.status_code == 200, r.text
        assert r.json()["is_resolved"] is True

        # Audit trail records request, approvals, attested outcomes and resolve.
        audit = (await db_session.execute(
            select(AuditLog).where(
                AuditLog.resource_id == str(alert.id),
                AuditLog.action == "resolve_alert",
            ).order_by(AuditLog.id.desc())
        )).scalars().first()
        assert audit is not None
        evidence = audit.details["remediation_evidence"]
        assert {item["status"] for item in evidence} == {"operator_attested"}
        assert all(item["verification_basis"] == "operator_attestation" for item in evidence)
    finally:
        await _cleanup_agent_queue(app_redis, agent_ref, delivery_ids)


async def test_queue_full_marks_remediation_failed_and_blocks_resolve(
    client, admin_auth_headers, db_session, test_agent, app_redis, monkeypatch
):
    alert = await _mk_malware_alert(db_session, test_agent)
    agent_ref = str(test_agent.agent_id)
    monkeypatch.setattr(settings, "COMMAND_QUEUE_MAX", 1)
    try:
        r = await client.post(
            f"/api/v1/telemetry/alerts/{alert.id}/containment-request",
            json={
                "confirm": True,
                "reason": "queue full containment test",
                "actions": ["kill_process_tree", "remove_persistence"],
            },
            headers=admin_auth_headers,
        )
        assert r.status_code == 200, r.text
        rows = (await db_session.execute(
            select(RemediationAction).where(RemediationAction.alert_id == alert.id)
        )).scalars().all()
        by_action = {row.action: row for row in rows}

        r = await client.post(
            f"/api/v1/telemetry/remediations/{by_action['kill_process_tree'].id}/approval",
            json={"decision": "approved", "reason": "first command fits"},
            headers=admin_auth_headers,
        )
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "queued"

        r = await client.post(
            f"/api/v1/telemetry/remediations/{by_action['remove_persistence'].id}/approval",
            json={"decision": "approved", "reason": "second command overflows"},
            headers=admin_auth_headers,
        )
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "failed"
        await db_session.refresh(by_action["remove_persistence"])
        assert "queue full" in (by_action["remove_persistence"].details or "").lower()
        assert await app_redis.llen(command_queue_name(agent_ref)) == 1
        # The rejected-for-capacity command has no ACK map; the queued one does.
        assert (await db_session.execute(
            select(func.count(AuditLog.id)).where(
                AuditLog.action == "auto_remediation_approval",
                AuditLog.resource_id == str(alert.id),
            )
        )).scalar() == 2

        r = await client.patch(
            f"/api/v1/telemetry/alerts/{alert.id}/resolve",
            json={"resolved": True}, headers=admin_auth_headers,
        )
        assert r.status_code == 409, "queued is not verified success"
        assert "unverified remediation" in r.json()["detail"]
    finally:
        await _cleanup_agent_queue(app_redis, agent_ref)
