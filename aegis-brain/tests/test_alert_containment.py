"""Resolve malware/persistence containment and protected-process refusal."""
from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest

from app.database.models import Alert, AuditLog, RemediationAction
from sqlalchemy import select


class FakeRedis:
    def __init__(self):
        self.stored = {}

    async def setex(self, key, ttl, val):
        self.stored[key] = ttl
        return True

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.stored:
            return None
        self.stored[key] = value
        return True

    async def get(self, key):
        return self.stored.get(key)

    async def exists(self, key):
        return key in self.stored

    async def delete(self, key):
        self.stored.pop(key, None)


async def _mk_alert(db_session, agent, **kw):
    values = dict(
        agent_id=agent.agent_id,
        severity="HIGH",
        pid=4242,
        process_name="dropper.exe",
        process_path=r"C:\Users\vic\AppData\Local\Temp\dropper.exe",
        parent_process_name="cmd.exe",
        event_type="PROCESS_CREATED",
        description="malware persistence alert",
        timestamp=datetime.now(timezone.utc),
    )
    values.update(kw)
    alert = Alert(**values)
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    return alert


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
        "loaded_modules": [r"C:\Users\vic\AppData\Local\Temp\hook.dll"],
    }


@pytest.mark.asyncio
async def test_resolve_plan_detects_malware_persistence_and_proposes_containment(
    client, admin_auth_headers, db_session, test_agent
):
    alert = await _mk_alert(
        db_session, test_agent,
        mitre_technique_id="T1547.001",
        mitre_technique_name="Registry Run Keys / Startup Folder",
        evidence=_malware_evidence(),
    )
    r = await client.get(
        f"/api/v1/telemetry/alerts/{alert.id}/resolution-plan",
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    plan = r.json()
    assert plan["system_process"]["protected"] is False
    assert plan["malware"]["suspected_malware"] is True
    assert plan["malware"]["has_persistence"] is True
    assert plan["malware"]["malware_indicators"]
    assert plan["malware"]["persistence_indicators"]
    assert "suspected_malware" in plan["active_signals"]
    assert "malware_persistence" in plan["active_signals"]
    assert plan["recommendation"] == "needs_investigation"
    assert plan["requires_confirmation"] is True
    containment = plan["containment"]
    assert containment["eligible"] is True
    actions = [item["action"] for item in containment["actions"]]
    assert "kill_process_tree" in actions
    assert "remove_persistence" in actions
    assert "quarantine_binary" in actions
    assert "collect_ioc" in actions
    proposed = [item["action"] for item in plan["proposed_actions"]]
    assert "request_containment" in proposed
    assert plan["auto_remediation_attempted"] is False

    rows = (await db_session.execute(
        select(RemediationAction).where(RemediationAction.alert_id == alert.id)
    )).scalars().all()
    assert rows == []


@pytest.mark.asyncio
async def test_containment_request_is_approval_gated_and_approved_action_queues(
    client, admin_auth_headers, db_session, test_agent, monkeypatch
):
    from app.services import telemetry_service

    fake = FakeRedis()
    send = AsyncMock(return_value={"queued": True})
    monkeypatch.setattr(telemetry_service, "redis_client", fake)
    monkeypatch.setattr(telemetry_service, "send_command_to_agent", send)
    alert = await _mk_alert(
        db_session, test_agent,
        mitre_technique_id="T1547.001", evidence=_malware_evidence(),
    )

    r = await client.post(
        f"/api/v1/telemetry/alerts/{alert.id}/containment-request",
        json={"confirm": False, "reason": "malware confirmed"},
        headers=admin_auth_headers,
    )
    assert r.status_code == 409, r.text
    assert "confirm=true" in r.json()["detail"]
    assert send.await_count == 0
    rows = (await db_session.execute(
        select(RemediationAction).where(RemediationAction.alert_id == alert.id)
    )).scalars().all()
    assert rows == []

    r = await client.post(
        f"/api/v1/telemetry/alerts/{alert.id}/containment-request",
        json={"confirm": True, "reason": "malware confirmed on host"},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "pending_approval"
    assert body["no_command_sent"] is True
    assert "kill_process_tree" in body["actions"]
    assert "remove_persistence" in body["actions"]
    assert send.await_count == 0, "containment request must not send commands"
    rows = (await db_session.execute(
        select(RemediationAction).where(RemediationAction.alert_id == alert.id)
    )).scalars().all()
    assert set(row.status for row in rows) == {"pending_approval"}
    by_action = {row.action: row for row in rows}

    audit = (await db_session.execute(
        select(AuditLog)
        .where(AuditLog.action == "containment_request", AuditLog.resource_id == str(alert.id))
        .order_by(AuditLog.id.desc())
    )).scalars().first()
    assert audit is not None
    assert audit.details["confirm"] is True
    assert audit.details["no_command_sent"] is True
    assert audit.details["remediation_ids"]

    # Approval of the stop action queues exactly the approved command.
    kill = by_action["kill_process_tree"]
    r = await client.post(
        f"/api/v1/telemetry/remediations/{kill.id}/approval",
        json={"decision": "approved", "reason": "contain malware"},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "queued"
    send.assert_awaited_once()
    sent_cmd = send.await_args.args[1]
    assert sent_cmd["command"] == "KILL_PROCESS_TREE"
    assert sent_cmd["pid"] == alert.pid

    # Persistence removal does not require a PID and queues its own command.
    send.reset_mock()
    persistence = by_action["remove_persistence"]
    r = await client.post(
        f"/api/v1/telemetry/remediations/{persistence.id}/approval",
        json={"decision": "approved", "reason": "remove run key"},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "queued"
    assert send.await_args.args[1]["command"] == "REMOVE_PERSISTENCE"


@pytest.mark.asyncio
async def test_protected_system_process_is_closed_safe_and_never_contained(
    client, admin_auth_headers, db_session, test_agent, monkeypatch
):
    from app.services import telemetry_service

    fake = FakeRedis()
    send = AsyncMock()
    monkeypatch.setattr(telemetry_service, "redis_client", fake)
    monkeypatch.setattr(telemetry_service, "send_command_to_agent", send)
    alert = await _mk_alert(
        db_session, test_agent,
        process_name="svchost.exe",
        process_path=r"C:\Windows\System32\svchost.exe",
        parent_process_name="services.exe",
        description="service host baseline",
        evidence={"confidence": "high", "parent_process_name": "services.exe"},
        mitre_technique_id=None,
    )

    r = await client.get(
        f"/api/v1/telemetry/alerts/{alert.id}/resolution-plan",
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    plan = r.json()
    assert plan["system_process"]["protected"] is True
    assert plan["malware"]["suspected_malware"] is False
    assert plan["containment"]["eligible"] is False
    assert plan["containment"]["actions"] == []
    assert plan["containment"]["blocked_reason"] == "protected_system_process"
    assert plan["recommendation"] == "close_safe"
    assert any(str(reason).startswith("protected_system_process:")
               for reason in plan["reasons"])
    proposed = [item["action"] for item in plan["proposed_actions"]]
    assert "request_containment" not in proposed
    assert "verify_system_process" in proposed

    r = await client.post(
        f"/api/v1/telemetry/alerts/{alert.id}/containment-request",
        json={"confirm": True, "reason": "attempt to stop system process"},
        headers=admin_auth_headers,
    )
    assert r.status_code == 409, r.text
    assert "protected system process" in r.json()["detail"]
    assert send.await_count == 0
    rows = (await db_session.execute(
        select(RemediationAction).where(RemediationAction.alert_id == alert.id)
    )).scalars().all()
    assert rows == []
    refused = (await db_session.execute(
        select(AuditLog)
        .where(AuditLog.action == "containment_request_refused",
               AuditLog.resource_id == str(alert.id))
    )).scalars().first()
    assert refused is not None
    assert refused.details["reason_code"] == "protected_system_process"
