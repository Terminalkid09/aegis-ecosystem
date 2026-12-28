"""API gate approvazione playbook/remediation + resolve bloccato se non verificato."""
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import func, select

from app.core.security import create_access_token, hash_password
from app.database.models import (
    Alert, AuditLog, PlaybookExecution, RemediationAction, User,
)
from app.services import playbook_engine
from tests.attestation_helpers import attestation_evidence

pytestmark = pytest.mark.asyncio


class FakeRedis:
    def __init__(self):
        self.kv = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.kv:
            return None
        self.kv[key] = value
        return True

    async def setex(self, key, ttl, value):
        self.kv[key] = value
        return True


async def _analyst_headers(db_session):
    user = User(
        username="approval-analyst", email="approval-analyst@example.com",
        password_hash=hash_password("analystpass123"), role="analyst", active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    token, _, _ = create_access_token(subject=str(user.id), role=user.role)
    return {"Authorization": f"Bearer {token}"}, user


@pytest.fixture()
def fake_engine(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setattr(playbook_engine, "rc", fake)
    executed = []

    async def fake_execute(db, action, alert):
        executed.append((action.action_type, alert.id))
        return {"status": "queued", "output": "queued", "command": "KILL_PROCESS", "delivery_id": "d-api"}

    monkeypatch.setattr(playbook_engine, "_execute_action", fake_execute)
    return fake, executed


async def test_playbook_gate_api_approval_idempotency_audit_and_resolve(
    client, admin_auth_headers, user_auth_headers, test_agent, db_session, fake_engine,
):
    _, executed = fake_engine
    analyst_headers, analyst = await _analyst_headers(db_session)

    # Configurazione auto per un'azione high/non reversibile: rifiutata.
    r = await client.post("/api/v1/soar/playbooks", headers=admin_auth_headers, json={
        "name": "kill-auto-invalid", "trigger_severity": "HIGH",
        "actions": [{"action_type": "kill_process", "target": "", "autonomy": "auto"}],
    })
    assert r.status_code == 422, r.text
    assert "approval required" in r.json()["detail"]

    r = await client.post("/api/v1/soar/playbooks", headers=admin_auth_headers, json={
        "name": "kill-needs-approval", "trigger_severity": "HIGH",
        "actions": [{"action_type": "kill_process", "target": "4242", "order": 0}],
    })
    assert r.status_code == 200, r.text
    pb_id = r.json()["id"]
    r = await client.get("/api/v1/soar/playbooks", headers=admin_auth_headers)
    pb = next(p for p in r.json() if p["id"] == pb_id)
    assert pb["actions"][0]["autonomy"] == "recommended"
    assert pb["actions"][0]["risk"] == "high"
    assert pb["actions"][0]["auto_eligible"] is False

    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", pid=4242,
        process_name="mimikatz.exe", event_type="PROCESS_CREATED",
        description="[TEST] kill needs approval", is_resolved=False,
    )
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)

    await playbook_engine.check_and_execute_playbooks(db_session, alert)
    assert executed == []

    r = await client.get("/api/v1/soar/playbook-executions", headers=admin_auth_headers)
    assert r.status_code == 200, r.text
    execution = next(e for e in r.json() if e["playbook_id"] == pb_id and e["alert_id"] == alert.id)
    assert execution["status"] == "pending_approval"
    assert execution["approval"]["decision"] == "pending"
    assert execution["approval"]["required_approver"] == "analyst"
    assert execution["triggered_by"] is None
    exec_id = execution["id"]

    rems = (await db_session.execute(
        select(RemediationAction).where(RemediationAction.alert_id == alert.id)
    )).scalars().all()
    assert rems == [], "nessuna remediation senza approvazione"

    # Viewer/legacy user non approva.
    r = await client.post(
        f"/api/v1/soar/playbook-executions/{exec_id}/approval",
        json={"decision": "approved"}, headers=user_auth_headers,
    )
    assert r.status_code == 403

    # Analyst approva: accoda soltanto, non verifica.
    r = await client.post(
        f"/api/v1/soar/playbook-executions/{exec_id}/approval",
        json={"decision": "approved", "reason": "contenimento confermato"},
        headers=analyst_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "completed"
    assert body["approval"]["decision"] == "approved"
    assert body["approval"]["actor"]["username"] == analyst.username
    assert body["approval"]["reason"] == "contenimento confermato"
    assert executed == [("kill_process", alert.id)]

    rems = (await db_session.execute(
        select(RemediationAction).where(RemediationAction.alert_id == alert.id)
    )).scalars().all()
    assert len(rems) == 1
    assert rems[0].status == "queued"

    # Alert ancora non risolvibile: esito queued non verificato.
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409, r.text

    audit_count = int(await db_session.scalar(
        select(func.count(AuditLog.id)).where(
            AuditLog.action == "playbook_approval",
            AuditLog.resource_id == str(exec_id),
        )
    ) or 0)
    assert audit_count == 2, "request + decision"

    # Seconda approvazione: idempotente, nessun secondo comando/audit.
    r = await client.post(
        f"/api/v1/soar/playbook-executions/{exec_id}/approval",
        json={"decision": "approved"}, headers=analyst_headers,
    )
    assert r.status_code == 200, r.text
    assert executed == [("kill_process", alert.id)]
    assert r.json()["status"] == "completed"
    rems2 = (await db_session.execute(
        select(RemediationAction).where(RemediationAction.alert_id == alert.id)
    )).scalars().all()
    assert len(rems2) == 1
    assert int(await db_session.scalar(
        select(func.count(AuditLog.id)).where(
            AuditLog.action == "playbook_approval",
            AuditLog.resource_id == str(exec_id),
        )
    ) or 0) == audit_count

    # Un ACK legacy "ok" da solo non e' verifica indipendente: resolve resta bloccato.
    rems[0].status = "ok"
    await db_session.commit()
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409, r.text

    # Solo l'attestazione umana con evidenza target-bound sblocca il triage;
    # "verified" resta riservato alla verifica tecnica indipendente.
    r = await client.post(
        f"/api/v1/telemetry/remediations/{rems[0].id}/verify",
        json={
            "outcome": "attested",
            "reason": "process no longer present on endpoint",
            "evidence": attestation_evidence(
                rems[0], process="evil.exe", host="endpoint-1"
            ),
        },
        headers=analyst_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "operator_attested"
    assert r.json()["verified"] is False and r.json()["attested"] is True
    assert r.json()["verification_basis"] == "operator_attestation"
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["is_resolved"] is True


async def test_playbook_gate_reject_api_no_execution(
    client, admin_auth_headers, test_agent, db_session, fake_engine,
):
    _, executed = fake_engine
    analyst_headers, _ = await _analyst_headers(db_session)
    r = await client.post("/api/v1/soar/playbooks", headers=admin_auth_headers, json={
        "name": "isolate-needs-approval", "trigger_severity": "HIGH",
        "actions": [{"action_type": "isolate_host", "target": ""}],
    })
    assert r.status_code == 200, r.text
    pb_id = r.json()["id"]
    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", pid=5252,
        process_name="evil.exe", event_type="PROCESS_CREATED",
        description="[TEST] isolate rejected", is_resolved=False,
    )
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    await playbook_engine.check_and_execute_playbooks(db_session, alert)
    execution = (await db_session.execute(
        select(PlaybookExecution).where(
            PlaybookExecution.playbook_id == pb_id, PlaybookExecution.alert_id == alert.id,
        )
    )).scalars().first()
    assert execution.status == "pending_approval"

    r = await client.post(
        f"/api/v1/soar/playbook-executions/{execution.id}/approval",
        json={"decision": "rejected", "reason": "host critico"},
        headers=analyst_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "rejected"
    assert executed == []
    assert (await db_session.execute(
        select(RemediationAction).where(RemediationAction.alert_id == alert.id)
    )).scalars().all() == []

    # Rifiuto idempotente, approvazione successiva rifiutata con 409.
    r = await client.post(
        f"/api/v1/soar/playbook-executions/{execution.id}/approval",
        json={"decision": "rejected"}, headers=analyst_headers,
    )
    assert r.status_code == 200
    r = await client.post(
        f"/api/v1/soar/playbook-executions/{execution.id}/approval",
        json={"decision": "approved"}, headers=analyst_headers,
    )
    assert r.status_code == 409


async def test_remediation_approval_api_and_audit(
    client, admin_auth_headers, user_auth_headers, test_agent, db_session, monkeypatch,
):
    analyst_headers, analyst = await _analyst_headers(db_session)
    send = AsyncMock(return_value={"queued": True})
    monkeypatch.setattr("app.services.telemetry_service.send_command_to_agent", send)
    monkeypatch.setattr("app.services.telemetry_service.redis_client", FakeRedis())

    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", pid=6262,
        process_name="dropper.exe", event_type="PROCESS_CREATED",
        description="[TEST] rule auto remediation", is_resolved=False,
    )
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    rem = RemediationAction(
        alert_id=alert.id, agent_id=test_agent.agent_id, action="kill_process",
        target="dropper.exe", status="pending_approval", details="Approval required",
    )
    db_session.add(rem)
    await db_session.commit()
    await db_session.refresh(rem)

    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem.id}/approval",
        json={"decision": "approved"}, headers=user_auth_headers,
    )
    assert r.status_code == 403
    send.assert_not_awaited()

    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem.id}/approval",
        json={"decision": "approved", "reason": "malware confermato"},
        headers=analyst_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "queued"
    send.assert_awaited_once()

    # Ancora non verificato: resolve bloccato.
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409, r.text

    # Seconda approvazione idempotente.
    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem.id}/approval",
        json={"decision": "approved"}, headers=analyst_headers,
    )
    assert r.status_code == 200
    send.assert_awaited_once()

    audit = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "auto_remediation_approval",
            AuditLog.resource_id == str(alert.id),
        )
    )).scalars().all()
    assert len(audit) == 1
    assert audit[0].details["decision"] == "approved"
    assert audit[0].details["actor"]["username"] == analyst.username
    assert audit[0].details["result_status"] == "queued"


async def test_ack_cannot_verify_pending_or_rejected_remediation(
    client, admin_auth_headers, agent_auth_headers, test_agent, db_session, monkeypatch,
):
    from app.services import command_queue

    async def fake_ack(*args, **kwargs):
        return True

    monkeypatch.setattr(command_queue, "ack_command", fake_ack)
    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", pid=7373,
        process_name="pending.exe", event_type="PROCESS_CREATED",
        description="[TEST] ack must not bypass approval", is_resolved=False,
    )
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    rem = RemediationAction(
        alert_id=alert.id, agent_id=test_agent.agent_id, action="kill_process",
        target="pending.exe", status="pending_approval", details="Approval required",
    )
    db_session.add(rem)
    await db_session.commit()
    await db_session.refresh(rem)

    r = await client.post(
        "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
        json={"command": "KILL_PROCESS", "status": "ok", "alert_id": alert.id,
              "details": "fabricated ack"},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(rem)
    assert rem.status == "pending_approval"
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409, r.text

    rem.status = "rejected"
    await db_session.commit()
    r = await client.post(
        "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
        json={"command": "KILL_PROCESS", "status": "ok", "alert_id": alert.id},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(rem)
    assert rem.status == "rejected"
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409, r.text
