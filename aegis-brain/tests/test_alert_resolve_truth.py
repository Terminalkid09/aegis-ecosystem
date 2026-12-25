"""Chiusura veritiera di alert e incidenti.

Copre il percorso reale API -> PostgreSQL: resolve consentito solo senza
remediation pendenti/fallite, ACK agente che aggiorna la remediation
corretta, audit di attore/decisione/evidenza, RBAC e nessun muting.
"""
import uuid

import pytest
from sqlalchemy import select

from app.core.security import create_access_token, hash_password
from app.database.models import Alert, AuditLog, RemediationAction, User
from app.services import alert_lifecycle, playbook_engine


class FakeRedis:
    def __init__(self):
        self.stored = {}

    async def setex(self, key, ttl, val):
        self.stored[key] = ttl

    async def exists(self, key):
        return key in self.stored

    async def delete(self, key):
        self.stored.pop(key, None)


async def _mk_alert(db_session, test_agent, **kw):
    values = dict(
        agent_id=test_agent.agent_id, severity="HIGH", pid=4242,
        process_name="mimikatz.exe", event_type="PROCESS_CREATED",
        description="test alert",
    )
    values.update(kw)
    alert = Alert(**values)
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    return alert


async def _mk_remediation(db_session, test_agent, alert, status="queued", action="kill_process"):
    rem = RemediationAction(
        alert_id=alert.id, agent_id=test_agent.agent_id, action=action,
        target=str(alert.pid or "host"), status=status,
    )
    db_session.add(rem)
    await db_session.commit()
    await db_session.refresh(rem)
    return rem


async def _role_headers(db_session, role):
    suffix = uuid.uuid4().hex[:8]
    user = User(
        username=f"{role}-{suffix}", email=f"{role}-{suffix}@example.com",
        password_hash=hash_password("testpass123"), role=role, active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    token, _, _ = create_access_token(subject=str(user.id), role=user.role)
    return {"Authorization": f"Bearer {token}"}, user


async def _last_audit(db_session, action, resource_id=None):
    rows = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id.asc())
    )).scalars().all()
    if resource_id is not None:
        rows = [row for row in rows if row.resource_id == str(resource_id)]
    return rows[-1] if rows else None


@pytest.mark.asyncio
async def test_resolve_without_remediation_audits_and_never_kills(
    client, admin_auth_headers, db_session, test_agent, monkeypatch
):
    from unittest.mock import AsyncMock
    from app.services import telemetry_service as ts

    fake = FakeRedis()
    send = AsyncMock()
    monkeypatch.setattr(ts, "redis_client", fake)
    monkeypatch.setattr(ts, "send_command_to_agent", send)
    alert = await _mk_alert(db_session, test_agent)

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["is_resolved"] is True
    assert body["process_killed"] is False
    assert body["triage_muted_seconds"] == 0
    assert send.await_count == 0, "resolve non deve inviare KILL_PROCESS implicito"
    assert not any(k.startswith("sup:triage:") for k in fake.stored)

    entry = await _last_audit(db_session, "resolve_alert", alert.id)
    assert entry is not None
    assert entry.username == "admin"
    assert entry.details["outcome"] == "resolved"
    assert entry.details["remediation_evidence"] == []
    assert entry.details["auto_remediation_attempted"] is False
    assert entry.details["decided_at"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status", ["pending", "queued", "completed", "executed", "failed", "rolled_back", "expired"]
)
async def test_resolve_refuses_unverified_remediation(
    client, admin_auth_headers, db_session, test_agent, monkeypatch, status
):
    from app.services import telemetry_service as ts

    fake = FakeRedis()
    monkeypatch.setattr(ts, "redis_client", fake)
    alert = await _mk_alert(db_session, test_agent)
    rem = await _mk_remediation(db_session, test_agent, alert, status=status)

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409, r.text
    assert "unverified remediation" in r.json()["detail"]
    assert f"status={status}" in r.json()["detail"]

    await db_session.refresh(alert)
    assert alert.is_resolved is False
    assert not any(k.startswith("sup:triage:") for k in fake.stored)

    entry = await _last_audit(db_session, "resolve_alert", alert.id)
    assert entry is not None
    assert entry.details["outcome"] == "refused_unverified_remediation"
    assert entry.details["remediation_evidence"][0]["id"] == rem.id
    assert entry.details["remediation_evidence"][0]["verified"] is False
    assert entry.username == "admin"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["ok", "success", "verified"])
async def test_resolve_accepts_verified_remediation(
    client, admin_auth_headers, db_session, test_agent, status
):
    alert = await _mk_alert(db_session, test_agent)
    rem = await _mk_remediation(db_session, test_agent, alert, status=status)

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["is_resolved"] is True
    entry = await _last_audit(db_session, "resolve_alert", alert.id)
    assert entry.details["outcome"] == "resolved"
    assert entry.details["remediation_evidence"][0]["id"] == rem.id
    assert entry.details["remediation_evidence"][0]["verified"] is True


@pytest.mark.asyncio
async def test_agent_ack_verifies_remediation_then_resolve_succeeds(
    client, admin_auth_headers, agent_auth_headers, db_session, test_agent, monkeypatch
):
    from app.services import command_queue

    async def fake_ack(*args, **kwargs):
        return True

    monkeypatch.setattr(command_queue, "ack_command", fake_ack)
    alert = await _mk_alert(db_session, test_agent)
    rem = await _mk_remediation(db_session, test_agent, alert, status="queued")

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409

    r = await client.post(
        "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
        json={"command": "KILL_PROCESS", "status": "ok", "alert_id": alert.id,
              "delivery_id": "d1", "details": "terminated pid 4242"},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(rem)
    await db_session.refresh(alert)
    assert rem.status == "ok"
    assert rem.details == "terminated pid 4242"
    assert alert.is_resolved is False, "l'ACK dell'agente non chiude il triage"
    ack_audit = await _last_audit(db_session, "remediation_ack", alert.id)
    assert ack_audit is not None
    assert ack_audit.details["remediation_id"] == rem.id
    assert ack_audit.details["status"] == "ok"

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["is_resolved"] is True


@pytest.mark.asyncio
async def test_failed_ack_keeps_alert_blocked(
    client, admin_auth_headers, agent_auth_headers, db_session, test_agent, monkeypatch
):
    from app.services import command_queue

    async def fake_ack(*args, **kwargs):
        return True

    monkeypatch.setattr(command_queue, "ack_command", fake_ack)
    alert = await _mk_alert(db_session, test_agent)
    rem = await _mk_remediation(db_session, test_agent, alert, status="queued")

    r = await client.post(
        "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
        json={"command": "KILL_PROCESS", "status": "failed", "alert_id": alert.id,
              "details": "access denied"},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(rem)
    assert rem.status == "failed"
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409
    assert "status=failed" in r.json()["detail"]


@pytest.mark.asyncio
async def test_ack_is_scoped_to_matching_alert_and_agent(
    client, admin_auth_headers, agent_auth_headers, db_session, test_agent, monkeypatch
):
    from app.services import command_queue

    async def fake_ack(*args, **kwargs):
        return True

    monkeypatch.setattr(command_queue, "ack_command", fake_ack)
    alert_a = await _mk_alert(db_session, test_agent, process_name="a.exe")
    alert_b = await _mk_alert(db_session, test_agent, process_name="b.exe")
    rem_a = await _mk_remediation(db_session, test_agent, alert_a, status="queued")
    rem_b = await _mk_remediation(db_session, test_agent, alert_b, status="queued")

    r = await client.post(
        "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
        json={"command": "KILL_PROCESS", "status": "ok", "alert_id": alert_b.id},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(rem_a)
    await db_session.refresh(rem_b)
    assert rem_a.status == "queued", "l'ACK di B non deve verificare la remediation di A"
    assert rem_b.status == "ok"

    r_a = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_a.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    r_b = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_b.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r_a.status_code == 409
    assert r_b.status_code == 200


@pytest.mark.asyncio
async def test_resolve_all_skips_unverified_remediation_and_never_mutes(
    client, admin_auth_headers, db_session, test_agent, monkeypatch
):
    from app.services import telemetry_service as ts

    fake = FakeRedis()
    monkeypatch.setattr(ts, "redis_client", fake)
    ok_alert = await _mk_alert(db_session, test_agent, process_name="ok.exe")
    blocked = await _mk_alert(db_session, test_agent, process_name="blocked.exe")
    await _mk_remediation(db_session, test_agent, blocked, status="queued")

    r = await client.post(
        "/api/v1/telemetry/alerts/resolve-all", headers=admin_auth_headers
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["resolved"] == 1
    assert body["triage_muted"] == 0
    assert "skipped 1" in body["detail"]
    await db_session.refresh(ok_alert)
    await db_session.refresh(blocked)
    assert ok_alert.is_resolved is True
    assert blocked.is_resolved is False
    assert not any(k.startswith("sup:triage:") for k in fake.stored)

    entry = await _last_audit(db_session, "resolve_all_alerts")
    assert entry is not None
    assert entry.details["count"] == 1
    assert entry.details["triage_muted"] == 0
    assert entry.details["skipped_unverified_remediation"] == 1
    assert entry.details["skipped_sample"][0]["alert_id"] == blocked.id


@pytest.mark.asyncio
async def test_resolve_rbac_only_triage_roles(
    client, user_auth_headers, db_session, test_agent
):
    alert = await _mk_alert(db_session, test_agent)
    responder_headers, _ = await _role_headers(db_session, "responder")
    analyst_headers, analyst = await _role_headers(db_session, "analyst")

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=user_auth_headers,
    )
    assert r.status_code == 403
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=responder_headers,
    )
    assert r.status_code == 403, "responder non ha il permesso triage"
    await db_session.refresh(alert)
    assert alert.is_resolved is False

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=analyst_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["is_resolved"] is True
    entry = await _last_audit(db_session, "resolve_alert", alert.id)
    assert entry.username == analyst.username


@pytest.mark.asyncio
async def test_resolve_is_idempotent_and_audited(
    client, admin_auth_headers, db_session, test_agent
):
    alert = await _mk_alert(db_session, test_agent)
    for _ in range(2):
        r = await client.patch(
            f"/api/v1/telemetry/alerts/{alert.id}/resolve",
            json={"resolved": True}, headers=admin_auth_headers,
        )
        assert r.status_code == 200, r.text
        assert r.json()["is_resolved"] is True
    rows = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "resolve_alert")
    )).scalars().all()
    entries = [r for r in rows if r.resource_id == str(alert.id)]
    assert [e.details["outcome"] for e in entries] == ["resolved", "idempotent"]


@pytest.mark.asyncio
async def test_incident_cannot_close_with_open_alert_or_unverified_remediation(
    client, admin_auth_headers, db_session, test_agent
):
    alert = await _mk_alert(db_session, test_agent)
    r = await client.post(
        "/api/v1/soc/incidents", headers=admin_auth_headers,
        json={"title": "truthful closure", "alert_ids": [alert.id]},
    )
    assert r.status_code in (200, 201), r.text
    inc_id = r.json()["id"]

    r = await client.patch(
        f"/api/v1/soc/incidents/{inc_id}", headers=admin_auth_headers,
        json={"status": "resolved"},
    )
    assert r.status_code == 409, r.text
    assert "unresolved alert" in r.json()["detail"]

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    rem = await _mk_remediation(db_session, test_agent, alert, status="failed")
    r = await client.patch(
        f"/api/v1/soc/incidents/{inc_id}", headers=admin_auth_headers,
        json={"status": "closed"},
    )
    assert r.status_code == 409, r.text
    assert "unverified remediation" in r.json()["detail"]

    rem.status = "ok"
    await db_session.commit()
    r = await client.patch(
        f"/api/v1/soc/incidents/{inc_id}", headers=admin_auth_headers,
        json={"status": "resolved"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "resolved"
    assert r.json()["resolved_at"]

    r = await client.patch(
        f"/api/v1/soc/incidents/{inc_id}", headers=admin_auth_headers,
        json={"status": "open"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["resolved_at"] is None
    refused = await _last_audit(db_session, "incident_update", inc_id)
    assert refused is not None


@pytest.mark.asyncio
async def test_remediation_status_classification_and_queue_not_verified(monkeypatch):
    assert alert_lifecycle.is_verified_remediation_status("OK") is True
    assert alert_lifecycle.is_verified_remediation_status("verified") is True
    for not_verified in ("queued", "completed", "executed", "failed", "rolled_back", None):
        assert alert_lifecycle.is_verified_remediation_status(not_verified) is False

    async def fake_enqueue(*args, **kwargs):
        return {"queued": True}

    monkeypatch.setattr(playbook_engine, "enqueue_command", fake_enqueue)
    result = await playbook_engine._send_agent_command("agent-1", {"command": "KILL_PROCESS"})
    assert result["status"] == "queued", "l'accodamento non e' un esito verificato"
