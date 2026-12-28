"""Chiusura veritiera di alert e incidenti.

Copre il percorso reale API -> PostgreSQL: resolve consentito solo senza
remediation pendenti/fallite, ACK agente che aggiorna la remediation
corretta, audit di attore/decisione/evidenza, RBAC e nessun muting.
"""
from datetime import datetime, timedelta, timezone
import uuid

import pytest
from sqlalchemy import select

from app.core.security import create_access_token, hash_password
from app.database.models import Alert, AuditLog, RemediationAction, User
from app.services import alert_lifecycle, playbook_engine
from tests.attestation_helpers import attestation_evidence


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
    "status", [
        "pending", "queued", "completed", "executed", "failed", "rolled_back",
        "expired", "ack_ok", "ok", "success", "timeout", "offline",
    ]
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
@pytest.mark.parametrize("status", ["verified", "operator_attested"])
async def test_resolve_accepts_resolution_satisfied_remediation(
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
    record = entry.details["remediation_evidence"][0]
    assert record["id"] == rem.id
    assert record["resolution_satisfied"] is True
    if status == "verified":
        assert record["verified"] is True and record["attested"] is False
        assert record["verification_basis"] == "independent_technical"
    else:
        assert record["verified"] is False and record["attested"] is True
        assert record["verification_basis"] == "operator_attestation"


@pytest.mark.asyncio
async def test_agent_ack_requires_independent_verification_then_resolve_succeeds(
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
        json={"command": "KILL_PROCESS", "status": "verified", "alert_id": alert.id,
              "delivery_id": "d1", "details": "terminated pid 4242"},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(rem)
    await db_session.refresh(alert)
    assert rem.status == "ack_ok", "un ACK, anche se dichiara verified, non verifica l'esito"
    assert rem.details == "terminated pid 4242"
    assert alert.is_resolved is False, "l'ACK dell'agente non chiude il triage"
    assert alert_lifecycle.is_verified_remediation_status(rem.status) is False
    detail = await client.get(
        f"/api/v1/telemetry/alerts/{alert.id}", headers=admin_auth_headers,
    )
    assert detail.status_code == 200, detail.text
    assert detail.json()["remediations"][0]["verified"] is False
    ack_audit = await _last_audit(db_session, "remediation_ack", alert.id)
    assert ack_audit is not None
    assert ack_audit.details["remediation_id"] == rem.id
    assert ack_audit.details["status"] == "ack_ok"
    assert ack_audit.details["ack_status"] == "verified"
    assert ack_audit.details["outcome_verified"] is False

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409, "ACK senza verifica indipendente non chiude l'alert"

    evidence = attestation_evidence(
        rem, pid_present=False, source="host-check", token="secret-value",
    )
    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem.id}/verify",
        headers=admin_auth_headers,
        json={
            "outcome": "attested", "reason": "process absent in follow-up telemetry",
            "evidence": evidence,
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "operator_attested" and body["verified"] is False
    assert body["attested"] is True
    assert body["verification_basis"] == "operator_attestation"
    assert body["verification"]["outcome"] == "operator_attested"
    assert body["verification"]["verification_basis"] == "operator_attestation"
    assert body["verification"]["evidence"]["pid_present"] is False
    assert "secret-value" not in str(body)
    await db_session.refresh(rem)
    assert rem.status == "operator_attested"
    assert "[outcome=operator_attested" in (rem.details or "")
    assert "basis=operator_attestation" in (rem.details or "")
    detail = await client.get(
        f"/api/v1/telemetry/alerts/{alert.id}", headers=admin_auth_headers,
    )
    assert detail.status_code == 200, detail.text
    assert detail.json()["remediations"][0]["verified"] is False
    assert detail.json()["remediations"][0]["attested"] is True
    outcome_audit = await _last_audit(db_session, "remediation_outcome_attested", alert.id)
    assert outcome_audit is not None
    assert outcome_audit.details["remediation_id"] == rem.id
    assert outcome_audit.details["actor"]["username"] == "admin"
    assert outcome_audit.details["verification_basis"] == "operator_attestation"
    assert outcome_audit.details["target"] == rem.target
    assert outcome_audit.details["evidence_target"] == rem.target
    assert outcome_audit.details["evidence"]["source"] == "host-check"
    assert outcome_audit.details["reason"] == "process absent in follow-up telemetry"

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
    assert rem_a.status == "queued", "l'ACK di B non deve aggiornare la remediation di A"
    assert rem_b.status == "ack_ok"

    r_a = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_a.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    r_b = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_b.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r_a.status_code == 409
    assert r_b.status_code == 409, "anche l'ACK di B richiede una verifica indipendente"

    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem_b.id}/verify",
        headers=admin_auth_headers,
        json={"outcome": "attested", "reason": "check passed on alert B",
              "evidence": attestation_evidence(rem_b)},
    )
    assert r.status_code == 200, r.text
    r_b = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_b.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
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

    rem.status = "verified"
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
    assert alert_lifecycle.is_verified_remediation_status("verified") is True
    assert alert_lifecycle.is_attested_remediation_status("operator_attested") is True
    assert alert_lifecycle.is_verified_remediation_status("operator_attested") is False
    assert alert_lifecycle.is_resolution_satisfied_status("operator_attested") is True
    assert alert_lifecycle.is_resolution_satisfied_status("verified") is True
    for not_verified in (
        "ack_ok", "ok", "success", "queued", "completed", "executed", "failed",
        "rolled_back", "timeout", "offline", None,
    ):
        assert alert_lifecycle.is_verified_remediation_status(not_verified) is False
        if not_verified != "operator_attested":
            assert alert_lifecycle.is_resolution_satisfied_status(not_verified) is False
    for positive_ack in ("ok", "success", "verified", "completed", "executed"):
        assert alert_lifecycle.ack_remediation_status(positive_ack) == "ack_ok"
        assert alert_lifecycle.is_verified_remediation_status(
            alert_lifecycle.ack_remediation_status(positive_ack)
        ) is False
    assert alert_lifecycle.ack_remediation_status("failed") == "failed"
    assert alert_lifecycle.ack_remediation_status("timeout") == "timeout"

    async def fake_enqueue(*args, **kwargs):
        return {"queued": True}

    monkeypatch.setattr(playbook_engine, "enqueue_command", fake_enqueue)
    result = await playbook_engine._send_agent_command("agent-1", {"command": "KILL_PROCESS"})
    assert result["status"] == "queued", "l'accodamento non e' un esito verificato"


@pytest.mark.asyncio
async def test_remediation_verify_requires_triage_and_positive_execution_ack(
    client, admin_auth_headers, agent_auth_headers,
    db_session, test_agent, monkeypatch,
):
    from app.services import command_queue

    async def fake_ack(*args, **kwargs):
        return True

    monkeypatch.setattr(command_queue, "ack_command", fake_ack)
    alert = await _mk_alert(db_session, test_agent)
    rem = await _mk_remediation(db_session, test_agent, alert, status="queued")
    viewer_headers, _ = await _role_headers(db_session, "viewer")
    responder_headers, _ = await _role_headers(db_session, "responder")
    analyst_auth_headers, _ = await _role_headers(db_session, "analyst")

    for forbidden_headers in (viewer_headers, responder_headers):
        r = await client.post(
            f"/api/v1/telemetry/remediations/{rem.id}/verify",
            headers=forbidden_headers,
            json={"outcome": "verified", "reason": "role lacks triage permission"},
        )
        assert r.status_code == 403, r.text

    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem.id}/verify",
        headers=admin_auth_headers,
        json={"outcome": "verified", "reason": "queued command cannot be verified"},
    )
    assert r.status_code == 409
    assert "positive execution ACK required" in r.json()["detail"]
    refused = await _last_audit(db_session, "remediation_outcome_verify_refused", alert.id)
    assert refused is not None and refused.details["previous_status"] == "queued"

    r = await client.post(
        "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
        json={"command": "KILL_PROCESS", "status": "timeout", "alert_id": alert.id,
              "details": "target offline"},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(rem)
    assert rem.status == "timeout"

    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem.id}/verify",
        headers=analyst_auth_headers,
        json={"outcome": "verified", "reason": "timeout is not success"},
    )
    assert r.status_code == 409
    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem.id}/verify",
        headers=analyst_auth_headers,
        json={"outcome": "failed", "reason": "agent timed out, process still present",
              "evidence": {"reachable": False}},
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "failed" and r.json()["verified"] is False
    failed_audit = await _last_audit(db_session, "remediation_outcome_failed", alert.id)
    assert failed_audit is not None
    assert failed_audit.details["actor"]["role"] == "analyst"
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409


@pytest.mark.asyncio
async def test_remediation_verify_idempotent_and_rejects_oversize_evidence(
    client, admin_auth_headers, agent_auth_headers, db_session, test_agent, monkeypatch,
):
    from app.services import command_queue

    async def fake_ack(*args, **kwargs):
        return True

    monkeypatch.setattr(command_queue, "ack_command", fake_ack)
    alert = await _mk_alert(db_session, test_agent)
    rem = await _mk_remediation(db_session, test_agent, alert, status="queued")
    r = await client.post(
        "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
        json={"command": "KILL_PROCESS", "status": "ok", "alert_id": alert.id},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(rem)
    assert rem.status == "ack_ok"

    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem.id}/verify",
        headers=admin_auth_headers,
        json={"outcome": "verified", "reason": "oversize evidence",
              "evidence": {f"k{i}": "x" * 1000 for i in range(10)}},
    )
    assert r.status_code == 400
    await db_session.refresh(rem)
    assert rem.status == "ack_ok"

    evidence = attestation_evidence(rem)
    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem.id}/verify",
        headers=admin_auth_headers,
        json={"outcome": "attested", "reason": "operator check confirmed",
              "evidence": evidence},
    )
    assert r.status_code == 200, r.text
    assert r.json()["idempotent"] is False
    assert r.json()["status"] == "operator_attested"
    assert r.json()["verified"] is False and r.json()["attested"] is True
    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem.id}/verify",
        headers=admin_auth_headers,
        json={"outcome": "attested", "reason": "repeated confirmation",
              "evidence": evidence},
    )
    assert r.status_code == 200, r.text
    assert r.json()["idempotent"] is True
    rows = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "remediation_outcome_attested",
            AuditLog.resource_id == str(alert.id),
        )
    )).scalars().all()
    assert len(rows) == 1


@pytest.mark.asyncio
async def test_attestation_requires_target_bound_fresh_evidence_and_online_agent(
    client, admin_auth_headers, db_session, test_agent
):
    alert = await _mk_alert(db_session, test_agent)
    rem = await _mk_remediation(db_session, test_agent, alert, status="ack_ok")
    base = f"/api/v1/telemetry/remediations/{rem.id}/verify"

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409

    r = await client.post(base, headers=admin_auth_headers,
                          json={"outcome": "attested", "reason": "no evidence supplied"})
    assert r.status_code == 400
    assert "evidence is required" in r.json()["detail"]
    refused = await _last_audit(db_session, "remediation_outcome_verify_refused", alert.id)
    assert refused is not None and refused.details["code"] == "invalid_evidence"
    await db_session.refresh(rem)
    assert rem.status == "ack_ok"

    valid = attestation_evidence(rem)
    bad_variants = [
        ({k: v for k, v in valid.items() if k != "method"}, "evidence.method is required"),
        ({**valid, "target": "other-target"}, "does not match remediation target"),
        ({**valid, "observed_at": (datetime.now(timezone.utc) - timedelta(minutes=16)).isoformat()}, "stale"),
        ({**valid, "observed_at": datetime.now(timezone.utc).replace(tzinfo=None).isoformat()}, "timezone"),
        ({**valid, "observed_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()}, "future"),
        ({**valid, "alert_id": alert.id + 999}, "evidence.alert_id does not match"),
        ({**valid, "observed_at": (rem.executed_at - timedelta(minutes=5)).isoformat()}, "predates"),
    ]
    for evidence, expected in bad_variants:
        r = await client.post(base, headers=admin_auth_headers,
                              json={"outcome": "attested", "reason": "invalid evidence test", "evidence": evidence})
        assert r.status_code == 400, (expected, r.text)
        assert expected in r.json()["detail"]
        await db_session.refresh(rem)
        assert rem.status == "ack_ok"

    old_seen = test_agent.last_seen
    test_agent.last_seen = datetime.now(timezone.utc) - timedelta(days=2)
    await db_session.commit()
    r = await client.post(base, headers=admin_auth_headers,
                          json={"outcome": "attested", "reason": "target offline", "evidence": valid})
    assert r.status_code == 409, r.text
    assert "target agent is offline" in r.json()["detail"]
    offline_audit = await _last_audit(db_session, "remediation_outcome_verify_refused", alert.id)
    assert offline_audit.details["code"] == "target_not_online"
    assert offline_audit.details["agent_status"] == "offline"
    await db_session.refresh(rem)
    assert rem.status == "ack_ok"

    test_agent.last_seen = old_seen
    await db_session.commit()
    r = await client.post(base, headers=admin_auth_headers,
                          json={"outcome": "attested", "reason": "operator checked endpoint", "evidence": valid})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "operator_attested"
    assert r.json()["verified"] is False and r.json()["attested"] is True

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    entry = await _last_audit(db_session, "resolve_alert", alert.id)
    record = entry.details["remediation_evidence"][0]
    assert record["attested"] is True and record["verified"] is False
    assert record["verification_basis"] == "operator_attestation"


@pytest.mark.asyncio
async def test_attestation_replay_is_actor_and_evidence_bound_and_ack_cannot_overwrite(
    client, admin_auth_headers, agent_auth_headers, db_session, test_agent,
):
    analyst_auth_headers, _ = await _role_headers(db_session, "analyst")
    alert = await _mk_alert(db_session, test_agent)
    rem = await _mk_remediation(db_session, test_agent, alert, status="ack_ok")
    base = f"/api/v1/telemetry/remediations/{rem.id}/verify"
    evidence = attestation_evidence(rem)

    r = await client.post(base, headers=admin_auth_headers,
                          json={"outcome": "attested", "reason": "admin attested outcome", "evidence": evidence})
    assert r.status_code == 200, r.text
    await db_session.refresh(rem)
    marker_before = rem.details
    assert rem.status == "operator_attested"

    r = await client.post(base, headers=admin_auth_headers,
                          json={"outcome": "verified", "reason": "legacy alias replay", "evidence": evidence})
    assert r.status_code == 200, r.text
    assert r.json()["idempotent"] is True
    assert r.json()["status"] == "operator_attested"

    r = await client.post(base, headers=admin_auth_headers,
                          json={"outcome": "attested", "reason": "changed evidence replay",
                                "evidence": attestation_evidence(rem, observed_state="changed")})
    assert r.status_code == 409, r.text
    assert "different actor/evidence" in r.json()["detail"]
    refused = await _last_audit(db_session, "remediation_outcome_verify_refused", alert.id)
    assert refused.details["code"] == "already_attested"

    r = await client.post(base, headers=analyst_auth_headers,
                          json={"outcome": "attested", "reason": "second actor replay", "evidence": evidence})
    assert r.status_code == 409, r.text
    assert "different actor/evidence" in r.json()["detail"]

    r = await client.post(base, headers=admin_auth_headers,
                          json={"outcome": "failed", "reason": "downgrade attempt"})
    assert r.status_code == 409, r.text
    await db_session.refresh(rem)
    assert rem.status == "operator_attested"
    assert rem.details == marker_before

    r = await client.post(
        "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
        json={"command": "KILL_PROCESS", "status": "timeout", "alert_id": alert.id,
              "details": "late ack must not overwrite attestation"},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(rem)
    assert rem.status == "operator_attested"
    assert rem.details == marker_before

    rows = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "remediation_outcome_attested",
            AuditLog.resource_id == str(alert.id),
        )
    )).scalars().all()
    assert len(rows) == 1


@pytest.mark.asyncio
async def test_technical_verified_cannot_be_overwritten_by_operator_attestation(
    client, admin_auth_headers, db_session, test_agent,
):
    alert = await _mk_alert(db_session, test_agent)
    rem = await _mk_remediation(db_session, test_agent, alert, status="verified")
    r = await client.post(
        f"/api/v1/telemetry/remediations/{rem.id}/verify",
        headers=admin_auth_headers,
        json={"outcome": "attested", "reason": "trying to relabel technical state",
              "evidence": attestation_evidence(rem)},
    )
    assert r.status_code == 409, r.text
    assert "technically verified" in r.json()["detail"]
    await db_session.refresh(rem)
    assert rem.status == "verified"


@pytest.mark.asyncio
async def test_failed_outcome_idempotency_and_resolve_stays_blocked(
    client, admin_auth_headers, agent_auth_headers, db_session, test_agent,
):
    analyst_auth_headers, _ = await _role_headers(db_session, "analyst")
    alert = await _mk_alert(db_session, test_agent)
    rem = await _mk_remediation(db_session, test_agent, alert, status="ack_ok")
    base = f"/api/v1/telemetry/remediations/{rem.id}/verify"
    failure_evidence = {"reachable": False, "reason": "process still present"}
    r = await client.post(
        base, headers=admin_auth_headers,
        json={"outcome": "failed", "reason": "process still present",
              "evidence": failure_evidence},
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "failed" and r.json()["verified"] is False
    r = await client.post(
        base, headers=admin_auth_headers,
        json={"outcome": "failed", "reason": "same failure replay",
              "evidence": failure_evidence},
    )
    assert r.status_code == 200, r.text
    assert r.json()["idempotent"] is True
    r = await client.post(
        base, headers=analyst_auth_headers,
        json={"outcome": "failed", "reason": "different actor failure",
              "evidence": failure_evidence},
    )
    assert r.status_code == 409, r.text
    r = await client.post(
        base, headers=admin_auth_headers,
        json={"outcome": "attested", "reason": "late success attempt",
              "evidence": attestation_evidence(rem)},
    )
    assert r.status_code == 409, r.text
    await db_session.refresh(rem)
    assert rem.status == "failed"
    marker_after_failure = rem.details
    r = await client.post(
        "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
        json={"command": "KILL_PROCESS", "status": "ok", "alert_id": alert.id,
              "details": "late positive ack must not erase recorded failure"},
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(rem)
    assert rem.status == "failed"
    assert rem.details == marker_after_failure
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409, r.text
    rows = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "remediation_outcome_failed",
            AuditLog.resource_id == str(alert.id),
        )
    )).scalars().all()
    assert len(rows) == 1
