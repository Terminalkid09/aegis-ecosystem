"""Integration tests for the signed, two-person Brain re-point workflow."""
import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.core.security import create_access_token, hash_password
from app.database.models import AgentRepointRequest, AuditLog, RevokedCert, User
from app.api.v1 import repoint as repoint_api
from app.services import pki
import app.services.telemetry_service as telemetry_service


async def _second_admin(db_session, username="approver", email="approver@example.com"):
    user = User(
        username=username, email=email,
        password_hash=hash_password("approverpass123"),
        role="admin", active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    token, _, _ = create_access_token(subject=str(user.id), role=user.role)
    return user, {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_repoint_two_person_signed_queue_and_ack(
    db_session, client, admin_user, admin_auth_headers, agent_auth_headers,
    test_agent, test_user, user_auth_headers, monkeypatch,
):
    priv_path, pub_path = pki.ensure_manifest_key(settings.PKI_DIR)
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "https://old.example.com")
    new_pub = pki.ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    new_pub_b64 = base64.b64encode(new_pub).decode("ascii")

    calls = []

    async def fake_send(agent_id, command):
        calls.append((str(agent_id), command))

    monkeypatch.setattr(telemetry_service, "send_command_to_agent", fake_send)

    # Non-admin cannot start the workflow.
    denied = await client.post(
        "/api/v1/deploy/repoint/requests", headers=user_auth_headers,
        json={"agent_id": str(test_agent.agent_id), "new_brain_url": "https://new.example.com"},
    )
    assert denied.status_code == 403

    created = await client.post(
        "/api/v1/deploy/repoint/requests", headers=admin_auth_headers,
        json={
            "agent_id": str(test_agent.agent_id),
            "new_brain_url": "https://new.example.com",
            "new_manifest_pubkey": new_pub_b64,
            "reason": "datacenter migration",
        },
    )
    assert created.status_code == 201, created.text
    request_data = created.json()
    request_id = request_data["id"]
    assert request_data["status"] == "pending"
    assert request_data["current_brain_url"] == "https://old.example.com/api/v1"
    assert request_data["new_brain_url"] == "https://new.example.com/api/v1"
    assert request_data["requested_by_username"] == admin_user.username
    assert request_data["signed_payload"] is None

    # HTTP downgrade, query strings and invalid pubkeys are rejected.
    for bad in (
        {"agent_id": str(test_agent.agent_id), "new_brain_url": "http://new.example.com"},
        {"agent_id": str(test_agent.agent_id), "new_brain_url": "https://new.example.com/api/v1?x=1"},
        {"agent_id": str(test_agent.agent_id), "new_brain_url": "https://new.example.com",
         "new_manifest_pubkey": "not-base64"},
    ):
        r = await client.post("/api/v1/deploy/repoint/requests", headers=admin_auth_headers, json=bad)
        assert r.status_code in (409, 422), (bad, r.status_code, r.text)

    approver, approver_headers = await _second_admin(db_session)

    # Requester cannot approve their own request (four-eyes).
    self_approve = await client.post(
        f"/api/v1/deploy/repoint/requests/{request_id}/approve",
        headers=admin_auth_headers,
        json={"confirm_new_brain_url": "https://new.example.com"},
    )
    assert self_approve.status_code == 403

    # Approver must confirm the exact target URL.
    wrong_confirm = await client.post(
        f"/api/v1/deploy/repoint/requests/{request_id}/approve",
        headers=approver_headers,
        json={"confirm_new_brain_url": "https://other.example.com"},
    )
    assert wrong_confirm.status_code == 422

    approved = await client.post(
        f"/api/v1/deploy/repoint/requests/{request_id}/approve",
        headers=approver_headers,
        json={"confirm_new_brain_url": "https://new.example.com/api/v1"},
    )
    assert approved.status_code == 200, approved.text
    approved_data = approved.json()
    assert approved_data["queued"] is True
    assert approved_data["request"]["status"] == "queued"
    assert approved_data["request"]["approved_by_username"] == approver.username

    command = approved_data["command"]
    assert command["command"] == "REPOINT_BRAIN"
    payload = command["repoint_payload"]
    signature = command["repoint_sig"]
    assert len(calls) == 1
    assert calls[0][0] == str(test_agent.agent_id)
    assert calls[0][1]["repoint_payload"] == payload
    assert calls[0][1]["repoint_sig"] == signature

    # Cross-language contract: canonical text + Ed25519 signature over exact bytes.
    lines = payload.split("\n")
    assert payload.endswith("\n")
    assert lines[0] == "aegis-repoint-v1"
    assert lines[1] == "action=REPOINT_BRAIN"
    assert lines[2] == f"request_id={request_id}"
    assert lines[3] == f"agent_id={test_agent.agent_id}"
    assert lines[4] == "hostname=test-host"
    assert lines[5] == "current_brain_url=https://old.example.com/api/v1"
    assert lines[6] == "new_brain_url=https://new.example.com/api/v1"
    assert lines[7] == f"new_manifest_pubkey={new_pub_b64}"
    assert lines[8].startswith("issued_at=") and lines[8].endswith("Z")
    assert lines[9].startswith("expires_at=") and lines[9].endswith("Z")
    assert lines[10].startswith("nonce=") and len(lines[10].split("=", 1)[1]) == 32
    assert len(signature) == 128

    pub_raw = Path(pub_path).read_bytes()
    pki.ed25519.Ed25519PublicKey.from_public_bytes(pub_raw).verify(
        bytes.fromhex(signature), payload.encode("utf-8")
    )

    # A second active request for the same agent is refused.
    duplicate = await client.post(
        "/api/v1/deploy/repoint/requests", headers=admin_auth_headers,
        json={"agent_id": str(test_agent.agent_id), "new_brain_url": "https://new2.example.com"},
    )
    assert duplicate.status_code == 409

    # Agent ack moves the request to staged and audits it.
    ack = await client.post(
        "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
        json={
            "command": "REPOINT_BRAIN", "status": "ok",
            "details": "repoint staged; restart required", "delivery_id": "d1",
        },
    )
    assert ack.status_code == 200, ack.text
    listed = await client.get(
        f"/api/v1/deploy/repoint/requests?agent_id={test_agent.agent_id}",
        headers=admin_auth_headers,
    )
    assert listed.status_code == 200
    rows = listed.json()["items"]
    assert rows[0]["status"] == "staged"
    assert rows[0]["ack_details"] == "repoint staged; restart required"
    assert rows[0]["acked_at"] is not None

    await db_session.refresh(test_agent)
    assert test_agent.meta["repoint"]["status"] == "staged"
    assert test_agent.meta["repoint"]["request_id"] == request_id

    actions = {a for a in (await db_session.execute(
        select(AuditLog.action).where(AuditLog.action.like("agent_repoint_%"))
    )).scalars().all()}
    assert {"agent_repoint_request", "agent_repoint_approve",
            "agent_repoint_queue", "agent_repoint_ack"} <= actions


@pytest.mark.asyncio
async def test_repoint_queue_retry_cancel_expiry_and_revocation(
    db_session, client, admin_auth_headers, test_agent, monkeypatch,
):
    pki.ensure_manifest_key(settings.PKI_DIR)
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "https://old.example.com")
    _, approver_headers = await _second_admin(db_session)
    state = {"fail": True}

    async def flaky_send(agent_id, command):
        if state["fail"]:
            raise RuntimeError("redis down")

    monkeypatch.setattr(telemetry_service, "send_command_to_agent", flaky_send)

    created = await client.post(
        "/api/v1/deploy/repoint/requests", headers=admin_auth_headers,
        json={"agent_id": str(test_agent.agent_id), "new_brain_url": "https://new.example.com"},
    )
    assert created.status_code == 201
    request_id = created.json()["id"]

    approved = await client.post(
        f"/api/v1/deploy/repoint/requests/{request_id}/approve",
        headers=approver_headers,
        json={"confirm_new_brain_url": "https://new.example.com/api/v1"},
    )
    assert approved.status_code == 202, approved.text
    assert approved.json()["queued"] is False
    assert approved.json()["request"]["status"] == "approved"

    state["fail"] = False
    retried = await client.post(
        f"/api/v1/deploy/repoint/requests/{request_id}/queue",
        headers=approver_headers,
    )
    assert retried.status_code == 200, retried.text
    assert retried.json()["queued"] is True
    assert retried.json()["request"]["status"] == "queued"

    # A queued command may already be delivered and cannot be recalled.
    queued_cancel = await client.post(
        f"/api/v1/deploy/repoint/requests/{request_id}/cancel",
        headers=approver_headers,
    )
    assert queued_cancel.status_code == 409

    # Expire the queued command, then a second request can be created; an
    # expired pending row cannot be approved and pending can be cancelled.
    row = await db_session.get(AgentRepointRequest, request_id)
    row.command_expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    await db_session.commit()
    second = await client.post(
        "/api/v1/deploy/repoint/requests", headers=admin_auth_headers,
        json={"agent_id": str(test_agent.agent_id), "new_brain_url": "https://new.example.com"},
    )
    assert second.status_code == 201, second.text
    second_id = second.json()["id"]
    cancelled = await client.post(
        f"/api/v1/deploy/repoint/requests/{second_id}/cancel",
        headers=approver_headers,
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    third = await client.post(
        "/api/v1/deploy/repoint/requests", headers=admin_auth_headers,
        json={"agent_id": str(test_agent.agent_id), "new_brain_url": "https://new.example.com"},
    )
    assert third.status_code == 201
    third_id = third.json()["id"]
    third_row = await db_session.get(AgentRepointRequest, third_id)
    third_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    await db_session.commit()
    expired_approve = await client.post(
        f"/api/v1/deploy/repoint/requests/{third_id}/approve",
        headers=approver_headers,
        json={"confirm_new_brain_url": "https://new.example.com/api/v1"},
    )
    assert expired_approve.status_code == 409

    # Revoked agents cannot be re-pointed.
    await client.post(
        f"/api/v1/deploy/repoint/requests/{third_id}/cancel",
        headers=approver_headers,
    )
    db_session.add(RevokedCert(agent_id=str(test_agent.agent_id), reason="test"))
    await db_session.commit()
    revoked = await client.post(
        "/api/v1/deploy/repoint/requests", headers=admin_auth_headers,
        json={"agent_id": str(test_agent.agent_id), "new_brain_url": "https://new.example.com"},
    )
    assert revoked.status_code == 409


def test_canonical_message_contract():
    now = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
    message = repoint_api.build_repoint_message(
        request_id=42,
        agent_id="agent-123",
        hostname="host-1",
        current_brain_url="https://old.example.com/api/v1",
        new_brain_url="https://new.example.com/api/v1",
        new_manifest_pubkey="",
        issued_at=now,
        expires_at=now + timedelta(minutes=30),
        nonce="0123456789abcdef0123456789abcdef",
    )
    assert message == (
        "aegis-repoint-v1\n"
        "action=REPOINT_BRAIN\n"
        "request_id=42\n"
        "agent_id=agent-123\n"
        "hostname=host-1\n"
        "current_brain_url=https://old.example.com/api/v1\n"
        "new_brain_url=https://new.example.com/api/v1\n"
        "new_manifest_pubkey=\n"
        "issued_at=2026-12-21T12:00:00Z\n"
        "expires_at=2026-12-21T12:30:00Z\n"
        "nonce=0123456789abcdef0123456789abcdef\n"
    )
    assert repoint_api.normalize_brain_api_url("https://new.example.com") == "https://new.example.com/api/v1"
    assert repoint_api.normalize_brain_api_url("https://new.example.com/api/v1/") == "https://new.example.com/api/v1"
    assert repoint_api.normalize_brain_api_url("https://new.example.com/edge/api/v1") == "https://new.example.com/edge/api/v1"
    for bad in (
        "http://new.example.com",
        "https://new.example.com/not-an-api",
        "https://new.example.com/api/v1/extra",
    ):
        with pytest.raises(ValueError):
            repoint_api.normalize_brain_api_url(bad)
