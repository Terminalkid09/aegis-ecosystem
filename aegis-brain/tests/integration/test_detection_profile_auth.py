"""Server authorization regressions for the detection profile (Postgres/Redis)."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.database.models import AuditLog
from app.services.detection_profile import profile_from_agent


@pytest.mark.asyncio
async def test_client_capabilities_cannot_self_authorize_dev(
    client, agent_auth_headers, test_agent, db_session,
):
    hb = await client.post(
        "/api/v1/telemetry/heartbeat",
        json={"capabilities": {
            "detection_profile": "dev", "sensor_mode": "ebpf", "role": "developer",
        }},
        headers=agent_auth_headers,
    )
    assert hb.status_code == 200
    await db_session.refresh(test_agent)
    assert "detection_profile" not in (test_agent.capabilities or {})
    assert test_agent.capabilities == {"sensor_mode": "ebpf", "role": "developer"}
    assert "detection_profile" not in (test_agent.meta or {})
    assert profile_from_agent(test_agent) == "standard"

    report = await client.post(
        "/api/v1/telemetry/report",
        json={
            "agent_id": str(test_agent.agent_id),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "METRICS_REPORT",
            "cpu_usage": 50.0,
            "ram_usage": 70.0,
            "capabilities": {"detection_profile": "dev"},
        },
        headers=agent_auth_headers,
    )
    assert report.status_code == 200
    await db_session.refresh(test_agent)
    assert "detection_profile" not in (test_agent.capabilities or {})
    assert profile_from_agent(test_agent) == "standard"

    rows = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "detection_profile_changed")
    )).scalars().all()
    assert rows == []


@pytest.mark.asyncio
async def test_admin_authorized_transition_is_audited_and_unauthorized_denied(
    client, admin_auth_headers, user_auth_headers, test_agent,
    db_session, admin_user, test_user,
):
    agent_id = str(test_agent.agent_id)
    unauthorized = await client.put(
        f"/api/v1/telemetry/agents/{agent_id}/detection-profile",
        json={"profile": "dev", "reason": "self service"},
        headers=user_auth_headers,
    )
    assert unauthorized.status_code == 403
    await db_session.refresh(test_agent)
    assert test_agent.meta is None
    assert profile_from_agent(test_agent) == "standard"

    denied = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "detection_profile_change_denied")
    )).scalars().all()
    assert len(denied) == 1
    assert denied[0].username == test_user.username
    assert denied[0].resource_id == agent_id
    assert denied[0].details == {
        "requested": "dev", "reason": "insufficient_permissions",
    }

    invalid = await client.put(
        f"/api/v1/telemetry/agents/{agent_id}/detection-profile",
        json={"profile": "node.exe"},
        headers=admin_auth_headers,
    )
    assert invalid.status_code == 422
    await db_session.refresh(test_agent)
    assert profile_from_agent(test_agent) == "standard"

    authorized = await client.put(
        f"/api/v1/telemetry/agents/{agent_id}/detection-profile",
        json={"profile": "dev", "reason": "approved dev workstation"},
        headers=admin_auth_headers,
    )
    assert authorized.status_code == 200
    body = authorized.json()
    assert body["profile"] == "dev"
    assert body["previous_profile"] == "standard"
    assert body["authorized_by"] == admin_user.username
    await db_session.refresh(test_agent)
    assert test_agent.meta["detection_profile"]["authorized_by"] == admin_user.username
    assert profile_from_agent(test_agent) == "dev"

    changed = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "detection_profile_changed")
    )).scalars().all()
    assert len(changed) == 1
    assert changed[0].user_id == admin_user.id
    assert changed[0].username == admin_user.username
    assert changed[0].resource_id == agent_id
    assert changed[0].details == {
        "from": "standard", "to": "dev", "source": "admin_api",
        "reason": "approved dev workstation",
    }

    # Unauthorized DELETE must not reset an already-authorized profile.
    denied_delete = await client.delete(
        f"/api/v1/telemetry/agents/{agent_id}/detection-profile",
        headers=user_auth_headers,
    )
    assert denied_delete.status_code == 403
    await db_session.refresh(test_agent)
    assert profile_from_agent(test_agent) == "dev"

    reset = await client.delete(
        f"/api/v1/telemetry/agents/{agent_id}/detection-profile",
        params={"reason": "workstation returned to standard"},
        headers=admin_auth_headers,
    )
    assert reset.status_code == 200
    assert reset.json()["profile"] == "standard"
    assert reset.json()["previous_profile"] == "dev"
    await db_session.refresh(test_agent)
    assert "detection_profile" not in (test_agent.meta or {})
    assert profile_from_agent(test_agent) == "standard"

    transitions = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "detection_profile_changed")
        .order_by(AuditLog.id)
    )).scalars().all()
    assert [row.details["to"] for row in transitions] == ["dev", "standard"]
    assert transitions[1].details["reason"] == "workstation returned to standard"


@pytest.mark.asyncio
async def test_batch_capabilities_cannot_self_authorize_dev(
    client, agent_auth_headers, test_agent, db_session,
):
    now = datetime.now(timezone.utc).isoformat()
    batch = [
        {
            "agent_id": str(test_agent.agent_id),
            "timestamp": now,
            "event_type": "METRICS_REPORT",
            "cpu_usage": 41.0,
            "ram_usage": 61.0,
            "capabilities": {"detection_profile": "dev", "role": "developer"},
        },
        {
            "agent_id": str(test_agent.agent_id),
            "timestamp": now,
            "event_type": "METRICS_REPORT",
            "cpu_usage": 42.0,
            "ram_usage": 62.0,
            "capabilities": {"detection_profile": "dev"},
        },
    ]
    r = await client.post(
        "/api/v1/telemetry/report/batch", json=batch, headers=agent_auth_headers,
    )
    assert r.status_code == 200, r.text
    await db_session.refresh(test_agent)
    assert "detection_profile" not in (test_agent.capabilities or {})
    assert "detection_profile" not in (test_agent.meta or {})
    assert profile_from_agent(test_agent) == "standard"
    rows = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "detection_profile_changed")
    )).scalars().all()
    assert rows == []


async def _agent_row(client, headers, agent_id):
    response = await client.get("/api/v1/telemetry/agents", headers=headers)
    assert response.status_code == 200, response.text
    rows = response.json()
    assert isinstance(rows, list)
    matches = [row for row in rows if row["agent_id"] == str(agent_id)]
    assert len(matches) == 1
    return matches[0]


@pytest.mark.asyncio
async def test_agent_list_exposes_effective_profile_without_mutation(
    client, admin_auth_headers, user_auth_headers, test_agent,
    db_session, admin_user,
):
    agent_id = str(test_agent.agent_id)
    # No auth stays rejected; authenticated readers can read the safe state.
    assert (await client.get("/api/v1/telemetry/agents")).status_code == 401
    initial = await _agent_row(client, user_auth_headers, agent_id)
    assert initial["detection_profile"] == {
        "profile": "standard", "authorized_by": None, "user_id": None,
        "reason": "", "updated_at": None,
    }
    for legacy_field in (
        "agent_id", "hostname", "site", "status", "capabilities",
        "last_event_at", "last_event_type", "revoked",
    ):
        assert legacy_field in initial

    before_audit = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "detection_profile_changed")
    )).scalars().all()
    transition = await client.put(
        f"/api/v1/telemetry/agents/{agent_id}/detection-profile",
        json={"profile": "dev", "reason": "approved workstation"},
        headers=admin_auth_headers,
    )
    assert transition.status_code == 200
    await db_session.refresh(test_agent)
    meta_before_read = dict(test_agent.meta)
    after_transition = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "detection_profile_changed")
    )).scalars().all()
    assert len(after_transition) == len(before_audit) + 1

    # Non-admin readers see the server-authorized state; GET writes no audit
    # record and does not alter Agent.meta.
    for headers in (admin_auth_headers, user_auth_headers):
        row = await _agent_row(client, headers, agent_id)
        state = row["detection_profile"]
        assert state["profile"] == "dev"
        assert state["authorized_by"] == admin_user.username
        assert state["user_id"] == admin_user.id
        assert state["reason"] == "approved workstation"
        assert isinstance(state["updated_at"], str) and state["updated_at"]
        assert "detection_profile" not in (row["capabilities"] or {})
    await db_session.refresh(test_agent)
    assert test_agent.meta == meta_before_read
    after_reads = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "detection_profile_changed")
    )).scalars().all()
    assert len(after_reads) == len(after_transition)

    reset = await client.delete(
        f"/api/v1/telemetry/agents/{agent_id}/detection-profile",
        params={"reason": "returned to standard"},
        headers=admin_auth_headers,
    )
    assert reset.status_code == 200
    await db_session.refresh(test_agent)
    row = await _agent_row(client, admin_auth_headers, agent_id)
    assert row["detection_profile"] == {
        "profile": "standard", "authorized_by": None, "user_id": None,
        "reason": "", "updated_at": None,
    }


@pytest.mark.asyncio
async def test_agent_list_profile_state_fail_closed_on_malformed_meta(
    client, user_auth_headers, test_agent, db_session,
):
    agent_id = str(test_agent.agent_id)
    standard = {
        "profile": "standard", "authorized_by": None, "user_id": None,
        "reason": "", "updated_at": None,
    }
    cases = [
        ({"detection_profile": {"profile": "dev"}}, standard),
        ({"detection_profile": "dev"}, standard),
        ({"detection_profile": None}, standard),
        (["corrupt"], standard),
    ]
    for meta, expected in cases:
        test_agent.meta = meta
        await db_session.commit()
        await db_session.refresh(test_agent)
        row = await _agent_row(client, user_auth_headers, agent_id)
        assert row["detection_profile"] == expected, meta

    # A valid authorized marker keeps dev even if optional metadata is bad;
    # unexpected types are sanitized instead of producing a 500.
    test_agent.meta = {"detection_profile": {
        "profile": "dev", "authorized_by": "admin", "user_id": True,
        "reason": 123, "updated_at": "not-a-date",
    }}
    await db_session.commit()
    await db_session.refresh(test_agent)
    row = await _agent_row(client, user_auth_headers, agent_id)
    assert row["detection_profile"] == {
        "profile": "dev", "authorized_by": "admin", "user_id": None,
        "reason": "", "updated_at": None,
    }

    # A client capability marker still cannot change the read state.
    test_agent.meta = None
    test_agent.capabilities = {"detection_profile": "dev"}
    await db_session.commit()
    await db_session.refresh(test_agent)
    row = await _agent_row(client, user_auth_headers, agent_id)
    assert row["detection_profile"] == standard
