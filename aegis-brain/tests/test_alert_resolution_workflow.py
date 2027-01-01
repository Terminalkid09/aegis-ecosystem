"""Evidence-based resolve diagnosis, plan and workflow tests."""
from datetime import datetime, timedelta, timezone
import uuid

import pytest
from sqlalchemy import select

from app.core.security import create_access_token, hash_password
from app.database.models import Alert, AuditLog, RemediationAction, Telemetry, User


async def _mk_alert(db_session, test_agent, **kw):
    values = dict(
        agent_id=test_agent.agent_id,
        severity="HIGH",
        pid=4242,
        process_name="sample.exe",
        event_type="PROCESS_CREATED",
        description="resolution workflow alert",
        timestamp=datetime.now(timezone.utc),
    )
    values.update(kw)
    alert = Alert(**values)
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    return alert


async def _last_audit(db_session, action, resource_id=None):
    rows = await db_session.execute(
        select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id.asc())
    )
    rows = list(rows.scalars().all())
    if resource_id is not None:
        rows = [row for row in rows if row.resource_id == str(resource_id)]
    return rows[-1] if rows else None


async def _role_headers(db_session, role):
    suffix = uuid.uuid4().hex[:8]
    user = User(
        username=f"{role}-{suffix}",
        email=f"{role}-{suffix}@example.com",
        password_hash=hash_password("testpass123"),
        role=role,
        active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    token, _, _ = create_access_token(subject=str(user.id), role=user.role)
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_resolution_plan_detects_duplicate_without_mutating(
    client, admin_auth_headers, db_session, test_agent
):
    now = datetime.now(timezone.utc)
    newer = await _mk_alert(
        db_session, test_agent, process_name="dup.exe", timestamp=now - timedelta(hours=1)
    )
    older = await _mk_alert(
        db_session, test_agent, process_name="dup.exe", timestamp=now - timedelta(hours=2)
    )

    r = await client.get(
        f"/api/v1/telemetry/alerts/{older.id}/resolution-plan",
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    plan = r.json()
    assert plan["is_resolved"] is False
    assert plan["recommendation"] == "close_safe"
    assert f"duplicate_of_alert:{newer.id}" in plan["reasons"]
    assert plan["duplicates"]["canonical_alert_id"] == newer.id
    assert newer.id in plan["duplicates"]["ids"]
    assert any(action["action"] == "close_with_evidence" for action in plan["proposed_actions"])
    assert plan["triage_muted_seconds"] == 0
    assert plan["auto_remediation_attempted"] is False

    await db_session.refresh(older)
    await db_session.refresh(newer)
    assert older.is_resolved is False
    assert newer.is_resolved is False

    r = await client.get(
        f"/api/v1/telemetry/alerts/{newer.id}/resolution-plan",
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["recommendation"] == "manual_review"


@pytest.mark.asyncio
async def test_resolve_workflow_duplicates_dry_run_then_apply(
    client, admin_auth_headers, db_session, test_agent
):
    now = datetime.now(timezone.utc)
    newer = await _mk_alert(
        db_session, test_agent, process_name="same.exe", timestamp=now - timedelta(minutes=30)
    )
    older = await _mk_alert(
        db_session, test_agent, process_name="same.exe", timestamp=now - timedelta(hours=1)
    )

    r = await client.post(
        "/api/v1/telemetry/alerts/resolve-workflow",
        json={"dry_run": True, "scope": "duplicates", "limit": 50},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    preview = r.json()
    assert preview["dry_run"] is True
    assert preview["resolved"] == 0
    eligible_ids = {item["alert_id"] for item in preview["eligible_sample"]}
    assert older.id in eligible_ids
    assert newer.id not in eligible_ids
    await db_session.refresh(older)
    await db_session.refresh(newer)
    assert older.is_resolved is False
    assert newer.is_resolved is False
    audit = await _last_audit(db_session, "resolve_workflow")
    assert audit.details["dry_run"] is True
    assert audit.details["resolved"] == 0

    r = await client.post(
        "/api/v1/telemetry/alerts/resolve-workflow",
        json={"dry_run": False, "scope": "duplicates", "limit": 50,
              "reason": "duplicate of canonical alert"},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    applied = r.json()
    assert applied["dry_run"] is False
    assert applied["resolved"] >= 1
    await db_session.refresh(older)
    await db_session.refresh(newer)
    assert older.is_resolved is True
    assert newer.is_resolved is False

    entry = await _last_audit(db_session, "resolve_alert", older.id)
    assert entry is not None
    assert entry.details["outcome"] == "resolved_workflow"
    assert entry.details["resolution_evidence"]["operator_reason"] == "duplicate of canonical alert"
    assert entry.details["triage_muted_seconds"] == 0
    assert entry.details["process_killed"] is False


@pytest.mark.asyncio
async def test_resolve_workflow_spike_stale_quality_and_blocked(
    client, admin_auth_headers, db_session, test_agent
):
    now = datetime.now(timezone.utc)
    stale = await _mk_alert(
        db_session, test_agent, process_name="stale.exe", timestamp=now - timedelta(hours=100)
    )
    spike = await _mk_alert(
        db_session, test_agent, process_name="system", event_type="statistical_anomaly",
        timestamp=now - timedelta(minutes=30),
        evidence={"metric": "cpu_usage", "value": 96.0, "absolute_threshold": 85.0,
                  "source": "anomaly_engine"},
    )
    db_session.add(Telemetry(
        device_id=test_agent.agent_id, timestamp=now - timedelta(minutes=10),
        cpu_usage=12.0, ram_usage=30.0,
    ))
    still_high = await _mk_alert(
        db_session, test_agent, process_name="system", event_type="statistical_anomaly",
        timestamp=now - timedelta(minutes=30),
        evidence={"metric": "ram_usage", "value": 96.0, "absolute_threshold": 90.0,
                  "source": "anomaly_engine"},
    )
    db_session.add(Telemetry(
        device_id=test_agent.agent_id, timestamp=now - timedelta(minutes=5),
        cpu_usage=10.0, ram_usage=94.0,
    ))
    loopback = await _mk_alert(
        db_session, test_agent, process_name="benign.exe", severity="LOW",
        evidence={"flow_loopback": True, "flow_state": "closed", "flow_bytes": 0},
        timestamp=now - timedelta(minutes=20),
    )
    blocked = await _mk_alert(
        db_session, test_agent, process_name="blocked.exe", timestamp=now - timedelta(hours=100)
    )
    db_session.add(RemediationAction(
        alert_id=blocked.id, agent_id=test_agent.agent_id, action="kill_process",
        target=str(blocked.pid), status="queued",
    ))
    active = await _mk_alert(
        db_session, test_agent, process_name="active.exe", severity="CRITICAL",
        evidence={"confidence": "high"}, timestamp=now - timedelta(minutes=15),
    )
    await db_session.commit()

    r = await client.post(
        "/api/v1/telemetry/alerts/resolve-workflow",
        json={"dry_run": True, "scope": "safe", "older_than_hours": 72, "limit": 100},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    preview = r.json()
    eligible = {item["alert_id"]: item for item in preview["eligible_sample"]}
    assert {stale.id, spike.id, loopback.id} <= set(eligible)
    assert still_high.id not in eligible
    assert blocked.id not in eligible
    assert active.id not in eligible
    assert "telemetry_spike_recovered" in eligible[spike.id]["reasons"]
    assert any(
        reason.startswith("untrusted_detection:") for reason in eligible[loopback.id]["reasons"]
    )

    r = await client.post(
        "/api/v1/telemetry/alerts/resolve-workflow",
        json={"dry_run": False, "scope": "safe", "older_than_hours": 72,
              "limit": 100, "reason": "evidence-based cleanup"},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    for alert, expected in (
        (stale, True), (spike, True), (loopback, True),
        (still_high, False), (blocked, False), (active, False),
    ):
        await db_session.refresh(alert)
        assert alert.is_resolved is expected, alert.process_name


@pytest.mark.asyncio
async def test_resolve_active_risk_requires_confirmation_and_reason(
    client, admin_auth_headers, db_session, test_agent
):
    alert = await _mk_alert(
        db_session, test_agent, process_name="confirmed.exe", severity="CRITICAL",
        evidence={"confidence": "high"},
    )

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 409, r.text
    assert "active risk" in r.json()["detail"]
    await db_session.refresh(alert)
    assert alert.is_resolved is False

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True, "confirm_risk": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 422, r.text

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={
            "resolved": True, "confirm_risk": True,
            "reason": "verified benign by operator",
            "evidence": {"checked": "process tree", "target": "confirmed.exe"},
        },
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["is_resolved"] is True
    assert body["resolution"]["diagnosis"]["active_signals"]
    assert body["resolution"]["operator_evidence_present"] is True

    entry = await _last_audit(db_session, "resolve_alert", alert.id)
    assert entry.details["outcome"] == "resolved"
    assert entry.details["operator_reason"] == "verified benign by operator"
    assert entry.details["operator_evidence"]["checked"] == "process tree"
    assert entry.details["resolution_evidence"]["active_signals"]


@pytest.mark.asyncio
async def test_resolve_workflow_requires_triage_permission(
    client, db_session, test_agent, user_auth_headers
):
    await _mk_alert(
        db_session, test_agent, process_name="stale-rbac.exe",
        timestamp=datetime.now(timezone.utc) - timedelta(hours=100),
    )
    responder_headers = await _role_headers(db_session, "responder")
    for headers in (user_auth_headers, responder_headers):
        r = await client.post(
            "/api/v1/telemetry/alerts/resolve-workflow",
            json={"dry_run": True, "scope": "stale"},
            headers=headers,
        )
        assert r.status_code == 403, r.text
