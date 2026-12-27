"""Concorrenza reale PostgreSQL per l'attestazione remediation.

Richiede PostgreSQL (disposable): i lock ``SELECT ... FOR UPDATE`` non sono
riproducibili su SQLite. Le richieste passano dall'app senza override di
``get_db``, quindi ogni richiesta usa una sessione indipendente.
"""
from datetime import datetime, timezone
import uuid

import httpx
import pytest
from sqlalchemy import delete, func, select

from app.core.security import create_access_token, hash_password
from app.database.connection import AsyncSessionLocal
from app.database.models import Agent, Alert, AuditLog, RemediationAction, User
from tests.attestation_helpers import attestation_evidence

pytestmark = pytest.mark.asyncio


async def _seed():
    suffix = uuid.uuid4().hex[:8]
    async with AsyncSessionLocal() as db:
        agent = Agent(
            agent_id=uuid.uuid4(), hostname=f"pg-conc-{suffix}", os_type="linux",
            agent_type="unified", device_token_hash=hash_password("agent-secret"),
            last_seen=datetime.now(timezone.utc),
        )
        admin = User(
            username=f"conc-admin-{suffix}", email=f"conc-admin-{suffix}@example.com",
            password_hash=hash_password("testpass123"), role="admin", active=True,
        )
        analyst = User(
            username=f"conc-analyst-{suffix}", email=f"conc-analyst-{suffix}@example.com",
            password_hash=hash_password("testpass123"), role="analyst", active=True,
        )
        db.add_all([agent, admin, analyst])
        await db.flush()
        alerts = []
        remediations = []
        for index in range(3):
            alert = Alert(
                agent_id=agent.agent_id, severity="HIGH", pid=4242 + index,
                process_name=f"evil-{index}.exe", event_type="PROCESS_CREATED",
                description="concurrency test alert",
            )
            db.add(alert)
            await db.flush()
            rem = RemediationAction(
                alert_id=alert.id, agent_id=agent.agent_id,
                action="kill_process", target=str(alert.pid), status="ack_ok",
            )
            db.add(rem)
            await db.flush()
            alerts.append(alert)
            remediations.append(rem)
        await db.commit()
        data = {
            "agent_id": agent.agent_id,
            "admin_id": admin.id,
            "analyst_id": analyst.id,
            "alerts": alerts,
            "remediations": remediations,
            "admin_headers": {
                "Authorization": "Bearer " + create_access_token(
                    subject=str(admin.id), role=admin.role
                )[0]
            },
            "analyst_headers": {
                "Authorization": "Bearer " + create_access_token(
                    subject=str(analyst.id), role=analyst.role
                )[0]
            },
        }
        return data


async def _cleanup(data):
    async with AsyncSessionLocal() as db:
        alert_ids = [a.id for a in data["alerts"]]
        rem_ids = [r.id for r in data["remediations"]]
        await db.execute(
            delete(AuditLog).where(
                (AuditLog.resource == "alert")
                & (AuditLog.resource_id.in_([str(aid) for aid in alert_ids]))
            )
        )
        await db.execute(delete(RemediationAction).where(RemediationAction.id.in_(rem_ids)))
        await db.execute(delete(Alert).where(Alert.id.in_(alert_ids)))
        await db.execute(delete(Agent).where(Agent.agent_id == data["agent_id"]))
        await db.execute(
            delete(User).where(User.id.in_([data["admin_id"], data["analyst_id"]]))
        )
        await db.commit()


async def _count_audits(action, alert_id=None):
    async with AsyncSessionLocal() as db:
        stmt = select(func.count(AuditLog.id)).where(AuditLog.action == action)
        if alert_id is not None:
            stmt = stmt.where(AuditLog.resource_id == str(alert_id))
        return int(await db.scalar(stmt) or 0)


async def test_concurrent_attestation_serializes_and_same_replay_is_idempotent():
    from app.main import app

    data = await _seed()
    try:
        rem = data["remediations"][0]
        evidence = attestation_evidence(rem)
        payload = {
            "outcome": "attested",
            "reason": "concurrent identical attestation",
            "evidence": evidence,
        }
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            r1, r2 = await _gather(
                ac.post(
                    f"/api/v1/telemetry/remediations/{rem.id}/verify",
                    headers=data["admin_headers"], json=payload,
                ),
                ac.post(
                    f"/api/v1/telemetry/remediations/{rem.id}/verify",
                    headers=data["admin_headers"], json=payload,
                ),
            )
        assert sorted([r1.status_code, r2.status_code]) == [200, 200], (r1.text, r2.text)
        bodies = [r1.json(), r2.json()]
        assert sorted(body["idempotent"] for body in bodies) == [False, True]
        assert all(body["status"] == "operator_attested" for body in bodies)
        assert all(body["verified"] is False and body["attested"] is True for body in bodies)
        assert await _count_audits("remediation_outcome_attested", data["alerts"][0].id) == 1
        assert await _count_audits("remediation_outcome_verify_refused", data["alerts"][0].id) == 0
    finally:
        await _cleanup(data)


async def test_concurrent_different_evidence_or_actor_has_single_winner():
    from app.main import app

    data = await _seed()
    try:
        rem = data["remediations"][1]
        alert = data["alerts"][1]
        evidence_admin = attestation_evidence(rem, observed_state="state-from-admin")
        evidence_analyst = attestation_evidence(rem, observed_state="state-from-analyst")
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            r1, r2 = await _gather(
                ac.post(
                    f"/api/v1/telemetry/remediations/{rem.id}/verify",
                    headers=data["admin_headers"],
                    json={"outcome": "attested", "reason": "admin observation",
                          "evidence": evidence_admin},
                ),
                ac.post(
                    f"/api/v1/telemetry/remediations/{rem.id}/verify",
                    headers=data["analyst_headers"],
                    json={"outcome": "attested", "reason": "analyst observation",
                          "evidence": evidence_analyst},
                ),
            )
        assert sorted([r1.status_code, r2.status_code]) == [200, 409], (r1.text, r2.text)
        winner = r1.json() if r1.status_code == 200 else r2.json()
        loser = r2 if r1.status_code == 200 else r1
        assert winner["status"] == "operator_attested"
        assert winner["verified"] is False and winner["attested"] is True
        assert "different actor/evidence" in loser.json()["detail"]
        assert await _count_audits("remediation_outcome_attested", alert.id) == 1
        assert await _count_audits("remediation_outcome_verify_refused", alert.id) == 1
        async with AsyncSessionLocal() as db:
            final = await db.get(RemediationAction, rem.id)
            assert final.status == "operator_attested"
            assert (final.details or "").count("[outcome=operator_attested") == 1
    finally:
        await _cleanup(data)


async def test_concurrent_success_and_failure_produce_single_consistent_outcome():
    from app.main import app

    data = await _seed()
    try:
        rem = data["remediations"][2]
        alert = data["alerts"][2]
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            r1, r2 = await _gather(
                ac.post(
                    f"/api/v1/telemetry/remediations/{rem.id}/verify",
                    headers=data["admin_headers"],
                    json={"outcome": "attested", "reason": "concurrent success",
                          "evidence": attestation_evidence(rem)},
                ),
                ac.post(
                    f"/api/v1/telemetry/remediations/{rem.id}/verify",
                    headers=data["admin_headers"],
                    json={"outcome": "failed", "reason": "concurrent failure",
                          "evidence": {"reachable": False}},
                ),
            )
        assert sorted([r1.status_code, r2.status_code]) == [200, 409], (r1.text, r2.text)
        async with AsyncSessionLocal() as db:
            final = await db.get(RemediationAction, rem.id)
            assert final.status in ("operator_attested", "failed")
            marker = final.details or ""
            assert (marker.count("[outcome=operator_attested") + marker.count("[outcome=failed")) == 1
        total_outcomes = (
            await _count_audits("remediation_outcome_attested", alert.id)
            + await _count_audits("remediation_outcome_failed", alert.id)
        )
        assert total_outcomes == 1
        assert await _count_audits("remediation_outcome_verify_refused", alert.id) == 1
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            resolve = await ac.patch(
                f"/api/v1/telemetry/alerts/{alert.id}/resolve",
                headers=data["admin_headers"], json={"resolved": True},
            )
        if final.status == "failed":
            assert resolve.status_code == 409, resolve.text
        else:
            assert resolve.status_code == 200, resolve.text
    finally:
        await _cleanup(data)


async def _gather(*coroutines):
    import asyncio
    return await asyncio.gather(*coroutines)
