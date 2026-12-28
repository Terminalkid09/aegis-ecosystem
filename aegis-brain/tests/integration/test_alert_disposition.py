"""API disposition alert: RBAC, audit, correzione, concorrenza, nessuna suppressione."""
import pytest
from sqlalchemy import func, select

from app.database.models import Alert, AuditLog, Suppression

pytestmark = pytest.mark.asyncio


def _alert(agent_id):
    return Alert(
        agent_id=agent_id, severity="HIGH", pid=4242, process_name="mimikatz.exe",
        event_type="PROCESS_CREATED", description="[SIGMA test] suspicious",
        evidence={"source": "edr", "event_id": "evt-1"},
        is_resolved=False,
    )


async def test_disposition_lifecycle_rbac_audit_and_no_suppression(
    client, admin_auth_headers, user_auth_headers, test_agent, db_session,
):
    alert = _alert(test_agent.agent_id)
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    alert_id = alert.id

    suppressions_before = int(await db_session.scalar(select(func.count(Suppression.id))) or 0)

    # GET iniziale: nessuna disposition
    r = await client.get(f"/api/v1/telemetry/alerts/{alert_id}/disposition",
                         headers=admin_auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["disposition"] is None
    assert r.json()["revision"] == 0

    # Viewer/legacy user non può classificare
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_id}/disposition",
        json={"disposition": "true_positive", "reason": "confirmed credential access"},
        headers=user_auth_headers)
    assert r.status_code == 403

    # Disposition valida con evidenza contenente un segreto (da redigere)
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_id}/disposition",
        json={
            "disposition": "true positive",
            "reason": "confirmed credential access",
            "evidence": {"event_id": "evt-1", "token": "supersecret"},
            "expected_revision": 0,
        },
        headers=admin_auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["disposition"] == "true_positive"
    assert body["revision"] == 1
    assert body["changed"] is True
    assert body["actor"]["username"] == "admin"
    assert body["evidence"]["token"] == "<redacted>"
    assert body["decided_at"]

    # Replay identico: idempotente, nessuna nuova revisione/audit
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_id}/disposition",
        json={
            "disposition": "true_positive",
            "reason": "confirmed credential access",
            "evidence": {"event_id": "evt-1", "token": "supersecret"},
            "expected_revision": 1,
        },
        headers=admin_auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["revision"] == 1
    assert r.json()["changed"] is False
    assert r.json()["idempotent"] is True

    # Correzione con revisione attesa corretta
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_id}/disposition",
        json={
            "disposition": "false_positive",
            "reason": "synthetic lab command",
            "expected_revision": 1,
        },
        headers=admin_auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["disposition"] == "false_positive"
    assert body["previous_disposition"] == "true_positive"
    assert body["revision"] == 2
    assert body["correction"] is True

    # Revisione obsoleta: 409, nessuna modifica
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_id}/disposition",
        json={
            "disposition": "inconclusive",
            "reason": "stale write",
            "expected_revision": 1,
        },
        headers=admin_auth_headers)
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["current_revision"] == 2

    # Input non validi
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_id}/disposition",
        json={"disposition": "benign", "reason": "valid reason"},
        headers=admin_auth_headers)
    assert r.status_code == 422
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_id}/disposition",
        json={"disposition": "true_positive", "reason": "x"},
        headers=admin_auth_headers)
    assert r.status_code == 422
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert_id}/disposition",
        json={"disposition": "true_positive", "reason": "valid reason",
              "evidence": {f"k{i}": "v" * 200 for i in range(60)}},
        headers=admin_auth_headers)
    assert r.status_code == 422

    # Disposition visibile su lista e dettaglio alert, resolve invariato
    r = await client.get("/api/v1/telemetry/alerts", headers=admin_auth_headers)
    assert r.status_code == 200
    listed = next(a for a in r.json() if a["id"] == alert_id)
    assert listed["disposition"]["disposition"] == "false_positive"
    assert listed["is_resolved"] is False

    detail = await client.get(f"/api/v1/telemetry/alerts/{alert_id}",
                              headers=admin_auth_headers)
    assert detail.status_code == 200
    assert detail.json()["disposition"]["revision"] == 2
    assert detail.json()["is_resolved"] is False

    # Audit completo: 2 voci di disposition (creazione + correzione), nessun
    # effetto su suppressioni, regole o stato risolto.
    rows = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "alert_disposition",
            AuditLog.resource == "alert",
            AuditLog.resource_id == str(alert_id),
        ).order_by(AuditLog.id.asc())
    )).scalars().all()
    assert len(rows) == 2
    assert rows[0].details["disposition"] == "true_positive"
    assert rows[1].details["disposition"] == "false_positive"
    assert rows[1].details["correction"] is True
    assert rows[1].details["suppression_created"] is False
    assert rows[0].username == "admin"
    assert rows[1].details["evidence"] is None

    suppressions_after = int(await db_session.scalar(select(func.count(Suppression.id))) or 0)
    assert suppressions_after == suppressions_before
    await db_session.refresh(alert)
    assert alert.is_resolved is False

    # Alert inesistente
    r = await client.patch(
        "/api/v1/telemetry/alerts/9999999/disposition",
        json={"disposition": "inconclusive", "reason": "not found"},
        headers=admin_auth_headers)
    assert r.status_code == 404
    r = await client.get("/api/v1/telemetry/alerts/9999999/disposition",
                         headers=admin_auth_headers)
    assert r.status_code == 404


async def test_disposition_requires_auth(client, test_agent, db_session):
    alert = _alert(test_agent.agent_id)
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/disposition",
        json={"disposition": "true_positive", "reason": "confirmed"})
    assert r.status_code == 401
