"""Incident API: assignee validation, assignment audit, constant query count."""
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event, select

from app.main import app

from app.core.security import hash_password
from app.database.models import Alert, AuditLog, Incident, IncidentAlert, User

pytestmark = pytest.mark.asyncio


async def _seed_incidents(db_session, agent_id, count, prefix):
    for i in range(count):
        alert = Alert(
            agent_id=agent_id, severity="HIGH", process_name="cmd.exe",
            event_type="PROCESS_CREATED", description=f"{prefix}-alert-{i}",
            is_resolved=False,
        )
        db_session.add(alert)
        await db_session.flush()
        inc = Incident(
            title=f"{prefix}-incident-{i}", severity="HIGH", status="open",
            agent_id=str(agent_id),
        )
        db_session.add(inc)
        await db_session.flush()
        db_session.add(IncidentAlert(incident_id=inc.id, alert_id=alert.id))
    await db_session.commit()


async def _count_list_queries(db_session, client, headers):
    engine = db_session.sync_session.bind.engine
    statements = []

    def _before(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", _before)
    try:
        response = await client.get("/api/v1/soc/incidents?limit=50", headers=headers)
    finally:
        event.remove(engine, "before_cursor_execute", _before)
    assert response.status_code == 200, response.text
    return len(statements), response.json()["items"]


async def test_incident_assignee_must_be_active_operator_and_assignment_is_audited(
    client, db_session, admin_auth_headers, user_auth_headers, admin_user, test_user
):
    inactive = User(
        username="inactive-analyst", email="inactive@example.com",
        password_hash=hash_password("pass12345"), role="analyst", active=False,
    )
    analyst = User(
        username="active-analyst", email="analyst@example.com",
        password_hash=hash_password("pass12345"), role="analyst", active=True,
    )
    db_session.add_all([inactive, analyst])
    await db_session.commit()
    await db_session.refresh(inactive)
    await db_session.refresh(analyst)

    # Un viewer non può creare incidenti né assegnare.
    r = await client.post(
        "/api/v1/soc/incidents", json={"title": "viewer denied"},
        headers=user_auth_headers,
    )
    assert r.status_code == 403

    # Utente attivo ma non operatore, e analista inattivo: rifiutati.
    for bad_id in (test_user.id, inactive.id, 999999):
        r = await client.post(
            "/api/v1/soc/incidents",
            json={"title": "bad assignee", "assignee_id": bad_id},
            headers=admin_auth_headers,
        )
        assert r.status_code == 400, r.text

    r = await client.post(
        "/api/v1/soc/incidents",
        json={"title": "valid assignee", "assignee_id": analyst.id},
        headers=admin_auth_headers,
    )
    assert r.status_code in (200, 201), r.text
    body = r.json()
    inc_id = body["id"]
    assert body["assignee_id"] == analyst.id
    assert body["assignee"] == analyst.username

    create_audit = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "incident_create",
            AuditLog.resource_id == str(inc_id),
        )
    )).scalars().first()
    assert create_audit is not None
    assert create_audit.details["assignee_id"] == analyst.id
    assert create_audit.details["alerts"] == 0

    # Riassegnazione admin -> audit con previous e flag esplicito.
    r = await client.patch(
        f"/api/v1/soc/incidents/{inc_id}",
        json={"assignee_id": admin_user.id},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["assignee_id"] == admin_user.id
    assign_audit = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "incident_update",
            AuditLog.resource_id == str(inc_id),
        ).order_by(AuditLog.id.desc())
    )).scalars().first()
    assert assign_audit.details["assignee_changed"] is True
    assert assign_audit.details["previous_assignee_id"] == analyst.id
    assert assign_audit.details["assignee_id"] == admin_user.id

    # Assegnatario inattivo via PATCH: 400 e stato invariato.
    r = await client.patch(
        f"/api/v1/soc/incidents/{inc_id}",
        json={"assignee_id": inactive.id},
        headers=admin_auth_headers,
    )
    assert r.status_code == 400
    current = await db_session.get(Incident, inc_id)
    await db_session.refresh(current)
    assert current.assignee_id == admin_user.id

    # Unassign esplicito: changed=True, audit precedente valorizzato.
    r = await client.patch(
        f"/api/v1/soc/incidents/{inc_id}",
        json={"assignee_id": None},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["assignee_id"] is None
    unassign_audit = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "incident_update",
            AuditLog.resource_id == str(inc_id),
        ).order_by(AuditLog.id.desc())
    )).scalars().first()
    assert unassign_audit.details["assignee_changed"] is True
    assert unassign_audit.details["previous_assignee_id"] == admin_user.id
    assert unassign_audit.details["assignee_id"] is None

    # Viewer non può modificare.
    r = await client.patch(
        f"/api/v1/soc/incidents/{inc_id}",
        json={"status": "investigating"},
        headers=user_auth_headers,
    )
    assert r.status_code == 403


async def test_incident_list_is_constant_query_and_preserves_payload(
    client, db_session, admin_auth_headers, admin_user, test_agent
):
    await _seed_incidents(db_session, test_agent.agent_id, 3, "small")
    small_queries, small_items = await _count_list_queries(
        db_session, client, admin_auth_headers
    )
    assert len(small_items) == 3

    await _seed_incidents(db_session, test_agent.agent_id, 10, "large")
    large_queries, items = await _count_list_queries(
        db_session, client, admin_auth_headers
    )

    assert len(items) == 13
    # N+1 era 3/N query (misurato 6 vs 13 con 3 vs 10 incidenti);
    # ora il costo resta costante al crescere del numero di incidenti.
    assert large_queries <= small_queries + 1
    assert small_queries <= 6
    sample = next(i for i in items if i["title"] == "small-incident-0")
    assert sample["alert_count"] == 1
    assert sample["agent_hostname"] == test_agent.hostname
    assert sample["timeline"][0]["description"] == "small-alert-0"
    assert sample["assignee_id"] is None and sample["assignee"] is None


async def test_incident_list_tolerates_non_uuid_agent_id(
    client, db_session, admin_auth_headers
):
    inc = Incident(
        title="kraken incident", severity="HIGH", status="open", agent_id="kraken",
    )
    db_session.add(inc)
    await db_session.commit()
    await db_session.refresh(inc)

    r = await client.get("/api/v1/soc/incidents", headers=admin_auth_headers)

    assert r.status_code == 200, r.text
    row = next(i for i in r.json()["items"] if i["id"] == inc.id)
    assert row["agent_id"] == "kraken"
    assert row["agent_hostname"] is None
    assert row["timeline"] == []


async def test_incident_list_surfaces_db_error_without_false_empty_result(
    client, db_session, admin_auth_headers, monkeypatch
):
    original_execute = db_session.execute
    failed = {"done": False}

    async def flaky_execute(*args, **kwargs):
        statement = str(args[0]) if args else ""
        if "FROM incidents" in statement and not failed["done"]:
            failed["done"] = True
            raise RuntimeError("database unavailable")
        return await original_execute(*args, **kwargs)

    monkeypatch.setattr(db_session, "execute", flaky_execute)

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as calm:
        r = await calm.get("/api/v1/soc/incidents", headers=admin_auth_headers)

    assert r.status_code == 500, r.text
    assert r.json()["detail"] == "Internal server error"
    assert "database unavailable" not in r.text
    # La sessione resta utilizzabile: il guasto transitorio non corrompe lo
    # stato e il successivo fetch restituisce una risposta valida.
    ok = await client.get("/api/v1/soc/incidents", headers=admin_auth_headers)
    assert ok.status_code == 200, ok.text
    assert "items" in ok.json()
