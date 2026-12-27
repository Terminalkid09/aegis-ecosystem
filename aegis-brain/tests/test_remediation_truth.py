"""Verita' della remediation lato Brain: catena, ACK correlato, webhook, auto.

Nessun test esegue comandi su host: si usano DB/Redis reali disposable oppure
fake minimi. Si verifica che lo stato registrato rifletta l'esito reale.
"""
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.database.models import Alert, PlaybookExecution, RemediationAction
from app.services import redis_consumer
from tests.attestation_helpers import attestation_evidence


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


class _Scalars:
    def __init__(self, items):
        self._items = items

    def all(self):
        return self._items


class _Result:
    def __init__(self, items):
        self._items = items

    def scalars(self):
        return _Scalars(self._items)


class FakeDB:
    def __init__(self, playbooks, actions):
        self.playbooks = playbooks
        self.actions = actions
        self.added = []
        self._next_id = 1

    async def execute(self, stmt):
        sql = str(stmt)
        if "playbook_actions" in sql:
            return _Result(self.actions)
        return _Result(self.playbooks)

    def add(self, obj):
        if getattr(obj, "id", None) is None:
            setattr(obj, "id", self._next_id)
            self._next_id += 1
        self.added.append(obj)

    async def flush(self):
        return None

    async def commit(self):
        return None


def _alert(alert_id=42, agent_id="11111111-1111-1111-1111-111111111111"):
    return SimpleNamespace(
        id=alert_id, agent_id=agent_id, severity="HIGH",
        event_type="PROCESS_CREATED", process_name="mimikatz.exe",
        pid=1337, description="test alert",
    )


def _playbook(pb_id=7):
    return SimpleNamespace(
        id=pb_id, name="eradicate", is_active=True,
        trigger_severity="HIGH", trigger_event_type=None, trigger_process_name=None,
    )


def _eradicate_action(pb_id=7):
    return SimpleNamespace(
        id=1, playbook_id=pb_id, action_type="eradicate", target="", params=None, order=0,
    )


@pytest.mark.asyncio
async def test_eradicates_splits_rows_and_never_marks_partial_chain_completed(monkeypatch):
    from app.services import playbook_engine

    fake = FakeRedis()
    monkeypatch.setattr(playbook_engine, "rc", fake)
    outcomes = ["queued", "queued", "failed", "queued", "queued"]
    sent = []

    async def fake_send(agent_id, command, *, delivery_id=None):
        import uuid
        delivery_id = delivery_id or uuid.uuid4().hex
        status = outcomes[len(sent)]
        sent.append((command["command"], delivery_id))
        return {
            "status": status, "output": f"{status} {command['command']}",
            "command": command["command"], "delivery_id": delivery_id,
        }

    monkeypatch.setattr(playbook_engine, "_send_agent_command", fake_send)
    db = FakeDB([_playbook()], [_eradicate_action()])
    alert = _alert()

    await playbook_engine.check_and_execute_playbooks(db, alert)
    execution = next(o for o in db.added if isinstance(o, PlaybookExecution))
    assert execution.status == "pending_approval", "high/critical non deve partire senza approvazione"
    assert sent == []

    await playbook_engine.decide_playbook_execution(
        db, execution.id, "approved", actor_id=1, actor_username="analyst",
        actor_role="analyst", execution=execution, alert=alert,
    )

    assert execution.status == "failed"
    rems = [o for o in db.added if isinstance(o, RemediationAction)]
    assert [r.action for r in rems] == [
        "collect_ioc", "quarantine_binary", "kill_process_tree",
        "remove_persistence", "verify",
    ]
    assert [r.status for r in rems] == outcomes
    assert len(sent) == 5 and len({d for _, d in sent}) == 5
    for (_, delivery_id), rem in zip(sent, rems):
        key = f"aegis:commands:delivery:{delivery_id}"
        if rem.status == "queued":
            assert json.loads(fake.kv[key])["remediation_id"] == rem.id
        else:
            assert key not in fake.kv, "un comando non accodato non deve avere una mappa ACK"


@pytest.mark.asyncio
async def test_eradicate_all_queued_is_not_a_verified_success(monkeypatch):
    from app.services import playbook_engine

    fake = FakeRedis()
    monkeypatch.setattr(playbook_engine, "rc", fake)

    async def fake_send(agent_id, command, *, delivery_id=None):
        return {"status": "queued", "output": "queued",
                "command": command["command"], "delivery_id": delivery_id or "d"}

    monkeypatch.setattr(playbook_engine, "_send_agent_command", fake_send)
    db = FakeDB([_playbook()], [_eradicate_action()])
    alert = _alert()

    await playbook_engine.check_and_execute_playbooks(db, alert)
    execution = next(o for o in db.added if isinstance(o, PlaybookExecution))
    await playbook_engine.decide_playbook_execution(
        db, execution.id, "approved", actor_id=1, actor_username="analyst",
        actor_role="analyst", execution=execution, alert=alert,
    )

    rems = [o for o in db.added if isinstance(o, RemediationAction)]
    assert rems and all(r.status == "queued" for r in rems)
    assert all(not __import__("app.services.alert_lifecycle", fromlist=["x"]).is_verified_remediation_status(r.status) for r in rems)


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code,expected", [(200, "ack_ok"), (503, "failed")])
async def test_webhook_2xx_is_ack_ok_not_verified_error_is_failed(monkeypatch, status_code, expected):
    import httpx
    from app.services import playbook_engine

    class _Resp:
        def __init__(self, code):
            self.status_code = code
            self.is_success = 200 <= code < 300

    class _Client:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, json=None):
            return _Resp(status_code)

    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    action = SimpleNamespace(action_type="webhook", target="https://example.invalid/hook", params={})
    result = await playbook_engine._execute_action(None, action, _alert())
    assert result["status"] == expected
    assert result["output"] == f"HTTP {status_code}"


@pytest.mark.asyncio
async def test_auto_remediation_unknown_action_is_unsupported_and_sends_nothing(monkeypatch):
    db = FakeDB([], [])
    consumer = redis_consumer.RedisConsumer.__new__(redis_consumer.RedisConsumer)
    consumer._get_agent_uuid = lambda _id: "11111111-1111-1111-1111-111111111111"
    send = AsyncMock()
    monkeypatch.setattr("app.services.telemetry_service.send_command_to_agent", send)
    event = SimpleNamespace(agent_id="11111111-1111-1111-1111-111111111111",
                            process_name="x.exe", ip_address=None, pid=10)
    analysis = SimpleNamespace(auto_remediation="isolate_host")
    alert = SimpleNamespace(id=9)

    await consumer._execute_auto_remediation(db, alert, analysis, event)

    send.assert_not_awaited()
    rem = next(o for o in db.added if isinstance(o, RemediationAction))
    assert rem.status == "unsupported"
    assert "no command sent" in rem.details
    audit = next(o for o in db.added if getattr(o, "action", None) == "auto_remediation")
    assert audit.details["status"] == "unsupported"


@pytest.mark.asyncio
async def test_auto_remediation_high_impact_waits_for_approval(monkeypatch):
    """kill_process e' high/non reversibile: l'opt-in regola non lo esegue."""
    from app.services import playbook_engine

    db = FakeDB([], [])
    consumer = redis_consumer.RedisConsumer.__new__(redis_consumer.RedisConsumer)
    consumer._get_agent_uuid = lambda _id: "11111111-1111-1111-1111-111111111111"
    send = AsyncMock(side_effect=RuntimeError("queue down"))
    monkeypatch.setattr("app.services.telemetry_service.send_command_to_agent", send)
    event = SimpleNamespace(agent_id="11111111-1111-1111-1111-111111111111",
                            process_name="x.exe", ip_address=None, pid=10)
    analysis = SimpleNamespace(auto_remediation="kill_process")
    alert = SimpleNamespace(id=10, pid=10, process_name="x.exe")

    await consumer._execute_auto_remediation(db, alert, analysis, event)

    send.assert_not_awaited()
    rem = next(o for o in db.added if isinstance(o, RemediationAction))
    assert rem.status == "pending_approval"
    assert "Approval required" in rem.details
    audit = next(o for o in db.added if getattr(o, "action", None) == "auto_remediation")
    assert audit.details["decision"] == "pending_approval"
    assert audit.details["risk"] == "high" and audit.details["reversible"] is False

    send = AsyncMock(side_effect=RuntimeError("queue down"))
    monkeypatch.setattr("app.services.telemetry_service.send_command_to_agent", send)
    await playbook_engine.decide_rule_auto_remediation(
        db, rem.id, "approved", actor_id=1, actor_username="analyst",
        actor_role="analyst", remediation=rem, alert=alert,
    )
    send.assert_awaited_once()
    assert rem.status == "failed"
    assert "queue down" in rem.details


@pytest.mark.asyncio
async def test_auto_remediation_queued_binds_delivery_id(monkeypatch):
    from app.services import playbook_engine

    db = FakeDB([], [])
    consumer = redis_consumer.RedisConsumer.__new__(redis_consumer.RedisConsumer)
    consumer._get_agent_uuid = lambda _id: "11111111-1111-1111-1111-111111111111"
    fake_redis = FakeRedis()
    sent = {}

    async def fake_send(agent_id, command, *, delivery_id=None):
        sent["delivery_id"] = delivery_id
        return {"queued": True, "delivery_id": delivery_id}

    monkeypatch.setattr("app.services.telemetry_service.send_command_to_agent", fake_send)
    monkeypatch.setattr("app.services.telemetry_service.redis_client", fake_redis)
    event = SimpleNamespace(agent_id="11111111-1111-1111-1111-111111111111",
                            process_name="x.exe", ip_address=None, pid=10)
    analysis = SimpleNamespace(auto_remediation="kill_process")
    alert = SimpleNamespace(id=11, pid=10, process_name="x.exe")

    await consumer._execute_auto_remediation(db, alert, analysis, event)
    rem = next(o for o in db.added if isinstance(o, RemediationAction))
    assert rem.status == "pending_approval"
    assert sent == {}

    await playbook_engine.decide_rule_auto_remediation(
        db, rem.id, "approved", actor_id=1, actor_username="analyst",
        actor_role="analyst", remediation=rem, alert=alert,
    )
    assert rem.status == "queued"
    mapping = json.loads(fake_redis.kv[f"aegis:commands:delivery:{sent['delivery_id']}"])
    assert mapping == {
        "remediation_id": rem.id, "alert_id": 11,
        "agent_id": "11111111-1111-1111-1111-111111111111",
    }

    # Seconda approvazione: idempotente, nessun secondo comando o audit.
    audit_before = len([o for o in db.added if getattr(o, "action", None) == "auto_remediation_approval"])
    await playbook_engine.decide_rule_auto_remediation(
        db, rem.id, "approved", actor_id=1, actor_username="analyst",
        actor_role="analyst", remediation=rem, alert=alert,
    )
    assert rem.status == "queued"
    assert len([o for o in db.added if getattr(o, "action", None) == "auto_remediation_approval"]) == audit_before


@pytest.mark.asyncio
async def test_ack_with_delivery_id_updates_only_its_row(
    client, admin_auth_headers, agent_auth_headers, db_session, test_agent, monkeypatch
):
    import redis.asyncio as redis
    from app.core.redis_utils import get_redis_url
    from app.services import command_queue

    rc = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        await rc.ping()
    except Exception:
        await rc.aclose()
        pytest.skip("real Redis is required for delivery mapping test")

    async def fake_ack(*args, **kwargs):
        return True

    monkeypatch.setattr(command_queue, "ack_command", fake_ack)
    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", pid=444,
        process_name="x.exe", event_type="PROCESS_CREATED", description="multi ack",
    )
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    rems = []
    for action in ("collect_ioc", "kill_process_tree"):
        rem = RemediationAction(
            alert_id=alert.id, agent_id=test_agent.agent_id, action=action,
            target=str(alert.pid), status="queued",
        )
        db_session.add(rem)
        await db_session.commit()
        await db_session.refresh(rem)
        rems.append(rem)
    deliveries = ["d-collect", "d-kill"]
    try:
        for rem, delivery_id in zip(rems, deliveries):
            assert await command_queue.bind_delivery_remediation(
                rc, delivery_id, remediation_id=rem.id,
                alert_id=alert.id, agent_id=test_agent.agent_id,
            )
        r = await client.post(
            "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
            json={"command": "KILL_PROCESS_TREE", "status": "ok", "delivery_id": "d-kill"},
        )
        assert r.status_code == 200, r.text
        await db_session.refresh(rems[0])
        await db_session.refresh(rems[1])
        assert rems[0].status == "queued"
        assert rems[1].status == "ack_ok"
        r = await client.patch(
            f"/api/v1/telemetry/alerts/{alert.id}/resolve",
            json={"resolved": True}, headers=admin_auth_headers,
        )
        assert r.status_code == 409, "COLLECT_IOC ancora queued deve bloccare il resolve"

        r = await client.post(
            "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
            json={"command": "COLLECT_IOC", "status": "ok", "delivery_id": "d-collect"},
        )
        assert r.status_code == 200, r.text
        await db_session.refresh(rems[0])
        assert rems[0].status == "ack_ok"
        r = await client.patch(
            f"/api/v1/telemetry/alerts/{alert.id}/resolve",
            json={"resolved": True}, headers=admin_auth_headers,
        )
        assert r.status_code == 409, "ACK su entrambi i comandi non basta senza verifica indipendente"
        for rem in rems:
            r = await client.post(
                f"/api/v1/telemetry/remediations/{rem.id}/verify",
                headers=admin_auth_headers,
                json={"outcome": "attested", "reason": "operator confirmed outcome",
                      "evidence": attestation_evidence(rem)},
            )
            assert r.status_code == 200, r.text
            assert r.json()["status"] == "operator_attested"
        r = await client.patch(
            f"/api/v1/telemetry/alerts/{alert.id}/resolve",
            json={"resolved": True}, headers=admin_auth_headers,
        )
        assert r.status_code == 200, r.text
    finally:
        for delivery_id in deliveries:
            await rc.delete(command_queue.delivery_remediation_key(delivery_id))
        await rc.aclose()


@pytest.mark.asyncio
async def test_ack_delivery_owner_mismatch_blocks_heuristic_fallback(
    client, agent_auth_headers, db_session, test_agent, monkeypatch
):
    import uuid
    import redis.asyncio as redis
    from app.core.redis_utils import get_redis_url
    from app.services import command_queue

    rc = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        await rc.ping()
    except Exception:
        await rc.aclose()
        pytest.skip("real Redis is required for delivery mapping test")

    monkeypatch.setattr(command_queue, "ack_command", AsyncMock(return_value=True))
    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", pid=445,
        process_name="x.exe", event_type="PROCESS_CREATED", description="owner mismatch",
    )
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    rem = RemediationAction(
        alert_id=alert.id, agent_id=test_agent.agent_id, action="kill_process",
        target=str(alert.pid), status="queued",
    )
    db_session.add(rem)
    await db_session.commit()
    await db_session.refresh(rem)
    delivery_id = f"d-owner-{uuid.uuid4().hex}"
    try:
        assert await command_queue.bind_delivery_remediation(
            rc, delivery_id, remediation_id=rem.id, alert_id=alert.id,
            agent_id=str(uuid.uuid4()),
        )
        r = await client.post(
            "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
            json={
                "command": "KILL_PROCESS", "status": "ok",
                "alert_id": alert.id, "delivery_id": delivery_id,
            },
        )
        assert r.status_code == 200, r.text
        await db_session.refresh(rem)
        assert rem.status == "queued", "delivery_id di un altro agente non deve aggiornare righe"
    finally:
        await rc.delete(command_queue.delivery_remediation_key(delivery_id))
        await rc.aclose()


@pytest.mark.asyncio
async def test_ack_mapped_row_missing_does_not_fall_back_to_sibling(
    client, agent_auth_headers, db_session, test_agent, monkeypatch
):
    import uuid
    import redis.asyncio as redis
    from app.core.redis_utils import get_redis_url
    from app.services import command_queue

    rc = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        await rc.ping()
    except Exception:
        await rc.aclose()
        pytest.skip("real Redis is required for delivery mapping test")

    monkeypatch.setattr(command_queue, "ack_command", AsyncMock(return_value=True))
    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", pid=446,
        process_name="x.exe", event_type="PROCESS_CREATED", description="missing mapped row",
    )
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)
    rems = []
    for action in ("collect_ioc", "kill_process_tree"):
        rem = RemediationAction(
            alert_id=alert.id, agent_id=test_agent.agent_id, action=action,
            target=str(alert.pid), status="queued",
        )
        db_session.add(rem)
        await db_session.commit()
        await db_session.refresh(rem)
        rems.append(rem)
    delivery_id = f"d-missing-{uuid.uuid4().hex}"
    try:
        assert await command_queue.bind_delivery_remediation(
            rc, delivery_id, remediation_id=999999999, alert_id=alert.id,
            agent_id=str(test_agent.agent_id),
        )
        r = await client.post(
            "/api/v1/telemetry/commands/ack", headers=agent_auth_headers,
            json={
                "command": "KILL_PROCESS_TREE", "status": "ok",
                "alert_id": alert.id, "delivery_id": delivery_id,
            },
        )
        assert r.status_code == 200, r.text
        for rem in rems:
            await db_session.refresh(rem)
            assert rem.status == "queued", "una mappa valida senza riga non deve ricadere sull'euristica"
    finally:
        await rc.delete(command_queue.delivery_remediation_key(delivery_id))
        await rc.aclose()
