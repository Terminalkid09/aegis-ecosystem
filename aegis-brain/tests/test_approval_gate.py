"""Gate di approvazione per azioni playbook/remediation ad alto impatto.

Nessuna remediation reale: `_execute_action` e l'invio comandi sono sostituiti
con fake. Verifica che il default sia raccomandato, che l'auto opt-in valga
solo per azioni low/medium reversibili, e che ogni decisione sia auditata.
"""
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.database.models import AuditLog, PlaybookExecution, RemediationAction
from app.services import alert_lifecycle, playbook_engine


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
        self.commits = 0

    async def execute(self, stmt):
        if "playbook_actions" in str(stmt):
            return _Result(self.actions)
        return _Result(self.playbooks)

    async def get(self, model, ident, **kwargs):
        for obj in self.added:
            if isinstance(obj, model) and getattr(obj, "id", None) == ident:
                return obj
        return None

    def add(self, obj):
        if getattr(obj, "id", None) is None:
            setattr(obj, "id", self._next_id)
            self._next_id += 1
        self.added.append(obj)

    async def flush(self):
        return None

    async def commit(self):
        self.commits += 1


def _alert():
    return SimpleNamespace(
        id=42, agent_id="11111111-1111-1111-1111-111111111111",
        severity="HIGH", event_type="PROCESS_CREATED", process_name="mimikatz.exe",
        pid=1337, description="test alert",
    )


def _playbook(pb_id=7):
    return SimpleNamespace(
        id=pb_id, name="test-playbook", is_active=True,
        trigger_severity="HIGH", trigger_event_type=None, trigger_process_name=None,
    )


def _action(action_type="kill_process", autonomy="recommended", aid=1):
    return SimpleNamespace(
        id=aid, playbook_id=7, action_type=action_type, target="10.0.0.5",
        params=None, autonomy=autonomy, order=0,
    )


@pytest.fixture()
def engine(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setattr(playbook_engine, "rc", fake)
    executed = []

    async def fake_execute(db, action, alert):
        executed.append((action.action_type, action.autonomy))
        return {
            "status": "queued", "output": "Command queued",
            "command": "KILL_PROCESS" if action.action_type == "kill_process" else action.action_type.upper(),
            "delivery_id": f"d-{len(executed)}",
        }

    monkeypatch.setattr(playbook_engine, "_execute_action", fake_execute)
    return fake, executed


def _audits(db, action):
    return [o for o in db.added if isinstance(o, AuditLog) and o.action == action]


def _execution(db):
    return next(o for o in db.added if isinstance(o, PlaybookExecution))


@pytest.mark.parametrize("action_type,autonomy,decision,reason", [
    ("collect_ioc", "recommended", "require_approval", "default_recommended"),
    ("collect_ioc", "auto", "allow_auto", "explicit_opt_in_reversible_circumscribed"),
    ("quarantine_binary", "auto", "allow_auto", "explicit_opt_in_reversible_circumscribed"),
    ("block_ip_temporal", "auto", "allow_auto", "explicit_opt_in_reversible_circumscribed"),
    ("kill_process", "auto", "require_approval", "action_not_auto_eligible"),
    ("isolate_host", "auto", "require_approval", "action_not_auto_eligible"),
    ("block_ip", "auto", "require_approval", "action_not_auto_eligible"),
    ("eradicate", "auto", "require_approval", "action_not_auto_eligible"),
    ("teleport_host", "auto", "require_approval", "action_not_auto_eligible"),
])
def test_action_autonomy_matrix(action_type, autonomy, decision, reason):
    gate = playbook_engine.evaluate_action_autonomy(action_type, autonomy)
    assert gate["decision"] == decision
    assert gate["reason"] == reason


def test_unknown_action_requires_admin():
    gate = playbook_engine.evaluate_action_autonomy("teleport_host", "auto")
    assert gate["risk"] == "critical"
    assert gate["approver"] == "admin"
    assert gate["reversible"] is False


def test_invalid_autonomy_fails_closed():
    gate = playbook_engine.evaluate_action_autonomy("collect_ioc", "always")
    assert gate["autonomy"] == "recommended"
    assert gate["decision"] == "require_approval"


@pytest.mark.asyncio
@pytest.mark.parametrize("action_type,autonomy", [
    ("kill_process", "auto"),
    ("kill_process", "recommended"),
    ("collect_ioc", "recommended"),
    ("isolate_host", "auto"),
])
async def test_no_execution_without_approval(engine, action_type, autonomy):
    _, executed = engine
    db = FakeDB([_playbook()], [_action(action_type, autonomy)])
    alert = _alert()

    await playbook_engine.check_and_execute_playbooks(db, alert)

    assert executed == [], "nessuna azione deve partire senza opt-in/approvazione"
    execution = _execution(db)
    assert execution.status == "pending_approval"
    assert execution.result["approval"]["decision"] == "pending"
    assert execution.result["approval"]["required_approver"] in ("analyst", "admin")
    requested = _audits(db, "playbook_approval")
    assert len(requested) == 1
    assert requested[0].username == "system"
    assert requested[0].details["event"] == "requested"
    assert requested[0].details["decision"] == "pending"


@pytest.mark.asyncio
async def test_auto_opt_in_reversible_action_runs_and_audits(engine):
    _, executed = engine
    db = FakeDB([_playbook()], [_action("collect_ioc", "auto")])

    await playbook_engine.check_and_execute_playbooks(db, _alert())

    assert executed == [("collect_ioc", "auto")]
    execution = _execution(db)
    assert execution.status == "completed"
    result_audit = _audits(db, "playbook_action_result")
    assert len(result_audit) == 1
    assert result_audit[0].details["decision"] == "auto_opt_in"
    assert result_audit[0].details["actor"]["username"] == "system"
    assert result_audit[0].details["status"] == "completed"


@pytest.mark.asyncio
async def test_authorized_analyst_approval_executes_once_and_audits(engine):
    _, executed = engine
    db = FakeDB([_playbook()], [_action("kill_process", "auto")])
    alert = _alert()
    await playbook_engine.check_and_execute_playbooks(db, alert)
    execution = _execution(db)
    assert executed == []

    await playbook_engine.decide_playbook_execution(
        db, execution.id, "approved", actor_id=2, actor_username="analyst",
        actor_role="analyst", reason="host compromesso", execution=execution, alert=alert,
    )

    assert executed == [("kill_process", "auto")]
    assert execution.status == "completed"
    approval_audits = _audits(db, "playbook_approval")
    decided = [a for a in approval_audits if a.details.get("event") == "decided"]
    assert len(decided) == 1
    assert decided[0].details["decision"] == "approved"
    assert decided[0].details["actor"]["username"] == "analyst"
    assert decided[0].details["reason"] == "host compromesso"
    result = _audits(db, "playbook_action_result")
    assert len(result) == 1
    assert result[0].details["decision"] == "approved"
    assert result[0].details["status"] == "completed"

    # Idempotenza: seconda approvazione identica non esegue e non duplica audit.
    await playbook_engine.decide_playbook_execution(
        db, execution.id, "approved", actor_id=2, actor_username="analyst",
        actor_role="analyst", execution=execution, alert=alert,
    )
    assert executed == [("kill_process", "auto")]
    assert len(_audits(db, "playbook_approval")) == 2
    assert len(_audits(db, "playbook_action_result")) == 1


@pytest.mark.asyncio
async def test_unauthorized_actor_cannot_approve(engine):
    _, executed = engine
    db = FakeDB([_playbook()], [_action("kill_process", "auto")])
    alert = _alert()
    await playbook_engine.check_and_execute_playbooks(db, alert)
    execution = _execution(db)

    with pytest.raises(playbook_engine.PlaybookApprovalPermissionError):
        await playbook_engine.decide_playbook_execution(
            db, execution.id, "approved", actor_id=3, actor_username="viewer",
            actor_role="viewer", execution=execution, alert=alert,
        )

    assert executed == []
    assert execution.status == "pending_approval"
    assert len([a for a in _audits(db, "playbook_approval") if a.details.get("event") == "decided"]) == 0


@pytest.mark.asyncio
async def test_unknown_action_requires_admin_not_analyst(engine):
    _, executed = engine
    db = FakeDB([_playbook()], [_action("teleport_host", "auto")])
    alert = _alert()
    await playbook_engine.check_and_execute_playbooks(db, alert)
    execution = _execution(db)
    assert execution.result["approval"]["required_approver"] == "admin"

    with pytest.raises(playbook_engine.PlaybookApprovalPermissionError):
        await playbook_engine.decide_playbook_execution(
            db, execution.id, "approved", actor_id=2, actor_username="analyst",
            actor_role="analyst", execution=execution, alert=alert,
        )
    assert executed == []
    await playbook_engine.decide_playbook_execution(
        db, execution.id, "approved", actor_id=1, actor_username="admin",
        actor_role="admin", execution=execution, alert=alert,
    )
    assert len(executed) == 1


@pytest.mark.asyncio
async def test_reject_leaves_no_execution_and_is_idempotent(engine):
    _, executed = engine
    db = FakeDB([_playbook()], [_action("kill_process", "auto")])
    alert = _alert()
    await playbook_engine.check_and_execute_playbooks(db, alert)
    execution = _execution(db)

    await playbook_engine.decide_playbook_execution(
        db, execution.id, "rejected", actor_id=2, actor_username="analyst",
        actor_role="analyst", reason="falso positivo", execution=execution, alert=alert,
    )
    assert execution.status == "rejected"
    assert executed == []
    decided = [a for a in _audits(db, "playbook_approval") if a.details.get("event") == "decided"]
    assert len(decided) == 1
    assert decided[0].details["decision"] == "rejected"
    assert decided[0].details["actor"]["username"] == "analyst"

    await playbook_engine.decide_playbook_execution(
        db, execution.id, "rejected", actor_id=2, actor_username="analyst",
        actor_role="analyst", execution=execution, alert=alert,
    )
    assert len([a for a in _audits(db, "playbook_approval") if a.details.get("event") == "decided"]) == 1

    with pytest.raises(playbook_engine.PlaybookApprovalStateError):
        await playbook_engine.decide_playbook_execution(
            db, execution.id, "approved", actor_id=2, actor_username="analyst",
            actor_role="analyst", execution=execution, alert=alert,
        )
    assert executed == []


@pytest.mark.asyncio
async def test_unverified_outcome_still_blocks_alert_closure(engine):
    _, executed = engine
    db = FakeDB([_playbook()], [_action("kill_process", "auto")])
    alert = _alert()
    await playbook_engine.check_and_execute_playbooks(db, alert)
    execution = _execution(db)
    await playbook_engine.decide_playbook_execution(
        db, execution.id, "approved", actor_id=2, actor_username="analyst",
        actor_role="analyst", execution=execution, alert=alert,
    )

    rem = next(o for o in db.added if isinstance(o, RemediationAction))
    assert rem.status == "queued", "l'approvazione accoda soltanto, non verifica"
    records = [{"id": rem.id, "alert_id": rem.alert_id, "action": rem.action,
                "status": rem.status, "verified": alert_lifecycle.is_verified_remediation_status(rem.status)}]
    assert len(alert_lifecycle.remediation_blockers(records)) == 1
    assert not alert_lifecycle.is_verified_remediation_status(rem.status)


@pytest.mark.asyncio
async def test_rule_auto_remediation_reject_and_unauthorized(monkeypatch):
    send = AsyncMock()
    monkeypatch.setattr("app.services.telemetry_service.send_command_to_agent", send)
    db = FakeDB([], [])
    alert = SimpleNamespace(id=9, pid=10, process_name="x.exe")
    rem = SimpleNamespace(
        id=5, alert_id=9, agent_id="11111111-1111-1111-1111-111111111111",
        action="kill_process", target="x.exe", status="pending_approval", details="",
    )

    with pytest.raises(playbook_engine.PlaybookApprovalPermissionError):
        await playbook_engine.decide_rule_auto_remediation(
            db, 5, "approved", actor_id=3, actor_username="viewer",
            actor_role="viewer", remediation=rem, alert=alert,
        )
    assert rem.status == "pending_approval"
    send.assert_not_awaited()

    await playbook_engine.decide_rule_auto_remediation(
        db, 5, "rejected", actor_id=2, actor_username="analyst",
        actor_role="analyst", reason="non autorizzato", remediation=rem, alert=alert,
    )
    assert rem.status == "rejected"
    send.assert_not_awaited()
    audits = _audits(db, "auto_remediation_approval")
    assert len(audits) == 1
    assert audits[0].details["decision"] == "rejected"
    assert audits[0].details["actor"]["username"] == "analyst"


@pytest.mark.asyncio
async def test_repeated_playbook_decision_still_requires_role(engine):
    _, executed = engine
    db = FakeDB([_playbook()], [_action("teleport_host", "auto")])
    alert = _alert()
    await playbook_engine.check_and_execute_playbooks(db, alert)
    execution = _execution(db)

    await playbook_engine.decide_playbook_execution(
        db, execution.id, "approved", actor_id=1, actor_username="admin",
        actor_role="admin", execution=execution, alert=alert,
    )
    assert len(executed) == 1

    # Un analyst non puo' ripetere una decisione che richiede admin.
    with pytest.raises(playbook_engine.PlaybookApprovalPermissionError):
        await playbook_engine.decide_playbook_execution(
            db, execution.id, "approved", actor_id=2, actor_username="analyst",
            actor_role="analyst", execution=execution, alert=alert,
        )
    assert len(executed) == 1


@pytest.mark.asyncio
async def test_repeated_rule_decision_still_requires_role(monkeypatch):
    send = AsyncMock()
    monkeypatch.setattr("app.services.telemetry_service.send_command_to_agent", send)
    db = FakeDB([], [])
    alert = SimpleNamespace(id=9, pid=10, process_name="x.exe")
    rem = SimpleNamespace(
        id=5, alert_id=9, agent_id="11111111-1111-1111-1111-111111111111",
        action="teleport_host", target="x.exe", status="pending_approval", details="",
    )
    await playbook_engine.decide_rule_auto_remediation(
        db, 5, "rejected", actor_id=1, actor_username="admin",
        actor_role="admin", remediation=rem, alert=alert,
    )
    assert rem.status == "rejected"
    with pytest.raises(playbook_engine.PlaybookApprovalPermissionError):
        await playbook_engine.decide_rule_auto_remediation(
            db, 5, "rejected", actor_id=2, actor_username="analyst",
            actor_role="analyst", remediation=rem, alert=alert,
        )
    send.assert_not_awaited()


def test_ack_picker_ignores_pending_rejected_and_wrong_action():
    from app.api.v1.telemetry import _pick_remediation_for_ack

    def row(action, status, rid):
        return SimpleNamespace(id=rid, action=action, status=status)

    assert _pick_remediation_for_ack([row("kill_process", "pending_approval", 1)], "KILL_PROCESS") is None
    assert _pick_remediation_for_ack([row("kill_process", "rejected", 2)], "KILL_PROCESS") is None
    assert _pick_remediation_for_ack([row("isolate_host", "queued", 3)], "KILL_PROCESS") is None
    assert _pick_remediation_for_ack([row("kill_process", "queued", 4)], "UNKNOWN_CMD") is None
    picked = _pick_remediation_for_ack([row("kill_process", "queued", 5)], "KILL_PROCESS")
    assert picked.id == 5


@pytest.mark.asyncio
async def test_rule_auto_remediation_without_pid_fails_without_queueing(monkeypatch):
    """Approvare un kill senza PID non deve lasciare la remediation in queued."""
    send = AsyncMock()
    monkeypatch.setattr("app.services.telemetry_service.send_command_to_agent", send)
    db = FakeDB([], [])
    alert = SimpleNamespace(id=9, pid=None, process_name="x.exe")
    rem = SimpleNamespace(
        id=5, alert_id=9, agent_id="11111111-1111-1111-1111-111111111111",
        action="kill_process", target="x.exe", status="pending_approval", details="",
    )
    await playbook_engine.decide_rule_auto_remediation(
        db, 5, "approved", actor_id=2, actor_username="analyst",
        actor_role="analyst", reason="ok", remediation=rem, alert=alert,
    )
    assert rem.status == "failed"
    assert "No PID available" in rem.details
    send.assert_not_awaited()
    audits = _audits(db, "auto_remediation_approval")
    assert len(audits) == 1
    assert audits[0].details["decision"] == "approved"
    assert audits[0].details["result_status"] == "failed"
    assert audits[0].details["delivery_id"] is None

    # Replay idempotente: nessun nuovo invio ne' nuova voce di audit.
    await playbook_engine.decide_rule_auto_remediation(
        db, 5, "approved", actor_id=2, actor_username="analyst",
        actor_role="analyst", reason="ok", remediation=rem, alert=alert,
    )
    assert rem.status == "failed"
    send.assert_not_awaited()
    assert len(_audits(db, "auto_remediation_approval")) == 1
