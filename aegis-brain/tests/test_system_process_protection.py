"""Verified OS-process baseline: noise suppression and destructive-action guards."""
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.database.models import AuditLog, RemediationAction
from app.services import redis_consumer, telemetry_service
from app.services.playbook_engine import _execute_action, decide_rule_auto_remediation
from app.services.system_processes import (
    classify_system_process,
    protected_action_block,
    should_suppress_alert,
)
from app.rules.heuristic_engine import HeuristicEngine
from app.api.schemas.common import EventSchema
from datetime import datetime, timezone


def _alert(**kw):
    values = dict(
        id=1, agent_id="11111111-1111-1111-1111-111111111111",
        severity="HIGH", pid=808, parent_pid=4,
        process_name="svchost.exe", event_type="PROCESS_CREATED",
        process_path=r"C:\Windows\System32\svchost.exe",
        parent_process_name="services.exe",
        description="service host activity", evidence=None, is_resolved=False,
    )
    values.update(kw)
    return SimpleNamespace(**values)


class _FakeDB:
    def __init__(self):
        self.added = []
        self.commits = 0

    def add(self, obj):
        self.added.append(obj)

    async def flush(self):
        return None

    async def commit(self):
        self.commits += 1


def test_classifier_protects_only_trusted_baseline():
    ok = classify_system_process(
        "svchost.exe", r"C:\Windows\System32\svchost.exe",
        parent_process_name="services.exe", user="NT AUTHORITY\\SYSTEM",
        command_line="svchost.exe -k netsvcs -p",
    )
    assert ok["protected"] is True and ok["reason"] == "trusted_system_baseline"

    renamed = classify_system_process(
        "svchost.exe", r"C:\Users\vic\AppData\Local\Temp\svchost.exe",
        parent_process_name="services.exe",
    )
    assert renamed["protected"] is False
    assert renamed["reason"] == "untrusted_process_path"

    bad_parent = classify_system_process(
        "svchost.exe", r"C:\Windows\System32\svchost.exe",
        parent_process_name="cmd.exe",
    )
    assert bad_parent["protected"] is False and bad_parent["reason"] == "unexpected_parent"

    abuse_cmd = classify_system_process(
        "svchost.exe", r"C:\Windows\System32\svchost.exe",
        parent_process_name="services.exe",
        command_line="svchost.exe -k netsvcs -enc SQBFAFgA",
    )
    assert abuse_cmd["protected"] is False
    assert abuse_cmd["reason"] == "suspicious_command_line"

    mismatch = classify_system_process(
        "svchost.exe", r"C:\Windows\System32\notepad.exe",
        parent_process_name="services.exe",
    )
    assert mismatch["protected"] is False and mismatch["reason"] == "path_name_mismatch"

    linux_ok = classify_system_process("systemd", "/lib/systemd/systemd", user="root")
    assert linux_ok["protected"] is True
    linux_fake = classify_system_process("systemd", "/tmp/systemd", user="root")
    assert linux_fake["protected"] is False


def test_alert_suppression_does_not_hide_abuse_of_system_binary():
    benign = _alert()
    assert should_suppress_alert(benign) is True
    assert protected_action_block(benign, "kill_process_tree")

    fake_path = _alert(process_path=r"C:\Users\vic\AppData\Local\Temp\svchost.exe")
    assert should_suppress_alert(fake_path) is False
    assert protected_action_block(fake_path, "kill_process") is None

    suspicious_evidence = _alert(evidence={"rules": [{"description": "Known attack tool mimikatz"}]})
    assert should_suppress_alert(suspicious_evidence) is False

    bad_parent = _alert(parent_process_name="cmd.exe")
    assert should_suppress_alert(bad_parent) is False


@pytest.mark.asyncio
async def test_ingestion_skip_suppresses_only_verified_system_alert():
    benign = _alert()
    assert await telemetry_service._skip_new_alert(benign.agent_id, benign) is True
    fake = _alert(process_path=r"C:\Temp\svchost.exe")
    assert await telemetry_service._skip_new_alert(fake.agent_id, fake) is False


@pytest.mark.asyncio
async def test_heuristic_and_redis_paths_skip_verified_system_event():
    event = EventSchema(
        agent_id="11111111-1111-1111-1111-111111111111",
        timestamp=datetime.now(timezone.utc), event_type="PROCESS_CREATED",
        process_name="svchost.exe", process_path=r"C:\Windows\System32\svchost.exe",
        parent_process_name="services.exe", user="NT AUTHORITY\\SYSTEM",
        command_line="svchost.exe -k netsvcs -p", os="Windows",
    )
    result = await HeuristicEngine().analyze(event)
    assert result.is_threat is False
    consumer = redis_consumer.RedisConsumer.__new__(redis_consumer.RedisConsumer)
    consumer._get_agent_uuid = lambda _id: "11111111-1111-1111-1111-111111111111"
    created = await consumer._process_security_event(None, event)
    assert created == []

    abuse = EventSchema(
        agent_id="11111111-1111-1111-1111-111111111111",
        timestamp=datetime.now(timezone.utc), event_type="PROCESS_CREATED",
        process_name="svchost.exe", process_path=r"C:\Windows\System32\svchost.exe",
        parent_process_name="services.exe", user="NT AUTHORITY\\SYSTEM",
        command_line="powershell -c mimikatz sekurlsa::logonpasswords", os="Windows",
    )
    assert (await HeuristicEngine().analyze(abuse)).is_threat is True


@pytest.mark.asyncio
@pytest.mark.parametrize("action_type", [
    "kill_process", "kill_process_tree", "quarantine_binary", "remove_persistence",
])
async def test_playbook_execute_action_refuses_protected_process(action_type):
    alert = _alert()
    action = SimpleNamespace(action_type=action_type, target="svchost.exe", params=None)
    result = await _execute_action(None, action, alert)
    assert result["status"] == "blocked"
    assert "protected_system_process" in result["output"]


@pytest.mark.asyncio
async def test_approved_remediation_refuses_protected_process(monkeypatch):
    send = AsyncMock()
    monkeypatch.setattr(telemetry_service, "send_command_to_agent", send)
    db = _FakeDB()
    alert = _alert()
    rem = SimpleNamespace(
        id=5, alert_id=alert.id, agent_id=alert.agent_id,
        action="kill_process_tree", target="svchost.exe",
        status="pending_approval", details="",
    )
    await decide_rule_auto_remediation(
        db, 5, "approved", actor_id=1, actor_username="analyst",
        actor_role="analyst", remediation=rem, alert=alert,
    )
    assert rem.status == "blocked"
    assert "protected_system_process" in rem.details
    send.assert_not_awaited()
    audits = [o for o in db.added if isinstance(o, AuditLog)]
    assert audits and audits[-1].details["result_status"] == "blocked"


@pytest.mark.asyncio
async def test_redis_auto_remediation_refuses_protected_process(monkeypatch):
    send = AsyncMock()
    monkeypatch.setattr(telemetry_service, "send_command_to_agent", send)
    db = _FakeDB()
    consumer = redis_consumer.RedisConsumer.__new__(redis_consumer.RedisConsumer)
    consumer._get_agent_uuid = lambda _id: "11111111-1111-1111-1111-111111111111"
    event = SimpleNamespace(
        agent_id="11111111-1111-1111-1111-111111111111",
        process_name="svchost.exe", ip_address=None, pid=808,
    )
    analysis = SimpleNamespace(auto_remediation="kill_process")
    alert = _alert()
    await consumer._execute_auto_remediation(db, alert, analysis, event)
    send.assert_not_awaited()
    rem = next(o for o in db.added if isinstance(o, RemediationAction))
    assert rem.status == "blocked"
    assert "protected_system_process" in rem.details
