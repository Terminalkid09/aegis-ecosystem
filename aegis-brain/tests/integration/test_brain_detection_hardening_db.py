"""Real PostgreSQL checks for alert dedup and automatic incident correlation."""
from datetime import datetime, timedelta, timezone
import uuid

import pytest
from sqlalchemy import select

from app.database.models import Alert, Incident, IncidentAlert
from app.services import telemetry_service
from app.services.alert_dedup import aggregate_alert, dedup_key_for
from app.services.incident_correlation import correlate_alert_incidents


pytestmark = pytest.mark.asyncio


async def test_aggregate_alert_on_real_db_updates_existing_row(db_session, test_agent):
    agent_id = test_agent.agent_id
    now = datetime.now(timezone.utc)
    key = dedup_key_for("rule", str(agent_id), "svchost.exe",
                        rule_id="AEGIS-S004", file_hash="abcd")
    first = Alert(
        agent_id=agent_id, severity="MEDIUM", process_name="svchost.exe",
        event_type="PROCESS_CREATED", timestamp=now - timedelta(minutes=3),
        description="first occurrence", evidence={"rule_ids": ["AEGIS-S004"]},
    )
    created, aggregated = await aggregate_alert(db_session, agent_id, first, key, timestamp=now - timedelta(minutes=3))
    assert aggregated is False
    db_session.add(created)
    await db_session.commit()
    await db_session.refresh(created)
    alert_id = created.id

    second = Alert(
        agent_id=agent_id, severity="HIGH", process_name="svchost.exe",
        event_type="PROCESS_CREATED", timestamp=now, pid=77,
        description="second occurrence",
        evidence={"rule_ids": ["AEGIS-S007"], "command_line": "svchost -enc abc"},
    )
    merged, aggregated2 = await aggregate_alert(db_session, agent_id, second, key, timestamp=now)
    assert aggregated2 is True
    assert merged.id == alert_id
    await db_session.commit()
    await db_session.refresh(merged)
    assert merged.seen_count == 2
    assert merged.severity == "HIGH"
    assert merged.first_seen <= merged.last_seen
    assert merged.evidence["occurrences_count"] == 2
    assert set(merged.evidence["rule_ids"]) == {"AEGIS-S004", "AEGIS-S007"}
    rows = (await db_session.execute(
        select(Alert).where(Alert.agent_id == agent_id, Alert.dedup_key == key)
    )).scalars().all()
    assert len(rows) == 1


async def test_correlate_alerts_creates_cluster_and_single_stays_unlinked(db_session, test_agent):
    agent_id = test_agent.agent_id
    now = datetime.now(timezone.utc)
    a1 = Alert(
        id=None, agent_id=agent_id, severity="HIGH", process_name="powershell.exe",
        parent_process_name="winword.exe", pid=200, parent_pid=100,
        event_type="PROCESS_CREATED", timestamp=now, description="a1",
        evidence={"user": "alice"},
    )
    a2 = Alert(
        agent_id=agent_id, severity="MEDIUM", process_name="cmd.exe",
        parent_process_name="explorer.exe", pid=300, parent_pid=400,
        event_type="PROCESS_CREATED", timestamp=now + timedelta(minutes=10),
        description="a2", evidence={"user": "alice"},
    )
    db_session.add_all([a1, a2])
    await db_session.commit()
    await db_session.refresh(a1)
    await db_session.refresh(a2)

    touched = await correlate_alert_incidents(db_session, [a1, a2])
    assert len(touched) == 1
    incident_id = touched[0]
    links = (await db_session.execute(
        select(IncidentAlert).where(IncidentAlert.incident_id == incident_id)
    )).scalars().all()
    assert {link.alert_id for link in links} == {a1.id, a2.id}
    incident = await db_session.get(Incident, incident_id)
    assert incident is not None and incident.severity == "HIGH"

    single = Alert(
        agent_id=agent_id, severity="MEDIUM", process_name="notepad.exe",
        event_type="PROCESS_CREATED", timestamp=now + timedelta(days=2),
        description="single", evidence={"user": "bob"},
    )
    db_session.add(single)
    await db_session.commit()
    await db_session.refresh(single)
    assert await correlate_alert_incidents(db_session, [single]) == []
    count = (await db_session.execute(
        select(IncidentAlert).where(IncidentAlert.alert_id == single.id)
    )).scalars().all()
    assert count == []


async def test_process_telemetry_dedups_repeated_rule_event_in_db(
    db_session, test_agent, monkeypatch,
):
    agent_id = test_agent.agent_id
    monkeypatch.setattr(telemetry_service, "_lab_ignored", lambda name: False)

    async def noop(*args, **kwargs):
        return None

    from app.services import playbook_engine, telegram_notifier
    monkeypatch.setattr(playbook_engine, "check_and_execute_playbooks", noop)
    monkeypatch.setattr(telegram_notifier, "notify_alert", noop)

    base = {
        "agent_id": str(agent_id),
        "event_type": "PROCESS_CREATED",
        "hostname": "dedup-host",
        "pid": 4321,
        "parent_pid": 1000,
        "parent_process_name": "explorer.exe",
        "process_name": "mimikatz.exe",
        "process_path": r"C:\Temp\mimikatz.exe",
        "command_line": "sekurlsa::logonpasswords",
        "user": "alice",
    }
    await telemetry_service.process_telemetry(
        db_session, agent_id, {**base, "event_id": str(uuid.uuid4()),
                               "timestamp": datetime.now(timezone.utc)},
        agent=test_agent,
    )
    first_rows = (await db_session.execute(
        select(Alert).where(Alert.agent_id == agent_id,
                            Alert.process_name == "mimikatz.exe")
    )).scalars().all()
    assert first_rows
    before = len(first_rows)
    target_id = first_rows[0].id

    await telemetry_service.process_telemetry(
        db_session, agent_id, {**base, "event_id": str(uuid.uuid4()),
                               "timestamp": datetime.now(timezone.utc) + timedelta(minutes=1)},
        agent=test_agent,
    )
    after_rows = (await db_session.execute(
        select(Alert).where(Alert.agent_id == agent_id,
                            Alert.process_name == "mimikatz.exe")
    )).scalars().all()
    assert len(after_rows) == before
    target = await db_session.get(Alert, target_id)
    assert target is not None
    assert target.seen_count >= 2
    assert target.evidence["occurrences_count"] >= 2
    assert target.first_seen <= target.last_seen
