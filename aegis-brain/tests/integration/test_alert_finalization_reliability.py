"""Post-commit alert finalization and retry reliability on real DB/Redis.

Covers SIEM bus publication after commit, detection-failure replay without
duplicate raw events, deferred correlation Redis state, suppression cleanup,
FIM/YARA finalization, and HTTP dedup release after processing failures.
"""
import os
import uuid
from datetime import datetime, timezone

import pytest
import redis.asyncio as redis
from sqlalchemy import func, select

from app.api.schemas.common import EventSchema
from app.core.config import settings
from app.core.redis_utils import get_redis_url
from app.database.models import Alert, SiemEvent
from app.ingest import default_registry as registry
from app.rules.correlation_engine import correlation_engine, run_callbacks
from app.services import (
    alert_bus,
    file_event_service,
    playbook_engine,
    siem_pipeline,
    telemetry_service,
    telegram_notifier,
)

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def app_redis():
    client = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        await client.ping()
    except Exception as exc:
        await client.aclose()
        pytest.skip(f"real Redis is required for finalization E2E: {exc}")
    yield client
    await client.aclose()


class _FailNextCommit:
    """Delegate to a real session but fail the next commit once."""

    def __init__(self, db):
        self._db = db
        self.fail_next = True

    def __getattr__(self, name):
        return getattr(self._db, name)

    def add(self, *args, **kwargs):
        return self._db.add(*args, **kwargs)

    async def commit(self):
        if self.fail_next:
            self.fail_next = False
            raise RuntimeError("simulated commit failure")
        return await self._db.commit()

    async def rollback(self):
        return await self._db.rollback()


async def _delete_pattern(client, pattern: str) -> list:
    keys = [key async for key in client.scan_iter(match=pattern)]
    if keys:
        await client.delete(*keys)
    return keys


async def _noop_playbooks(*args, **kwargs):
    return 0


def _payload(agent_id, event_type, event_id, **extra):
    payload = {
        "agentId": str(agent_id),
        "eventId": event_id,
        "eventType": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hostname": "finalization-host",
        "provenance": "itest",
        "quality": "ok",
    }
    payload.update(extra)
    return payload


def _drain(queue):
    events = []
    while not queue.empty():
        events.append(queue.get_nowait())
    return events


async def test_siem_bus_after_commit_and_replay_recovers_without_duplicate_rows(
    db_session, app_redis, monkeypatch,
):
    source = f"it-siem-{uuid.uuid4().hex[:8]}"
    corpus_path = os.path.join(
        os.path.dirname(__file__), "..", "corpus", "logs", "windows_security.jsonl",
    )
    with open(corpus_path, encoding="utf-8") as fh:
        payload = fh.read()
    events = registry.parse("windows_event", payload, {"source": source}).events
    event = next(e for e in events if str(e.message_id) == "1102")
    event.event_id = f"it-siem-{uuid.uuid4().hex}"
    event.source = source

    async def _no_notify(*args, **kwargs):
        return None

    monkeypatch.setattr(siem_pipeline, "run_playbooks_for_alerts", _noop_playbooks)
    monkeypatch.setattr(telegram_notifier, "notify_alert", _no_notify)
    original_detect = siem_pipeline._detect_and_alert
    calls = {"count": 0}

    async def flaky_detect(db, source_name, source_type, batch):
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("simulated detection failure")
        return await original_detect(db, source_name, source_type, batch)

    monkeypatch.setattr(siem_pipeline, "_detect_and_alert", flaky_detect)

    bus_queue = alert_bus.subscribe()
    try:
        first = await siem_pipeline.process_events(
            db_session, source, event.source_type, [event],
        )
        assert first["error"] == "detection failed"
        assert first["alerts"] == 0
        assert _drain(bus_queue) == []
        count_query = select(func.count(SiemEvent.id)).where(
            SiemEvent.event_id == event.event_id)
        assert await db_session.scalar(count_query) == 1
        assert not await app_redis.exists(f"siem:evt:{event.event_id}")

        second = await siem_pipeline.process_events(
            db_session, source, event.source_type, [event],
        )
        assert second.get("error") is None
        assert second["alerts"] >= 1
        assert second["stored"] == 0
        assert await db_session.scalar(count_query) == 1
        alert_id = second["alert_ids"][0]
        messages = _drain(bus_queue)
        assert any(m["id"] == alert_id for m in messages)
        persisted = await db_session.get(Alert, alert_id)
        assert persisted is not None
        assert persisted.evidence is not None

        third = await siem_pipeline.process_events(
            db_session, source, event.source_type, [event],
        )
        assert third["duplicates"] == 1
        assert third["alerts"] == 0
        assert _drain(bus_queue) == []
    finally:
        alert_bus.unsubscribe(bus_queue)
        await app_redis.delete(f"siem:evt:{event.event_id}")


async def test_correlation_state_is_committed_or_restored_with_transaction(
    db_session, test_agent, app_redis,
):
    agent_id = str(test_agent.agent_id)
    now = datetime.now(timezone.utc)
    monkeypatch_threshold = settings.CORR_BRUTEFORCE_THRESHOLD
    settings.CORR_BRUTEFORCE_THRESHOLD = 1
    user = f"user-{uuid.uuid4().hex[:8]}"
    bf_key = f"corr:bf:{agent_id}:{user.lower()}"
    lineage_cool = f"corr:lineage-sent:{agent_id}:winword:wscript"
    lineage_parent = f"corr:mal-parent:{agent_id}:4242"
    try:
        bf_event = EventSchema(
            agent_id=agent_id,
            timestamp=now,
            event_type="SYSLOG_NETWORK",
            event_id=f"bf-{uuid.uuid4().hex}",
            hostname="itest",
            process_name="sshd",
            user=user,
            command_line="Failed password for invalid user from 192.0.2.10 ssh2",
        )
        commit_callbacks = []
        rollback_callbacks = []
        created = await correlation_engine.analyze(
            bf_event, db_session,
            commit_callbacks=commit_callbacks,
            rollback_callbacks=rollback_callbacks,
        )
        assert len(created) == 1
        assert await app_redis.exists(bf_key) == 1
        assert commit_callbacks, "la cancellazione brute-force deve essere post-commit"
        await db_session.rollback()
        await run_callbacks(rollback_callbacks)
        assert await app_redis.exists(bf_key) == 1, "rollback non deve azzerare il contatore"
        await run_callbacks(commit_callbacks)
        assert await app_redis.exists(bf_key) == 0

        lineage_event = EventSchema(
            agent_id=agent_id,
            timestamp=now,
            event_type="PROCESS_CREATED",
            event_id=f"lin-{uuid.uuid4().hex}",
            hostname="itest",
            parent_pid=4242,
            parent_process_name="winword.exe",
            pid=9999,
            process_name="wscript.exe",
            user="alice",
        )
        rollback_callbacks = []
        created = await correlation_engine.analyze(
            lineage_event, db_session,
            commit_callbacks=[], rollback_callbacks=rollback_callbacks,
        )
        assert len(created) == 1
        assert await app_redis.exists(lineage_cool) == 1
        assert await app_redis.exists(lineage_parent) == 1
        await db_session.rollback()
        await run_callbacks(rollback_callbacks)
        assert await app_redis.exists(lineage_cool) == 0
        assert await app_redis.exists(lineage_parent) == 0

        retry = await correlation_engine.analyze(lineage_event, db_session)
        assert len(retry) == 1
        assert await app_redis.exists(lineage_cool) == 1
        assert await app_redis.exists(lineage_parent) == 1
        await db_session.rollback()
    finally:
        settings.CORR_BRUTEFORCE_THRESHOLD = monkeypatch_threshold
        await _delete_pattern(app_redis, f"corr:*{agent_id}*")


async def test_commit_failure_cleans_suppression_and_retry_creates_alert(
    db_session, app_redis, test_agent, monkeypatch,
):
    agent_id = test_agent.agent_id
    await _delete_pattern(app_redis, f"sup:alert:{agent_id}:*")
    monkeypatch.setattr(playbook_engine, "check_and_execute_playbooks", _noop_playbooks)
    notified = []

    async def fake_notify(db, alert):
        notified.append(alert.id)

    monkeypatch.setattr(telegram_notifier, "notify_alert", fake_notify)
    data = {
        "agent_id": str(agent_id),
        "event_id": f"sup-{uuid.uuid4().hex}",
        "event_type": "PROCESS_CREATED",
        "timestamp": datetime.now(timezone.utc),
        "hostname": "finalization-host",
        "pid": 4321,
        "process_name": "mimikatz.exe",
        "process_path": r"C:\Temp\mimikatz.exe",
        "command_line": "sekurlsa::logonpasswords",
    }
    bus_queue = alert_bus.subscribe()
    try:
        failing = _FailNextCommit(db_session)
        with pytest.raises(RuntimeError):
            await telemetry_service.process_telemetry(
                failing, agent_id, data, agent=test_agent,
            )
        assert notified == []
        assert _drain(bus_queue) == []
        assert await _delete_pattern(app_redis, f"sup:alert:{agent_id}:*") == []
        await db_session.rollback()
        ghosts = await db_session.scalar(
            select(func.count(Alert.id)).where(
                Alert.agent_id == agent_id, Alert.process_name == "mimikatz.exe",
            )
        )
        assert ghosts == 0

        await telemetry_service.process_telemetry(
            db_session, agent_id, data, agent=test_agent,
        )
        alerts = (await db_session.execute(
            select(Alert).where(
                Alert.agent_id == agent_id,
                Alert.process_name == "mimikatz.exe",
            )
        )).scalars().all()
        assert alerts
        alert_ids = {a.id for a in alerts}
        assert any(alert_id in alert_ids for alert_id in notified)
        messages = _drain(bus_queue)
        assert any(m["id"] in alert_ids for m in messages)
        keys = [key async for key in app_redis.scan_iter(
            match=f"sup:alert:{agent_id}:*")]
        assert keys, "dopo un commit riuscito il cooldown deve essere attivo"
    finally:
        alert_bus.unsubscribe(bus_queue)
        await _delete_pattern(app_redis, f"sup:alert:{agent_id}:*")


async def test_file_event_alert_finalized_after_commit_and_not_on_rollback(
    db_session, test_agent, monkeypatch,
):
    agent_id = test_agent.agent_id
    monkeypatch.setattr(file_event_service._rate, "allow", lambda kind: True)
    monkeypatch.setattr(playbook_engine, "check_and_execute_playbooks", _noop_playbooks)
    notified = []

    async def fake_notify(db, alert):
        notified.append(alert.id)

    monkeypatch.setattr(telegram_notifier, "notify_alert", fake_notify)
    bus_queue = alert_bus.subscribe()
    ts = datetime.now(timezone.utc).isoformat()
    path = rf"C:\Temp\fim-{uuid.uuid4().hex}.txt"
    data = {
        "agent_id": str(agent_id),
        "event_id": f"fim-{uuid.uuid4().hex}",
        "event_type": "FILE_MODIFIED",
        "timestamp": ts,
        "hostname": "finalization-host",
        "process_name": "fim-test.exe",
        "command_line": f"[FIM] created: {path}",
    }
    try:
        await telemetry_service.process_telemetry(
            db_session, agent_id, data, agent=test_agent,
        )
        all_alerts = (await db_session.execute(
            select(Alert).where(Alert.agent_id == agent_id)
        )).scalars().all()
        alerts = [a for a in all_alerts if path in (a.description or "")]
        assert len(alerts) == 1, [(a.description, path) for a in all_alerts]
        alert = alerts[0]
        assert alert.id in notified
        messages = _drain(bus_queue)
        assert any(m["id"] == alert.id for m in messages)

        notified_before = len(notified)
        rollback_path = rf"C:\Temp\rollback-{uuid.uuid4().hex}.txt"
        rollback_data = {
            **data,
            "event_id": f"fim-{uuid.uuid4().hex}",
            "command_line": f"[FIM] created: {rollback_path}",
        }
        with pytest.raises(RuntimeError):
            await telemetry_service.process_telemetry(
                _FailNextCommit(db_session), agent_id, rollback_data,
                agent=test_agent,
            )
        assert len(notified) == notified_before
        assert _drain(bus_queue) == []
        await db_session.rollback()
        remaining = (await db_session.execute(
            select(Alert).where(Alert.agent_id == agent_id)
        )).scalars().all()
        assert [a for a in remaining if rollback_path in (a.description or "")] == []
    finally:
        alert_bus.unsubscribe(bus_queue)


async def test_http_report_releases_dedup_on_processing_failure(
    client, db_session, test_agent, agent_auth_headers, app_redis, monkeypatch,
):
    from app.services import telemetry_service as ts

    original = ts.process_telemetry
    calls = {"count": 0}

    async def flaky(db, agent_id, data, agent=None):
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("simulated processing failure")
        return await original(db, agent_id, data, agent=agent)

    monkeypatch.setattr(ts, "process_telemetry", flaky)
    event_id = f"dedup-single-{uuid.uuid4().hex}"
    payload = _payload(
        test_agent.agent_id, "PROCESS_CREATED", event_id,
        pid=2222, processName="mimikatz.exe", process_name="mimikatz.exe",
        processPath=r"C:\Temp\mimikatz.exe",
        process_path=r"C:\Temp\mimikatz.exe",
        commandLine="sekurlsa::logonpasswords",
        command_line="sekurlsa::logonpasswords",
    )
    try:
        try:
            first = await client.post(
                "/api/v1/telemetry/report", headers=agent_auth_headers,
                json=payload,
            )
            assert first.status_code >= 500
        except Exception:
            pass
        second = await client.post(
            "/api/v1/telemetry/report", headers=agent_auth_headers, json=payload,
        )
        assert second.status_code == 200, second.text
        assert second.json() == {"status": "ok"}
        assert calls["count"] == 2
        alerts = (await db_session.execute(
            select(Alert).where(
                Alert.agent_id == test_agent.agent_id,
                Alert.process_name == "mimikatz.exe",
            )
        )).scalars().all()
        assert alerts
    finally:
        await app_redis.delete(f"dedup:{test_agent.agent_id}:{event_id}")
        await _delete_pattern(app_redis, f"sup:alert:{test_agent.agent_id}:*")


async def test_http_batch_releases_dedup_for_regular_and_fast_events(
    client, db_session, test_agent, agent_auth_headers, app_redis, monkeypatch,
):
    from app.services import telemetry_service as ts

    original = ts.process_telemetry
    regular_calls = {"count": 0}

    async def flaky_regular(db, agent_id, data, agent=None):
        regular_calls["count"] += 1
        if regular_calls["count"] == 1:
            raise RuntimeError("simulated batch processing failure")
        return await original(db, agent_id, data, agent=agent)

    event_id = f"dedup-batch-{uuid.uuid4().hex}"
    payload = _payload(
        test_agent.agent_id, "PROCESS_CREATED", event_id,
        pid=3333, processName="notepad.exe", process_name="notepad.exe",
        processPath=r"C:\Windows\System32\notepad.exe",
        process_path=r"C:\Windows\System32\notepad.exe",
    )
    try:
        monkeypatch.setattr(ts, "process_telemetry", flaky_regular)
        first = await client.post(
            "/api/v1/telemetry/report/batch", headers=agent_auth_headers,
            json=[payload],
        )
        assert first.status_code == 200, first.text
        assert first.json()["rejected"] == 1
        second = await client.post(
            "/api/v1/telemetry/report/batch", headers=agent_auth_headers,
            json=[payload],
        )
        assert second.status_code == 200, second.text
        assert second.json()["accepted"] == 1
        assert regular_calls["count"] == 2
    finally:
        await app_redis.delete(f"dedup:{test_agent.agent_id}:{event_id}")

    original_batch = ts.process_system_metrics_batch
    fast_calls = {"count": 0}

    async def flaky_fast(db, agent_id, events, agent=None):
        fast_calls["count"] += 1
        if fast_calls["count"] == 1:
            raise RuntimeError("simulated fast batch failure")
        return await original_batch(db, agent_id, events, agent=agent)

    fast_id = f"dedup-fast-{uuid.uuid4().hex}"
    fast_payload = _payload(
        test_agent.agent_id, "METRICS_REPORT", fast_id,
        cpuUsage=11.5, cpu_usage=11.5, ramUsage=22.5, ram_usage=22.5,
    )
    try:
        monkeypatch.setattr(ts, "process_system_metrics_batch", flaky_fast)
        first = await client.post(
            "/api/v1/telemetry/report/batch", headers=agent_auth_headers,
            json=[fast_payload],
        )
        assert first.status_code == 200, first.text
        assert first.json()["rejected"] == 1
        second = await client.post(
            "/api/v1/telemetry/report/batch", headers=agent_auth_headers,
            json=[fast_payload],
        )
        assert second.status_code == 200, second.text
        assert second.json()["accepted"] == 1
        assert fast_calls["count"] == 2
    finally:
        await app_redis.delete(f"dedup:{test_agent.agent_id}:{fast_id}")
