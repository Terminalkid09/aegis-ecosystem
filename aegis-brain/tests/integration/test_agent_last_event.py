"""DB/Redis integration regressions for last_event fields, C5 sensor_mode and site limits."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import uuid

import pytest

from app.database.models import Agent, Telemetry
from app.services import agent_activity as aa


async def _cleanup_last_event(agent_id):
    try:
        await aa._get_redis_client().delete(aa._last_event_key(agent_id))
    except Exception:
        pass


async def _agents_by_id(client, headers):
    response = await client.get("/api/v1/telemetry/agents", headers=headers)
    assert response.status_code == 200
    return {row["agent_id"]: row for row in response.json()}


@pytest.mark.asyncio
async def test_heartbeat_enforces_c5_sensor_mode_closed_set(
    client, agent_auth_headers, test_agent, db_session
):
    hb = await client.post(
        "/api/v1/telemetry/heartbeat",
        json={"capabilities": {"sensor_mode": "ebpf", "honeytoken": "audit-4663"}},
        headers=agent_auth_headers,
    )
    assert hb.status_code == 200
    await db_session.refresh(test_agent)
    assert test_agent.capabilities == {"sensor_mode": "ebpf", "honeytoken": "audit-4663"}

    bad = await client.post(
        "/api/v1/telemetry/heartbeat",
        json={"capabilities": {"sensor_mode": "healthy"}},
        headers=agent_auth_headers,
    )
    assert bad.status_code == 200
    await db_session.refresh(test_agent)
    assert "sensor_mode" not in (test_agent.capabilities or {})

    top = await client.post(
        "/api/v1/telemetry/heartbeat",
        json={"sensor_mode": "etw"},
        headers=agent_auth_headers,
    )
    assert top.status_code == 200
    await db_session.refresh(test_agent)
    assert test_agent.capabilities == {"sensor_mode": "etw"}

    big = await client.post(
        "/api/v1/telemetry/heartbeat",
        json={"capabilities": {"blob": "x" * 20000, "sensor_mode": "none"}},
        headers=agent_auth_headers,
    )
    assert big.status_code == 200
    await db_session.refresh(test_agent)
    assert test_agent.capabilities == {"truncated": True, "note": "oversize>8192B"}


@pytest.mark.asyncio
async def test_legacy_heartbeat_and_report_preserve_capabilities(
    client, agent_auth_headers, test_agent, db_session
):
    test_agent.capabilities = {"honeytoken": "audit-4663", "legacy_flag": True}
    await db_session.commit()
    agent_id = str(test_agent.agent_id)
    try:
        # Legacy heartbeat without capabilities must not erase stored state.
        hb = await client.post(
            "/api/v1/telemetry/heartbeat",
            json={"agent_version": "4.9.0"},
            headers=agent_auth_headers,
        )
        assert hb.status_code == 200 and hb.json()["status"] == "ok"
        await db_session.refresh(test_agent)
        assert test_agent.capabilities == {
            "honeytoken": "audit-4663", "legacy_flag": True
        }

        # Legacy capability map without sensor_mode must not gain a default.
        hb2 = await client.post(
            "/api/v1/telemetry/heartbeat",
            json={
                "agent_version": "4.9.0",
                "capabilities": {
                    "honeytoken": "audit-4663", "legacy_flag": True
                },
            },
            headers=agent_auth_headers,
        )
        assert hb2.status_code == 200
        await db_session.refresh(test_agent)
        assert test_agent.capabilities == {
            "honeytoken": "audit-4663", "legacy_flag": True
        }

        # Minimal legacy report (no new fields) is accepted unchanged.
        t = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=1)
        report = await client.post(
            "/api/v1/telemetry/report",
            json={
                "agent_id": agent_id,
                "event_id": str(uuid.uuid4()),
                "timestamp": t.isoformat(),
                "event_type": "PROCESS_CREATED",
                "pid": 4243,
                "process_name": "cmd.exe",
                "process_path": r"C:\Windows\System32\cmd.exe",
                "hostname": "test-host",
            },
            headers=agent_auth_headers,
        )
        assert report.status_code == 200 and report.json()["status"] == "ok"
        await db_session.refresh(test_agent)
        assert test_agent.capabilities == {
            "honeytoken": "audit-4663", "legacy_flag": True
        }
    finally:
        await _cleanup_last_event(agent_id)


@pytest.mark.asyncio
async def test_report_and_batch_bound_and_normalize_capabilities(
    client, agent_auth_headers, test_agent, db_session
):
    agent_id = str(test_agent.agent_id)
    t = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=1)
    try:
        report = await client.post(
            "/api/v1/telemetry/report",
            json={
                "agent_id": agent_id,
                "event_id": str(uuid.uuid4()),
                "timestamp": t.isoformat(),
                "event_type": "PROCESS_CREATED",
                "pid": 4244,
                "process_name": "cmd.exe",
                "process_path": r"C:\Windows\System32\cmd.exe",
                "hostname": "test-host",
                # sanitize_event bounds each string to 4096 chars; three
                # fields still exceed the 8192 B capabilities limit.
                "capabilities": {
                    "blob1": "x" * 5000,
                    "blob2": "x" * 5000,
                    "blob3": "x" * 5000,
                    "sensor_mode": "ebpf",
                },
            },
            headers=agent_auth_headers,
        )
        assert report.status_code == 200
        await db_session.refresh(test_agent)
        assert test_agent.capabilities == {
            "truncated": True, "note": "oversize>8192B"
        }

        batch = await client.post(
            "/api/v1/telemetry/report/batch",
            json=[
                {
                    "agent_id": agent_id,
                    "event_id": str(uuid.uuid4()),
                    "timestamp": t.isoformat(),
                    "event_type": "METRICS_REPORT",
                    "cpu_usage": 1.0,
                    "ram_usage": 2.0,
                    "capabilities": {"sensor_mode": "ETW", "legacy": 1},
                }
            ],
            headers=agent_auth_headers,
        )
        assert batch.status_code == 200 and batch.json()["accepted"] == 1
        await db_session.refresh(test_agent)
        assert test_agent.capabilities == {"sensor_mode": "etw", "legacy": 1}
    finally:
        await _cleanup_last_event(agent_id)


@pytest.mark.asyncio
async def test_agents_response_has_null_last_event_fields_for_new_agent(
    client, admin_auth_headers, db_session
):
    agent = Agent(
        agent_id=uuid.uuid4(), hostname="fresh-no-events", os_type="linux",
        agent_type="unified", last_seen=datetime.now(timezone.utc), meta=None,
    )
    db_session.add(agent)
    await db_session.commit()
    row = (await _agents_by_id(client, admin_auth_headers))[str(agent.agent_id)]
    assert row["last_event_at"] is None
    assert row["last_event_type"] is None


@pytest.mark.asyncio
async def test_agents_expose_last_event_from_accepted_events(
    client, admin_auth_headers, agent_auth_headers, test_agent
):
    t1 = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=2)
    t0 = t1 - timedelta(minutes=10)
    agent_id = str(test_agent.agent_id)
    try:
        r1 = await client.post(
            "/api/v1/telemetry/report",
            json={
                "agent_id": agent_id,
                "event_id": str(uuid.uuid4()),
                "timestamp": t1.isoformat(),
                "event_type": "PROCESS_CREATED",
                "pid": 4242,
                "process_name": "notepad.exe",
                "process_path": r"C:\Windows\System32\notepad.exe",
                "hostname": "test-host",
            },
            headers=agent_auth_headers,
        )
        assert r1.status_code == 200 and r1.json()["status"] == "ok"
        row = (await _agents_by_id(client, admin_auth_headers))[agent_id]
        assert row["last_event_type"] == "PROCESS_CREATED"
        assert datetime.fromisoformat(row["last_event_at"]) == t1

        # An older event must not move the last-event pointer backwards.
        old = await client.post(
            "/api/v1/telemetry/report",
            json={
                "agent_id": agent_id,
                "event_id": str(uuid.uuid4()),
                "timestamp": t0.isoformat(),
                "event_type": "METRICS_REPORT",
                "cpu_usage": 5.0,
                "hostname": "test-host",
            },
            headers=agent_auth_headers,
        )
        assert old.status_code == 200
        row = (await _agents_by_id(client, admin_auth_headers))[agent_id]
        assert row["last_event_type"] == "PROCESS_CREATED"
        assert datetime.fromisoformat(row["last_event_at"]) == t1

        # Fast batch metrics advance the pointer to the newest accepted sample.
        t2 = t1 + timedelta(seconds=20)
        t3 = t1 + timedelta(seconds=40)
        batch = await client.post(
            "/api/v1/telemetry/report/batch",
            json=[
                {"agent_id": agent_id, "event_id": str(uuid.uuid4()),
                 "timestamp": t2.isoformat(), "event_type": "METRICS_REPORT",
                 "cpu_usage": 10.0, "ram_usage": 30.0},
                {"agent_id": agent_id, "event_id": str(uuid.uuid4()),
                 "timestamp": t3.isoformat(), "event_type": "METRICS_REPORT",
                 "cpu_usage": 11.0, "ram_usage": 31.0},
            ],
            headers=agent_auth_headers,
        )
        assert batch.status_code == 200 and batch.json()["accepted"] == 2
        row = (await _agents_by_id(client, admin_auth_headers))[agent_id]
        assert row["last_event_type"] == "METRICS_REPORT"
        assert datetime.fromisoformat(row["last_event_at"]) == t3
    finally:
        await _cleanup_last_event(agent_id)


@pytest.mark.asyncio
async def test_last_event_duplicate_same_timestamp_and_batch_order(
    client, admin_auth_headers, agent_auth_headers, test_agent
):
    agent_id = str(test_agent.agent_id)
    await _cleanup_last_event(agent_id)
    t1 = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5)
    t0 = t1 - timedelta(minutes=10)
    t4 = t1 + timedelta(minutes=10)
    event_id = str(uuid.uuid4())
    try:
        first = await client.post(
            "/api/v1/telemetry/report",
            json={
                "agent_id": agent_id,
                "event_id": event_id,
                "timestamp": t1.isoformat(),
                "event_type": "PROCESS_CREATED",
                "pid": 4250,
                "process_name": "notepad.exe",
                "hostname": "test-host",
            },
            headers=agent_auth_headers,
        )
        assert first.status_code == 200 and first.json()["status"] == "ok"
        replay = await client.post(
            "/api/v1/telemetry/report",
            json={
                "agent_id": agent_id,
                "event_id": event_id,
                "timestamp": t1.isoformat(),
                "event_type": "PROCESS_CREATED",
                "pid": 4250,
                "process_name": "notepad.exe",
                "hostname": "test-host",
            },
            headers=agent_auth_headers,
        )
        assert replay.status_code == 200 and replay.json()["status"] == "duplicate"
        row = (await _agents_by_id(client, admin_auth_headers))[agent_id]
        assert row["last_event_type"] == "PROCESS_CREATED"
        assert datetime.fromisoformat(row["last_event_at"]) == t1

        # Equal timestamp with a different accepted event: last accepted wins.
        same_ts = await client.post(
            "/api/v1/telemetry/report",
            json={
                "agent_id": agent_id,
                "event_id": str(uuid.uuid4()),
                "timestamp": t1.isoformat(),
                "event_type": "METRICS_REPORT",
                "cpu_usage": 5.0,
                "ram_usage": 6.0,
                "hostname": "test-host",
            },
            headers=agent_auth_headers,
        )
        assert same_ts.status_code == 200 and same_ts.json()["status"] == "ok"
        row = (await _agents_by_id(client, admin_auth_headers))[agent_id]
        assert row["last_event_type"] == "METRICS_REPORT"
        assert datetime.fromisoformat(row["last_event_at"]) == t1

        older = await client.post(
            "/api/v1/telemetry/report",
            json={
                "agent_id": agent_id,
                "event_id": str(uuid.uuid4()),
                "timestamp": t0.isoformat(),
                "event_type": "PROCESS_CREATED",
                "pid": 4251,
                "process_name": "notepad.exe",
                "hostname": "test-host",
            },
            headers=agent_auth_headers,
        )
        assert older.status_code == 200
        row = (await _agents_by_id(client, admin_auth_headers))[agent_id]
        assert row["last_event_type"] == "METRICS_REPORT"
        assert datetime.fromisoformat(row["last_event_at"]) == t1

        # Fast batch with equal timestamps: the last sample in the batch wins,
        # matching single-event ingest and the Redis Lua compare-and-set.
        batch = await client.post(
            "/api/v1/telemetry/report/batch",
            json=[
                {
                    "agent_id": agent_id,
                    "event_id": str(uuid.uuid4()),
                    "timestamp": t4.isoformat(),
                    "event_type": "SYSTEM_METRICS",
                    "cpu_usage": 10.0,
                    "ram_usage": 20.0,
                },
                {
                    "agent_id": agent_id,
                    "event_id": str(uuid.uuid4()),
                    "timestamp": t4.isoformat(),
                    "event_type": "METRICS_REPORT",
                    "cpu_usage": 11.0,
                    "ram_usage": 21.0,
                },
            ],
            headers=agent_auth_headers,
        )
        assert batch.status_code == 200 and batch.json()["accepted"] == 2
        row = (await _agents_by_id(client, admin_auth_headers))[agent_id]
        assert row["last_event_type"] == "METRICS_REPORT"
        assert datetime.fromisoformat(row["last_event_at"]) == t4
    finally:
        await _cleanup_last_event(agent_id)


@pytest.mark.asyncio
async def test_report_survives_last_event_redis_write_failure_and_falls_back(
    client, admin_auth_headers, agent_auth_headers, test_agent, monkeypatch
):
    agent_id = str(test_agent.agent_id)
    await _cleanup_last_event(agent_id)
    sample_ts = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=3)

    class _BrokenRedis:
        async def eval(self, *args):
            raise ConnectionError("redis write failed")

        def pipeline(self):
            raise ConnectionError("redis read failed")

        async def delete(self, *args):
            return 0

    monkeypatch.setattr(aa, "_get_redis_client", lambda: _BrokenRedis())
    report = await client.post(
        "/api/v1/telemetry/report",
        json={
            "agent_id": agent_id,
            "event_id": str(uuid.uuid4()),
            "timestamp": sample_ts.isoformat(),
            "event_type": "METRICS_REPORT",
            "cpu_usage": 12.0,
            "ram_usage": 34.0,
            "hostname": "test-host",
        },
        headers=agent_auth_headers,
    )
    assert report.status_code == 200 and report.json()["status"] == "ok"
    row = (await _agents_by_id(client, admin_auth_headers))[agent_id]
    assert datetime.fromisoformat(row["last_event_at"]) == sample_ts
    assert row["last_event_type"] is None


@pytest.mark.asyncio
async def test_agents_last_event_falls_back_to_telemetry_when_redis_fails(
    client, admin_auth_headers, test_agent, db_session, monkeypatch
):
    sample_ts = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=3)
    db_session.add(Telemetry(
        device_id=test_agent.agent_id, timestamp=sample_ts,
        cpu_usage=12.0, ram_usage=34.0,
    ))
    await db_session.commit()
    agent_id = str(test_agent.agent_id)
    await _cleanup_last_event(agent_id)

    class _BrokenRedis:
        def pipeline(self):
            raise ConnectionError("redis down")

        async def delete(self, *args):
            return 0

    monkeypatch.setattr(aa, "_get_redis_client", lambda: _BrokenRedis())
    row = (await _agents_by_id(client, admin_auth_headers))[agent_id]
    assert datetime.fromisoformat(row["last_event_at"]) == sample_ts
    assert row["last_event_type"] is None


@pytest.mark.asyncio
async def test_agents_site_filter_applies_before_limit(
    client, admin_auth_headers, db_session
):
    now = datetime.now(timezone.utc)
    default_agent = Agent(
        agent_id=uuid.uuid4(), hostname="site-default-new", os_type="linux",
        agent_type="unified", last_seen=now, meta=None,
    )
    lab_agent = Agent(
        agent_id=uuid.uuid4(), hostname="site-lab-old", os_type="linux",
        agent_type="unified", last_seen=now - timedelta(hours=1),
        meta={"site": "lab"},
    )
    db_session.add_all([default_agent, lab_agent])
    await db_session.commit()

    response = await client.get(
        "/api/v1/telemetry/agents?site=lab&limit=1",
        headers=admin_auth_headers,
    )
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert data[0]["hostname"] == "site-lab-old"
    assert data[0]["site"] == "lab"
