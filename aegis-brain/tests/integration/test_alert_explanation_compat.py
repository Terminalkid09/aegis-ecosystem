"""Integration checks for alert evidence compatibility and corrupted Redis data.

Runs against the disposable PostgreSQL/Redis used by the integration suite.
Covers new, legacy and partial explanations, malformed stored evidence, the
live anomaly producer round-trip, the legacy Redis consumer and corrupt Redis
state that must not crash or raise a stronger verdict.
"""
import json
import time
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
import redis.asyncio as redis
from httpx import AsyncClient
from sqlalchemy import select

from app.core.config import settings
from app.database.models import Alert
from app.rules.heuristic_engine import HeuristicEngine
from app.services import redis_consumer as rcmod
from app.services import telemetry_service
from app.services.alert_explanation import (
    EXPLANATION_VERSION,
    build_static_explanation,
)
from app.services.anomaly_engine import AnomalyEngine
from app.services.ueba import UEBAEngine, _key

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def real_redis():
    client = redis.from_url(settings.REDIS_URL, decode_responses=True)
    try:
        await client.ping()
    except Exception as exc:
        await client.aclose()
        pytest.skip(f"Redis not available: {type(exc).__name__}")
    yield client
    await client.aclose()


def _full_explanation(agent_id):
    event = SimpleNamespace(
        event_type="PROCESS_CREATED",
        timestamp=datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc),
        agent_id=str(agent_id),
        hostname="test-host",
        quality="ok",
        provenance="etw",
        sampling=None,
        process_name="mimikatz.exe",
        process_path="C:\\Temp\\mimikatz.exe",
        pid=4321,
        parent_process_name="cmd.exe",
        parent_pid=100,
        user="alice",
        signature=None,
        publisher=None,
        file_hash=None,
        command_line="sekurlsa::logonpasswords",
    )
    rule = SimpleNamespace(
        rule_id="S001",
        severity="CRITICAL",
        confidence="high",
        description="Known attack tool",
        version=1,
        mitre_technique_id="T1003",
    )
    return build_static_explanation(
        event, [rule], {"prevalence": {"seen_count": 0}}, "CRITICAL", 100, rule,
    )


async def test_evidence_roundtrip_preserves_new_legacy_and_partial_payloads(
    client: AsyncClient, admin_auth_headers, db_session, test_agent,
):
    explanation = _full_explanation(test_agent.agent_id)
    assert explanation["version"] == EXPLANATION_VERSION

    payloads = {
        "full": {
            "source": "static-rules",
            "rules": [{"id": "S001", "severity": "CRITICAL", "confidence": "high"}],
            "explanation": explanation,
            "source_event_ids": ["evt-1", "evt-2"],
        },
        "legacy": {
            "source": "legacy-rule",
            "event_id": "evt-legacy-1",
            "rules": [{"id": "S001", "confidence": "high"}],
        },
        "partial": {
            "source": "partial-producer",
            "explanation": {
                "version": EXPLANATION_VERSION,
                "facts": [
                    {"name": "event.type", "value": "PROCESS_CREATED", "source": "event"},
                ],
            },
        },
    }
    created = {}
    for name, evidence in payloads.items():
        alert = Alert(
            agent_id=test_agent.agent_id,
            severity="CRITICAL" if name == "full" else "HIGH",
            process_name=f"evidence-{name}.exe",
            event_type="PROCESS_CREATED",
            description=f"evidence roundtrip {name}",
            evidence=evidence,
            is_resolved=False,
        )
        db_session.add(alert)
        created[name] = alert
    await db_session.commit()
    for alert in created.values():
        await db_session.refresh(alert)

    response = await client.get(
        "/api/v1/telemetry/alerts?limit=1000", headers=admin_auth_headers,
    )
    assert response.status_code == 200, response.text
    listed = {item["id"]: item for item in response.json()}
    for name, alert in created.items():
        assert listed[alert.id]["evidence"] == payloads[name], name

        detail = await client.get(
            f"/api/v1/telemetry/alerts/{alert.id}", headers=admin_auth_headers,
        )
        assert detail.status_code == 200, detail.text
        assert detail.json()["evidence"] == payloads[name], name

    exported = await client.get("/api/v1/ocsf/alerts?limit=1000", headers=admin_auth_headers)
    assert exported.status_code == 200, exported.text
    exported_by_uid = {
        event["metadata"]["uid"]: event for event in exported.json()["events"]
    }
    for name, alert in created.items():
        exported_event = exported_by_uid.get(f"aegis-alert-{alert.id}")
        assert exported_event is not None, name
        aegis = exported_event["unmapped"]["aegis"]
        if name == "full":
            assert aegis["explanation"] == payloads[name]["explanation"]
            assert aegis["source_event_ids"] == ["evt-1", "evt-2"]
        elif name == "partial":
            assert aegis["explanation"] == payloads[name]["explanation"]
            assert "source_event_ids" not in aegis
        else:
            assert "explanation" not in aegis
            assert "source_event_ids" not in aegis


async def test_malformed_stored_evidence_does_not_break_alert_read_paths(
    client: AsyncClient, admin_auth_headers, db_session, test_agent,
):
    list_alert = Alert(
        agent_id=test_agent.agent_id,
        severity="HIGH",
        process_name="corrupt-list.exe",
        event_type="PROCESS_CREATED",
        description="malformed evidence list",
        evidence=["corrupt", {"nested": "value"}],
        is_resolved=False,
    )
    string_alert = Alert(
        agent_id=test_agent.agent_id,
        severity="MEDIUM",
        process_name="corrupt-string.exe",
        event_type="PROCESS_CREATED",
        description="malformed evidence string",
        evidence="not-an-object",
        is_resolved=False,
    )
    bad_explanation = Alert(
        agent_id=test_agent.agent_id,
        severity="HIGH",
        process_name="bad-explanation.exe",
        event_type="PROCESS_CREATED",
        description="malformed explanation only",
        evidence={"source": "legacy", "explanation": "not-an-object"},
        is_resolved=False,
    )
    db_session.add_all([list_alert, string_alert, bad_explanation])
    await db_session.commit()
    for alert in (list_alert, string_alert, bad_explanation):
        await db_session.refresh(alert)

    response = await client.get(
        "/api/v1/telemetry/alerts?limit=1000", headers=admin_auth_headers,
    )
    assert response.status_code == 200, response.text
    listed = {item["id"]: item for item in response.json()}
    for alert in (list_alert, string_alert):
        assert alert.id in listed
        assert listed[alert.id]["evidence"] is None
    assert listed[bad_explanation.id]["evidence"] == {
        "source": "legacy", "explanation": "not-an-object",
    }

    for alert in (list_alert, string_alert):
        detail = await client.get(
            f"/api/v1/telemetry/alerts/{alert.id}", headers=admin_auth_headers,
        )
        assert detail.status_code == 200, detail.text
        assert detail.json()["evidence"] is None
    detail = await client.get(
        f"/api/v1/telemetry/alerts/{bad_explanation.id}", headers=admin_auth_headers,
    )
    assert detail.status_code == 200, detail.text
    assert detail.json()["evidence"] == bad_explanation.evidence

    exported = await client.get("/api/v1/ocsf/alerts?limit=1000", headers=admin_auth_headers)
    assert exported.status_code == 200, exported.text
    exported_by_uid = {
        event["metadata"]["uid"]: event for event in exported.json()["events"]
    }
    for alert in (list_alert, string_alert, bad_explanation):
        aegis = exported_by_uid[f"aegis-alert-{alert.id}"]["unmapped"]["aegis"]
        assert "explanation" not in aegis
        assert "source_event_ids" not in aegis

    resolved = await client.patch(
        f"/api/v1/telemetry/alerts/{list_alert.id}/resolve",
        json={"resolved": True},
        headers=admin_auth_headers,
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["evidence"] is None


async def test_anomaly_explanation_roundtrip_with_real_redis_and_postgres(
    client: AsyncClient, admin_auth_headers, db_session, test_agent, real_redis,
):
    now = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
    try:
        for index in range(20):
            await telemetry_service.process_telemetry(
                db_session,
                test_agent.agent_id,
                {
                    "event_type": "METRICS_REPORT",
                    "timestamp": now,
                    "hostname": "test-host",
                    "cpu_usage": 49.5 if index % 2 == 0 else 50.5,
                    "ram_usage": 20.0,
                },
            )
        await telemetry_service.process_telemetry(
            db_session,
            test_agent.agent_id,
            {
                "event_type": "METRICS_REPORT",
                "timestamp": now,
                "hostname": "test-host",
                "cpu_usage": 99.0,
                "ram_usage": 20.0,
            },
        )

        alerts = (await db_session.execute(
            select(Alert).where(
                Alert.agent_id == test_agent.agent_id,
                Alert.event_type == "statistical_anomaly",
            )
        )).scalars().all()
        assert alerts
        alert = alerts[-1]
        assert alert.severity == "LOW"
        evidence = alert.evidence
        explanation = evidence["explanation"]
        assert explanation["version"] == EXPLANATION_VERSION
        assert explanation["severity"]["level"] == "LOW"
        assert explanation["confidence"]["level"] == "low"
        assert any(item["name"] == "baseline.mean" for item in explanation["facts"])
        assert any(item["field"] == "process.attribution" for item in explanation["unknowns"])

        detail = await client.get(
            f"/api/v1/telemetry/alerts/{alert.id}", headers=admin_auth_headers,
        )
        assert detail.status_code == 200, detail.text
        assert detail.json()["evidence"]["explanation"] == explanation
    finally:
        patterns = (
            f"anomaly:{test_agent.agent_id}:*",
            f"anomaly:streak:{test_agent.agent_id}:*",
            f"anomaly:last:{test_agent.agent_id}:*",
            f"sup:alert:{test_agent.agent_id}:*",
        )
        for pattern in patterns:
            keys = [key async for key in real_redis.scan_iter(match=pattern)]
            if keys:
                await real_redis.delete(*keys)


async def test_legacy_redis_consumer_static_alert_has_persisted_explanation(
    client: AsyncClient, admin_auth_headers, db_session, test_agent,
    real_redis, monkeypatch,
):
    class _SessionContext:
        async def __aenter__(self):
            return db_session

        async def __aexit__(self, *exc):
            return False

    consumer = rcmod.RedisConsumer.__new__(rcmod.RedisConsumer)
    consumer._engine = HeuristicEngine()
    consumer._client = real_redis

    async def _no_enrich(_alert_id):
        return None

    consumer._enrich_alert_async = _no_enrich
    monkeypatch.setattr(rcmod, "AsyncSessionLocal", lambda: _SessionContext())

    raw = json.dumps({
        "agent_id": str(test_agent.agent_id),
        "timestamp": "2026-12-26T10:00:00+00:00",
        "event_type": "PROCESS_CREATED",
        "hostname": "test-host",
        "pid": 4321,
        "process_name": "mimikatz.exe",
        "process_path": "C:\\Temp\\mimikatz.exe",
        "command_line": "sekurlsa::logonpasswords",
    })
    from app.services import alert_bus
    from app.services.event_dedup import DEDUP, fingerprint
    from app.api.schemas.common import EventSchema

    event_key = fingerprint(EventSchema.model_validate(json.loads(raw)).model_dump())
    bus_queue = alert_bus.subscribe()
    try:
        assert await consumer._process_raw(raw) is True
        bus_events = []
        while not bus_queue.empty():
            bus_events.append(bus_queue.get_nowait())
    finally:
        alert_bus.unsubscribe(bus_queue)
        DEDUP.discard(str(test_agent.agent_id), event_key)
        await real_redis.delete(f"dedup:{test_agent.agent_id}:{event_key}")

    alerts = (await db_session.execute(
        select(Alert).where(
            Alert.agent_id == test_agent.agent_id,
            Alert.event_type == "PROCESS_CREATED",
        )
    )).scalars().all()
    assert alerts
    alert = alerts[-1]
    published = next(e for e in bus_events if e.get("id") == alert.id)
    assert published["evidence"]["explanation"]["version"] == EXPLANATION_VERSION
    explanation = alert.evidence["explanation"]
    assert explanation["version"] == EXPLANATION_VERSION
    assert explanation["facts"]
    assert explanation["contributors"]
    assert explanation["severity"]["level"] == alert.severity

    detail = await client.get(
        f"/api/v1/telemetry/alerts/{alert.id}", headers=admin_auth_headers,
    )
    assert detail.status_code == 200, detail.text
    assert detail.json()["evidence"]["explanation"] == explanation


async def test_corrupt_redis_state_does_not_crash_or_overgrade(real_redis):
    rc = real_redis
    host = f"itest-{uuid.uuid4().hex[:12]}"
    host_part = _key(host.lower())
    ts = datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)
    minute = int(ts.timestamp() // 60)
    state_key = f"ueba:rate:tcp:{host_part}:cur"
    hist_key = f"ueba:rate:tcp:{host_part}:hist"
    events_key = f"ueba:rate:tcp:{host_part}:events"
    anomaly_agent = f"itest-{uuid.uuid4().hex}"
    anomaly_key = f"anomaly:{anomaly_agent}:cpu_usage"

    def event():
        return SimpleNamespace(
            timestamp=ts,
            event_type="NETWORK_FLOW",
            hostname=host,
            agent_id="itest",
            src_ip="10.1.1.5",
            dst_ip="45.33.32.200",
            src_port=51234,
            dst_port=443,
            dns_qname=None,
            flow_proto="tcp",
            flow_state=None,
            flow_bytes=120,
            flow_packets=4,
            quality="ok",
            flow_truncated=False,
            sampling=None,
            drop_reason=None,
            process_name=None,
            event_id=None,
        )

    engine = UEBAEngine(client=rc, min_samples=3, threshold=3.5, cooldown_s=600)
    anomaly_engine = AnomalyEngine(window_size=60, threshold=3.0, min_samples=3)
    try:
        # Wrong Redis type for an owned UEBA key must not crash or raise a verdict.
        await rc.set(state_key, "corrupt")
        assert await engine.analyze_event(event()) == []

        # Malformed count field is repaired instead of poisoning the host forever.
        await rc.delete(state_key, hist_key, events_key)
        await rc.hset(state_key, mapping={"minute": str(minute), "count": "bad"})
        assert await engine.analyze_event(event()) == []
        assert int(await rc.hget(state_key, "count")) == 1

        # Non-numeric/NaN/negative history entries are ignored.
        await rc.delete(state_key, hist_key, events_key)
        await rc.hset(state_key, mapping={"minute": str(minute), "count": "0"})
        await rc.rpush(hist_key, "bad", "NaN", "inf", "-5")
        alerts = await engine.analyze_event(event())
        assert all(item.get("severity") != "HIGH" for item in alerts)

        # Corrupt anomaly members and a wrong-type key must not crash or alert.
        await rc.zadd(anomaly_key, {"nan:bad": time.time(), "inf:bad": time.time(), "bad": time.time()})
        assert await anomaly_engine.analyze(anomaly_agent, {"cpu_usage": 50.0}) == []
        await rc.delete(anomaly_key)
        await rc.set(anomaly_key, "corrupt")
        assert await anomaly_engine.analyze(anomaly_agent, {"cpu_usage": 50.0}) == []
        assert await rc.type(anomaly_key) == "zset"
    finally:
        await rc.delete(state_key, hist_key, events_key, anomaly_key)
        patterns = (f"anomaly:{anomaly_agent}:*", f"anomaly:streak:{anomaly_agent}:*", f"anomaly:last:{anomaly_agent}:*")
        for pattern in patterns:
            keys = [key async for key in rc.scan_iter(match=pattern)]
            if keys:
                await rc.delete(*keys)
