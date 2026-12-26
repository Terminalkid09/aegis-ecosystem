"""Correlation engine HTTP E2E with disposable Postgres and Redis.

Covers brute force, process lineage and beacon through /telemetry/report with
controlled payloads: persisted Alert rows, source event fields, explanation,
provenance, MITRE, severity and confidence; Redis is real and cleaned per test.
"""
import uuid
from datetime import datetime, timezone

import pytest
import redis.asyncio as redis
from sqlalchemy import select

from app.core.config import settings
from app.core.redis_utils import get_redis_url
from app.database.models import Alert
from app.services import alert_bus

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def app_redis():
    client = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        await client.ping()
    except Exception:
        await client.aclose()
        pytest.skip("real Redis is required for correlation E2E")
    yield client
    await client.aclose()


async def _cleanup_correlation_keys(app_redis, agent_id):
    async for key in app_redis.scan_iter(match=f"corr:*{agent_id}*"):
        await app_redis.delete(key)


def _payload(agent_id, event_type, event_id, **extra):
    payload = {
        "agentId": str(agent_id),
        "eventId": event_id,
        "eventType": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hostname": "e2e-host",
        "provenance": "edr-e2e",
        "quality": "ok",
    }
    payload.update(extra)
    return payload


async def _assert_explanation(alert):
    evidence = alert.evidence
    assert evidence["source"] == "correlation-engine"
    assert evidence["provenance"] == "correlation-engine"
    assert evidence["detector"] == "correlation"
    explanation = evidence["explanation"]
    assert explanation["version"] == 1
    assert explanation["facts"] and explanation["inferences"]
    assert explanation["severity"]["level"] == alert.severity
    assert explanation["confidence"]["level"] in {"low", "medium", "high"}
    assert explanation["severity"]["rationale"] != explanation["confidence"]["rationale"]
    assert any(item["type"] == "correlation" for item in explanation["inferences"])
    assert any(field["field"] == "correlation.prior_event_ids"
               for field in explanation["unknowns"])
    assert explanation["contributors"][0]["kind"] == "detector"


async def _alerts(db_session, agent_id, event_type):
    return (await db_session.execute(
        select(Alert).where(
            Alert.agent_id == agent_id, Alert.event_type == event_type,
        ).order_by(Alert.id.desc())
    )).scalars().all()


async def test_bruteforce_syslog_http_persists_alert_with_source_payload(
    client, db_session, test_agent, agent_auth_headers, app_redis
):
    agent_id = test_agent.agent_id
    username = f"e2e-user-{uuid.uuid4().hex[:8]}"
    threshold = max(1, settings.CORR_BRUTEFORCE_THRESHOLD)
    last_event_id = None
    try:
        for i in range(threshold):
            last_event_id = f"bf-{uuid.uuid4().hex}"
            response = await client.post(
                "/api/v1/telemetry/report",
                headers=agent_auth_headers,
                json=_payload(
                    agent_id, "SYSLOG_NETWORK", last_event_id,
                    processName="sshd", process_name="sshd",
                    commandLine="Failed password for invalid user from 8.8.8.8 ssh2",
                    command_line="Failed password for invalid user from 8.8.8.8 ssh2",
                    user=username,
                ),
            )
            assert response.status_code == 200, response.text
            assert response.json() == {"status": "ok"}

        alerts = await _alerts(db_session, agent_id, "correlation_bruteforce")
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.severity == "CRITICAL"
        assert alert.mitre_tactic_id == "TA0006"
        assert alert.mitre_technique_id == "T1110"
        assert alert.mitre_technique_name == "Brute Force"
        assert alert.process_name == "syslog_auth"
        assert alert.is_resolved is False
        evidence = alert.evidence
        assert evidence["event_id"] == last_event_id
        assert evidence["event_type"] == "SYSLOG_NETWORK"
        assert evidence["hostname"] == "e2e-host"
        assert evidence["user"] == username
        assert evidence["event_provenance"] == "edr-e2e"
        assert evidence["quality"] == "ok"
        assert evidence["confidence"] == "medium"
        assert evidence["mitre_techniques"] == ["T1110"]
        assert evidence["correlation.reason"] == "failed_auth_threshold"
        assert evidence["correlation.count"] == threshold
        assert evidence["correlation.threshold"] == threshold
        assert evidence["correlation.window_seconds"] == settings.CORR_BRUTEFORCE_WINDOW_S
        await _assert_explanation(alert)
    finally:
        await _cleanup_correlation_keys(app_redis, agent_id)


async def test_process_lineage_http_persists_alert_with_source_payload(
    client, db_session, test_agent, agent_auth_headers, app_redis
):
    agent_id = test_agent.agent_id
    event_id = f"lin-{uuid.uuid4().hex}"
    try:
        response = await client.post(
            "/api/v1/telemetry/report",
            headers=agent_auth_headers,
            json=_payload(
                agent_id, "PROCESS_CREATED", event_id,
                parentPid=100, parent_pid=100,
                parentProcessName="winword.exe", parent_process_name="winword.exe",
                pid=200, processName="wscript.exe", process_name="wscript.exe",
                user="alice",
                commandLine="wscript.exe invoice.js", command_line="wscript.exe invoice.js",
            ),
        )
        assert response.status_code == 200, response.text
        assert response.json() == {"status": "ok"}

        alerts = await _alerts(db_session, agent_id, "correlation_lineage")
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.severity == "CRITICAL"
        assert alert.mitre_tactic_id == "TA0002"
        assert alert.mitre_tactic_name == "Execution"
        assert alert.mitre_technique_id == "T1204"
        assert alert.mitre_technique_name == "User Execution"
        assert alert.process_name == "wscript.exe"
        assert alert.pid == 200 and alert.parent_pid == 100
        assert alert.parent_process_name == "winword.exe"
        evidence = alert.evidence
        assert evidence["event_id"] == event_id
        assert evidence["event_type"] == "PROCESS_CREATED"
        assert evidence["hostname"] == "e2e-host"
        assert evidence["user"] == "alice"
        assert evidence["pid"] == 200
        assert evidence["parent_pid"] == 100
        assert evidence["parent_process_name"] == "winword.exe"
        assert evidence["event_provenance"] == "edr-e2e"
        assert evidence["quality"] == "ok"
        assert evidence["correlation.reason"] == "suspicious_parent_child"
        assert evidence["correlation.parent_process_name"] == "winword.exe"
        assert evidence["correlation.child_process_name"] == "wscript.exe"
        assert evidence["confidence"] == "medium"
        await _assert_explanation(alert)

        # A later child from the same flagged parent escalates through the
        # previously_flagged_parent branch instead of duplicating the pair alert.
        again = await client.post(
            "/api/v1/telemetry/report",
            headers=agent_auth_headers,
            json=_payload(
                agent_id, "PROCESS_CREATED", f"lin-{uuid.uuid4().hex}",
                parentPid=100, parent_pid=100,
                parentProcessName="winword.exe", parent_process_name="winword.exe",
                pid=201, processName="wscript.exe", process_name="wscript.exe",
                user="alice",
            ),
        )
        assert again.status_code == 200, again.text
        lineage = await _alerts(db_session, agent_id, "correlation_lineage")
        assert len(lineage) == 2
        assert lineage[0].evidence["correlation.reason"] == "previously_flagged_parent"
        assert lineage[0].evidence["correlation.parent_flagged_technique_id"] == "T1204"
        assert lineage[0].mitre_technique_id == "T1204"
        assert sum(
            1 for a in lineage
            if a.evidence["correlation.reason"] == "suspicious_parent_child"
        ) == 1
    finally:
        await _cleanup_correlation_keys(app_redis, agent_id)


async def test_beacon_connection_http_persists_alert_with_source_payload(
    client, db_session, test_agent, agent_auth_headers, app_redis
):
    agent_id = test_agent.agent_id
    samples = max(2, settings.CORR_BEACON_MIN_SAMPLES)
    last_event_id = None
    bus_queue = alert_bus.subscribe()
    try:
        for _ in range(samples):
            last_event_id = f"bcn-{uuid.uuid4().hex}"
            response = await client.post(
                "/api/v1/telemetry/report",
                headers=agent_auth_headers,
                json=_payload(
                    agent_id, "CONNECTION_ESTABLISHED", last_event_id,
                    pid=7777, processName="beacon.exe", process_name="beacon.exe",
                    user="bob",
                    networkConnections=[
                        {"remote": "8.8.8.8:443", "state": "ESTABLISHED"}
                    ],
                    network_connections=[
                        {"remote": "8.8.8.8:443", "state": "ESTABLISHED"}
                    ],
                ),
            )
            assert response.status_code == 200, response.text
            assert response.json() == {"status": "ok"}

        bus_events = []
        while not bus_queue.empty():
            bus_events.append(bus_queue.get_nowait())
        alerts = await _alerts(db_session, agent_id, "correlation_beacon")
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.severity == "HIGH"
        assert alert.mitre_tactic_id == "TA0011"
        assert alert.mitre_tactic_name == "Command and Control"
        assert alert.mitre_technique_id == "T1071"
        assert alert.mitre_technique_name == "Application Layer Protocol"
        assert alert.process_name == "beacon.exe"
        assert alert.pid == 7777
        evidence = alert.evidence
        assert evidence["event_id"] == last_event_id
        assert evidence["event_type"] == "CONNECTION_ESTABLISHED"
        assert evidence["hostname"] == "e2e-host"
        assert evidence["user"] == "bob"
        assert evidence["pid"] == 7777
        assert evidence["event_provenance"] == "edr-e2e"
        assert evidence["quality"] == "ok"
        assert evidence["correlation.reason"] == "periodic_connections"
        assert evidence["correlation.remote_host"] == "8.8.8.8"
        assert evidence["correlation.samples"] == samples
        assert evidence["correlation.window_seconds"] == settings.CORR_BEACON_WINDOW_S
        assert evidence["confidence"] == "medium"
        await _assert_explanation(alert)
        published = next(e for e in bus_events if e.get("id") == alert.id)
        assert published["event_type"] == "correlation_beacon"
        assert published["mitre_technique_id"] == "T1071"
        assert published["evidence"]["explanation"]["version"] == 1
    finally:
        alert_bus.unsubscribe(bus_queue)
        await _cleanup_correlation_keys(app_redis, agent_id)
