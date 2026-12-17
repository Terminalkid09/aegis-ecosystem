"""WS-H ingest: DECOY_ACCESS decisions, scanner annotation, severity, budget, containment."""
import time
import uuid
from datetime import datetime, timezone

import pytest
import redis.asyncio as redis
from sqlalchemy import select

from app.core.config import settings
from app.core.metrics import render_prometheus
from app.core.redis_utils import get_redis_url
from app.database.models import Agent, Alert, SiemEvent
from app.models.policy import PolicyRule
from app.models.honeytoken import HoneytokenIncident
from app.services.command_queue import (
    command_queue_name, dead_letter_queue_name, pop_commands, processing_queue_name,
)
from app.services.honeytoken import service as ht_service


@pytest.fixture
async def real_redis():
    rc = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        await rc.ping()
    except Exception:
        await rc.aclose()
        pytest.skip("real Redis is required for honeytoken containment tests")
    yield rc
    await rc.aclose()


async def _clean(agent_id: str, rc):
    for key in (
        command_queue_name(agent_id), processing_queue_name(agent_id),
        dead_letter_queue_name(agent_id),
    ):
        await rc.delete(key)


async def _prepare(db_session, test_agent, monkeypatch, *, profile="linux"):
    test_agent.ip_address = "192.0.2.55"
    test_agent.hostname = "test-host"
    test_agent.os_type = "linux"
    await db_session.commit()
    rows = await ht_service.generate_set(db_session, str(test_agent.agent_id), profile, "admin")
    return rows


def _event(aid, row, process="cat", mechanism="open-inotify", event_id=None):
    return {
        "agent_id": aid,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "DECOY_ACCESS",
        "hostname": "test-host",
        "event_id": event_id or str(uuid.uuid4()),
        "schema_version": 2,
        "canary_id": row.canary_id,
        "decoy_path": row.path,
        "access_mechanism": mechanism,
        "access_process": process,
    }


async def _alerts(db_session, aid):
    return (await db_session.execute(
        select(Alert).where(Alert.agent_id == uuid.UUID(aid), Alert.event_type == "DECOY_ACCESS")
        .order_by(Alert.id)
    )).scalars().all()


@pytest.mark.asyncio
async def test_known_hit_alert_proposal_and_unknown_refusal(
    client, test_agent, agent_auth_headers, admin_auth_headers, db_session, monkeypatch,
):
    monkeypatch.setattr(settings, "HONEYTOKEN_AUTO_CONTAIN", False)
    rows = await _prepare(db_session, test_agent, monkeypatch)
    row = rows[0]
    aid = str(test_agent.agent_id)

    t0 = time.perf_counter()
    r = await client.post(
        "/api/v1/telemetry/report",
        json=_event(aid, row), headers=agent_auth_headers,
    )
    elapsed = time.perf_counter() - t0
    assert r.status_code == 200
    # H4: read -> event -> alert -> proposal well under 10 s.
    assert elapsed < 10.0
    alerts = await _alerts(db_session, aid)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.severity == "HIGH"
    assert alert.evidence["scanner"] is False
    assert alert.evidence["canary_id"] == row.canary_id
    assert alert.evidence["access_process"] == "cat"
    assert alert.evidence["access_mechanism"] == "open-inotify"

    incidents = (await client.get(
        f"/api/v1/honeytoken/incidents?canary_id={row.canary_id}", headers=admin_auth_headers
    )).json()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["alert_id"] == alert.id
    assert inc["severity"] == "HIGH" and inc["scanner"] is False
    assert inc["containment_status"] == "proposed"
    assert inc["policy_rule_id"] is None
    proposal = inc["proposal"]
    assert proposal["type"] == "containment" and proposal["applyable"] is True
    assert proposal["target_agent"] == aid and proposal["host_ip"] == "192.0.2.55"
    assert proposal["ttl_s"] == int(settings.HONEYTOKEN_CONTAIN_TTL_S)
    assert proposal["rule"]["action"] == "block"
    assert proposal["rule"]["match"] == {"src_cidr": "192.0.2.55/32"}
    assert proposal["rule"]["provider"] == "aegis_agent"
    assert proposal["rule"]["target"] == aid
    assert row.canary_id in proposal["rule"]["reason"]
    assert "POLICY_APPLY" in proposal["dry_run"]
    assert "effect" in proposal and "block" in proposal["effect"]

    # Unknown canary: event refused, no Alert, dedicated counter.
    unknown = await client.post(
        "/api/v1/telemetry/report",
        json={
            "agent_id": aid,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "DECOY_ACCESS",
            "hostname": "test-host",
            "event_id": str(uuid.uuid4()),
            "schema_version": 2,
            "canary_id": "canary_does_not_exist",
            "decoy_path": r"C:\Users\a\Desktop\x.txt",
            "access_mechanism": "open-inotify",
            "access_process": "cat",
        },
        headers=agent_auth_headers,
    )
    assert unknown.status_code == 200
    assert len(await _alerts(db_session, aid)) == 1
    metrics = render_prometheus()
    assert "aegis_honeytoken_unknown_canary_total" in metrics


@pytest.mark.asyncio
async def test_foreign_canary_is_refused(
    client, test_agent, agent_auth_headers, db_session, monkeypatch,
):
    rows = await _prepare(db_session, test_agent, monkeypatch)
    other = Agent(
        agent_id=uuid.uuid4(), hostname="other-host", os_type="windows",
        agent_type="unified", device_token_hash="x",
    )
    db_session.add(other)
    await db_session.commit()
    # The same canary belongs to test_agent only: another agent cannot claim it.
    foreign = await ht_service.handle_decoy_access_event(db_session, other, {
        "canary_id": rows[0].canary_id,
        "decoy_path": rows[0].path,
        "access_mechanism": "audit-4663",
        "access_process": "notepad.exe",
    })
    assert foreign["alerts"] == []
    incidents = (await db_session.execute(
        select(HoneytokenIncident).where(HoneytokenIncident.canary_id == rows[0].canary_id)
    )).scalars().all()
    assert incidents == []


@pytest.mark.asyncio
async def test_scanner_read_is_annotation_without_alert(
    client, test_agent, agent_auth_headers, admin_auth_headers, db_session, monkeypatch,
):
    rows = await _prepare(db_session, test_agent, monkeypatch)
    row = rows[0]
    aid = str(test_agent.agent_id)
    r = await client.post(
        "/api/v1/telemetry/report",
        json=_event(aid, row, process=r"C:\Program Files\Windows Defender\MsMpEng.exe"),
        headers=agent_auth_headers,
    )
    assert r.status_code == 200
    assert await _alerts(db_session, aid) == []
    incidents = (await client.get(
        f"/api/v1/honeytoken/incidents?canary_id={row.canary_id}", headers=admin_auth_headers
    )).json()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["scanner"] is True and inc["severity"] == "INFO"
    assert inc["alert_id"] is None and inc["containment_status"] == "annotation"
    assert inc["proposal"] is None
    assert "aegis_honeytoken_scanner_annotations_total" in render_prometheus()


@pytest.mark.asyncio
async def test_logon_attempt_escalates_to_critical(
    client, test_agent, agent_auth_headers, admin_auth_headers, db_session, monkeypatch,
):
    rows = await _prepare(db_session, test_agent, monkeypatch)
    row = next(r for r in rows if r.decoy_username)
    aid = str(test_agent.agent_id)
    low = await client.post(
        "/api/v1/telemetry/report",
        json=_event(aid, row, process="cmd.exe"), headers=agent_auth_headers,
    )
    assert low.status_code == 200
    alerts = await _alerts(db_session, aid)
    assert alerts[-1].severity == "HIGH"

    db_session.add(SiemEvent(
        time=datetime.now(timezone.utc),
        source="test-security",
        source_type="windows_security",
        event_id=str(uuid.uuid4()),
        severity="INFO",
        ocsf_class_uid=0,
        hostname="test-host",
        user=row.decoy_username,
        signature_id="4625",
        message="An account failed to log on.",
    ))
    await db_session.commit()
    high = await client.post(
        "/api/v1/telemetry/report",
        json=_event(aid, row, process="cmd.exe"), headers=agent_auth_headers,
    )
    assert high.status_code == 200
    alerts = await _alerts(db_session, aid)
    assert len(alerts) == 2
    assert alerts[-1].severity == "CRITICAL"
    assert alerts[-1].evidence["logon_attempt"] is True
    incidents = (await client.get(
        f"/api/v1/honeytoken/incidents?canary_id={row.canary_id}", headers=admin_auth_headers
    )).json()
    assert incidents[0]["severity"] == "CRITICAL"


@pytest.mark.asyncio
async def test_auto_containment_is_bounded_by_hourly_budget(
    client, test_agent, agent_auth_headers, admin_auth_headers, db_session, monkeypatch, real_redis,
):
    aid = str(test_agent.agent_id)
    await _clean(aid, real_redis)
    monkeypatch.setattr(settings, "HONEYTOKEN_AUTO_CONTAIN", True)
    monkeypatch.setattr(settings, "HONEYTOKEN_CONTAIN_BUDGET_PER_HOUR", 3)
    monkeypatch.setattr(settings, "HONEYTOKEN_CONTAIN_TTL_S", 180)
    rows = await _prepare(db_session, test_agent, monkeypatch)
    row = rows[0]
    # Acceptance H5: a burst of 20 synthetic hits applies at most the budget.
    for _ in range(20):
        r = await client.post(
            "/api/v1/telemetry/report",
            json=_event(aid, row, process="cat"), headers=agent_auth_headers,
        )
        assert r.status_code == 200

    rules = (await db_session.execute(
        select(PolicyRule).where(PolicyRule.target == aid).order_by(PolicyRule.created_at)
    )).scalars().all()
    assert len(rules) == 3
    for rule in rules:
        assert rule.action == "block" and rule.selector == "ip" and rule.value == "192.0.2.55"
        assert rule.match["src_cidr"].startswith("192.0.2.55")
        assert rule.provider == "aegis_agent" and rule.target_type == "agent"
        assert rule.ttl_s == 180
        assert rule.created_by == f"honeytoken:{row.canary_id}"
        assert row.canary_id in rule.reason
        assert rule.state == "delivering"

    cmds = await pop_commands(real_redis, aid, 10)
    assert len(cmds) == 3
    assert all(c["command"] == "POLICY_APPLY" for c in cmds)
    assert all(c["policy"]["action"] == "block" for c in cmds)

    incidents = (await client.get(
        f"/api/v1/honeytoken/incidents?canary_id={row.canary_id}", headers=admin_auth_headers
    )).json()
    assert len(incidents) == 20
    statuses = [i["containment_status"] for i in incidents]
    assert statuses.count("queued") == 3
    assert statuses.count("budget_exceeded") == 17
    assert len(await _alerts(db_session, aid)) == 20
    assert "aegis_honeytoken_budget_exceeded_total" in render_prometheus()
    assert "aegis_honeytoken_containment_total" in render_prometheus()


@pytest.mark.asyncio
async def test_manual_contain_applies_proposal_once(
    client, test_agent, agent_auth_headers, admin_auth_headers, db_session, monkeypatch, real_redis,
):
    aid = str(test_agent.agent_id)
    await _clean(aid, real_redis)
    monkeypatch.setattr(settings, "HONEYTOKEN_AUTO_CONTAIN", False)
    rows = await _prepare(db_session, test_agent, monkeypatch)
    row = rows[0]
    r = await client.post(
        "/api/v1/telemetry/report",
        json=_event(aid, row), headers=agent_auth_headers,
    )
    assert r.status_code == 200
    incidents = (await client.get(
        f"/api/v1/honeytoken/incidents?canary_id={row.canary_id}", headers=admin_auth_headers
    )).json()
    incident_id = incidents[0]["id"]
    assert incidents[0]["policy_rule_id"] is None

    contained = await client.post(
        f"/api/v1/honeytoken/incidents/{incident_id}/contain", headers=admin_auth_headers
    )
    assert contained.status_code == 200
    body = contained.json()
    assert body["policy_rule_id"] and body["policy_rule_id"].startswith("pol_")
    assert body["containment_status"] == "queued"
    assert body["proposal"]["policy_rule_id"] == body["policy_rule_id"]
    assert body["proposal"]["rollback"].endswith("/rollback")
    rule = await db_session.get(PolicyRule, body["policy_rule_id"])
    assert rule is not None and rule.action == "block"
    again = await client.post(
        f"/api/v1/honeytoken/incidents/{incident_id}/contain", headers=admin_auth_headers
    )
    assert again.status_code == 422
    assert "containment already applied" in again.json()["detail"]
    cmds = await pop_commands(real_redis, aid, 10)
    assert len(cmds) == 1 and cmds[0]["command"] == "POLICY_APPLY"
