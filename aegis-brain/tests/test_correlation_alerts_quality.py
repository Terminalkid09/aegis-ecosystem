"""Quality of alerts emitted by the endpoint correlation engine.

The legacy correlation engine (brute force, lineage, beacon) must emit alerts
with structured evidence, provenance, canonical MITRE fields and an explanation
that keeps facts, inferences and unknowns separate. Fake Redis/DB only: no
network and no real remediation.
"""
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from app.api.schemas.common import EventSchema
from app.core.config import settings
from app.rules.correlation_engine import CorrelationEngine


class FakeRedis:
    def __init__(self):
        self.kv = {}
        self.ttl = {}
        self.zsets = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.kv:
            return None
        self.kv[key] = value
        if ex:
            self.ttl[key] = ex
        return True

    async def delete(self, key):
        self.kv.pop(key, None)
        self.zsets.pop(key, None)
        return 1

    async def incr(self, key):
        self.kv[key] = int(self.kv.get(key, 0)) + 1
        return self.kv[key]

    async def expire(self, key, seconds):
        self.ttl[key] = seconds
        return True

    async def zadd(self, key, mapping):
        self.zsets.setdefault(key, {}).update(mapping)

    async def zremrangebyrank(self, key, start, end):
        bucket = self.zsets.get(key, {})
        items = sorted(bucket.items(), key=lambda pair: float(pair[1]))
        if end < 0:
            end = len(items) + end
        for member, _score in items[start:end + 1]:
            bucket.pop(member, None)

    async def zcard(self, key):
        return len(self.zsets.get(key, {}))

    async def zrange(self, key, start, end):
        bucket = self.zsets.get(key, {})
        items = sorted(bucket.items(), key=lambda pair: float(pair[1]))
        return [member for member, _score in items]


class FakeDB:
    def __init__(self):
        self.added = []

    def add(self, obj):
        self.added.append(obj)

    async def flush(self):
        return None

    def alerts(self):
        return [o for o in self.added if o.__class__.__name__ == "Alert"]


def _event(**kw):
    base = {
        "agent_id": str(uuid4()),
        "timestamp": datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc),
        "event_type": "PROCESS_CREATED",
        "hostname": "web-01",
        "event_id": str(uuid4()),
        "provenance": "agent",
        "quality": "ok",
    }
    base.update(kw)
    return EventSchema(**base)


def _assert_explanation(alert):
    evidence = alert.evidence
    assert isinstance(evidence, dict)
    assert evidence["source"] == "correlation-engine"
    assert evidence["provenance"] == "correlation-engine"
    assert evidence["detector"] == "correlation"
    explanation = evidence["explanation"]
    assert explanation["version"] == 1
    assert explanation["facts"] and explanation["inferences"]
    assert explanation["severity"]["level"] == alert.severity
    assert explanation["severity"]["rationale"] != explanation["confidence"]["rationale"]
    assert any(item["type"] == "correlation" for item in explanation["inferences"])
    assert any(field["field"] == "correlation.prior_event_ids"
               for field in explanation["unknowns"])
    assert explanation["contributors"][0]["kind"] == "detector"
    assert explanation["contributors"][0]["id"].startswith("correlation_")


@pytest.mark.asyncio
async def test_bruteforce_alert_has_evidence_explanation_and_mitre():
    engine = CorrelationEngine()
    engine.redis = FakeRedis()
    db = FakeDB()
    event = _event(
        event_type="SYSLOG_NETWORK", process_name="sshd",
        command_line="Failed password for invalid user admin from 203.0.113.9 port 51000 ssh2",
        user="admin",
    )
    for _ in range(max(1, settings.CORR_BRUTEFORCE_THRESHOLD)):
        await engine._brute_force_detection(event, db)
    alerts = db.alerts()
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.event_type == "correlation_bruteforce"
    assert alert.severity == "CRITICAL"
    assert alert.mitre_tactic_id == "TA0006"
    assert alert.mitre_technique_id == "T1110"
    assert alert.mitre_technique_name == "Brute Force"
    assert alert.evidence["event_id"] == event.event_id
    assert alert.evidence["user"] == "admin"
    assert alert.evidence["correlation.count"] == max(1, settings.CORR_BRUTEFORCE_THRESHOLD)
    assert alert.evidence["correlation.window_seconds"] == settings.CORR_BRUTEFORCE_WINDOW_S
    _assert_explanation(alert)


@pytest.mark.asyncio
async def test_lineage_alert_uses_pair_severity_and_propagates_mitre_to_child():
    engine = CorrelationEngine()
    engine.redis = FakeRedis()
    db = FakeDB()
    agent_id = str(uuid4())
    parent = _event(
        agent_id=agent_id, process_name="wscript.exe",
        parent_process_name="explorer.exe", pid=200, parent_pid=100,
    )
    await engine._process_lineage_alert(parent, db)
    first = db.alerts()[0]
    assert first.event_type == "correlation_lineage"
    assert first.severity == "MEDIUM"  # stessa severità della coppia canonica S002
    assert first.mitre_tactic_id == "TA0005"
    assert first.mitre_technique_id == "T1218"
    assert first.evidence["correlation.reason"] == "suspicious_parent_child"
    assert first.evidence["correlation.parent_process_name"] == "explorer.exe"
    _assert_explanation(first)

    child = _event(
        agent_id=agent_id, process_name="cmd.exe",
        parent_process_name="explorer.exe", pid=201, parent_pid=100,
    )
    await engine._process_lineage_alert(child, db)
    flagged = db.alerts()[1]
    assert flagged.event_type == "correlation_lineage"
    assert flagged.evidence["correlation.reason"] == "previously_flagged_parent"
    assert flagged.evidence["correlation.parent_flagged_event_type"] == "PROCESS_CREATED"
    assert flagged.mitre_technique_id == "T1218"
    assert flagged.mitre_tactic_name == "Defense Evasion"
    _assert_explanation(flagged)


@pytest.mark.asyncio
async def test_lineage_reads_legacy_parent_marker_without_inventing_mitre():
    engine = CorrelationEngine()
    fake = FakeRedis()
    engine.redis = fake
    db = FakeDB()
    event = _event(
        process_name="cmd.exe", parent_process_name="explorer.exe",
        pid=201, parent_pid=100,
    )
    fake.kv[f"corr:mal-parent:{event.agent_id}:100"] = "1"
    await engine._process_lineage_alert(event, db)
    alert = db.alerts()[0]
    assert alert.evidence["correlation.reason"] == "previously_flagged_parent"
    assert alert.mitre_technique_id is None
    _assert_explanation(alert)


@pytest.mark.asyncio
async def test_analyze_returns_created_correlation_alerts():
    engine = CorrelationEngine()
    engine.redis = FakeRedis()
    db = FakeDB()
    event = _event(
        process_name="wscript.exe", parent_process_name="winword.exe",
        pid=200, parent_pid=100,
    )
    created = await engine.analyze(event, db)
    assert len(created) == 1
    assert created[0] is db.alerts()[0]
    assert created[0].event_type == "correlation_lineage"
    assert created[0].evidence["explanation"]["version"] == 1


@pytest.mark.asyncio
async def test_beacon_alert_has_remote_facts_and_mitre():
    engine = CorrelationEngine()
    engine.redis = FakeRedis()
    db = FakeDB()
    event = _event(
        process_name="agent.exe", pid=42,
        network_connections=[{"remote": "198.51.100.23:443", "state": "ESTABLISHED"}],
    )
    for _ in range(max(2, settings.CORR_BEACON_MIN_SAMPLES) + 1):
        await engine._beacon_detection(event, db)
    alerts = db.alerts()
    assert alerts
    alert = alerts[0]
    assert alert.event_type == "correlation_beacon"
    assert alert.evidence["correlation.remote_host"] == "198.51.100.23"
    assert alert.evidence["correlation.remote_ports"] == "443"
    assert alert.evidence["correlation.samples"] >= settings.CORR_BEACON_MIN_SAMPLES
    assert alert.mitre_tactic_id == "TA0011"
    assert alert.mitre_technique_id == "T1071"
    _assert_explanation(alert)
