"""Firewall/DNS detection coverage: SIEM rules, live flow detections, API/UI."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.database.models import Alert
from app.ingest import default_registry as registry
from app.ingest.base import UnifiedEvent
from app.rules.sigma.engine import SigmaEngine
from app.services import correlation as corr
from app.services import flow_detections, sentinelx
from app.services.correlation import CorrelationEngine

sigma = SigmaEngine()


class FakeRedis:
    def __init__(self):
        self.data = {}

    async def incr(self, key):
        self.data[key] = int(self.data.get(key, 0)) + 1
        return self.data[key]

    async def sadd(self, key, value):
        bucket = self.data.setdefault(key, set())
        before = len(bucket)
        bucket.add(value)
        return 1 if len(bucket) > before else 0

    async def scard(self, key):
        return len(self.data.get(key, set()))

    async def expire(self, key, seconds):
        return True

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.data:
            return None
        self.data[key] = value
        return True

    async def get(self, key):
        return self.data.get(key)


def _flow_event(src_ip, dst_port=443, qname=None, *, source_type="flow",
                event_type="network_flow", extra=None):
    return UnifiedEvent(
        time=datetime.now(timezone.utc),
        source="test-flow",
        source_type=source_type,
        event_id=f"ev-{uuid.uuid4().hex}",
        src_ip=src_ip,
        dst_ip="45.33.32.200",
        dst_port=dst_port,
        protocol="tcp",
        dns_query=qname,
        extra={"event_type": event_type, **(extra or {})},
    )


def test_sigma_firewall_and_dns_bundle_rules_positive_negative():
    coverage = sigma.coverage()
    assert coverage["rules_excluded"] == 0, coverage["excluded"]
    assert coverage["rules_executable"] == coverage["rules_total"]
    assert coverage["rules_total"] >= 24

    # Windows firewall denied to a C2 port fires; ordinary HTTPS deny does not.
    c2_line = (
        "2026-12-22 10:00:00 DROP TCP 10.10.0.20 45.33.32.200 "
        "51234 4444 60 S 0 0 65535 - - - - SEND"
    )
    c2_ev = registry.parse("pfirewall", c2_line, {"source": "fw-test"}).events[0]
    assert "Firewall Denied Connection To Non-Standard C2 Port" in {
        m.title for m in sigma.evaluate(c2_ev)
    }
    https_line = (
        "2026-12-22 10:00:01 DROP TCP 10.10.0.20 45.33.32.200 "
        "51235 443 60 S 0 0 65535 - - - - SEND"
    )
    https_ev = registry.parse("pfirewall", https_line, {"source": "fw-test"}).events[0]
    assert "Firewall Denied Connection To Non-Standard C2 Port" not in {
        m.title for m in sigma.evaluate(https_ev)
    }

    # Zeek DNS TXT long label fires; A query and short TXT do not.
    long_label = "a" * 36 + ".attacker.net"
    zeek = registry.parse("zeek", {
        "_path": "dns", "ts": "2026-12-22T10:00:00Z",
        "id.orig_h": "10.10.0.20", "id.resp_h": "8.8.8.8",
        "proto": "udp", "query": long_label, "qtype_name": "TXT",
        "rcode_name": "NOERROR",
    }, {"source": "zeek-test"}).events[0]
    assert "DNS TXT Query With Long Encoded Label" in {
        m.title for m in sigma.evaluate(zeek)
    }
    a_query = registry.parse("zeek", {
        "_path": "dns", "ts": "2026-12-22T10:00:00Z",
        "id.orig_h": "10.10.0.20", "id.resp_h": "8.8.8.8",
        "proto": "udp", "query": long_label, "qtype_name": "A",
        "rcode_name": "NOERROR",
    }, {"source": "zeek-test"}).events[0]
    assert "DNS TXT Query With Long Encoded Label" not in {
        m.title for m in sigma.evaluate(a_query)
    }


def test_cleartext_remote_protocol_sigma_rules():
    drop = registry.parse(
        "pfirewall",
        "2026-12-22 10:00:01 DROP TCP 10.10.0.20 203.0.113.5 51235 23 60 - - - - - - - - - SEND",
        {"source": "fw-test"}).events[0]
    assert "Firewall Denied Connection To Cleartext Remote Administration Protocol" in {
        m.title for m in sigma.evaluate(drop)
    }
    allow = registry.parse(
        "pfirewall",
        "2026-12-22 10:00:01 ALLOW TCP 10.10.0.20 203.0.113.5 51235 23 60 - - - - - - - - - SEND",
        {"source": "fw-test"}).events[0]
    assert "Firewall Denied Connection To Cleartext Remote Administration Protocol" not in {
        m.title for m in sigma.evaluate(allow)
    }
    now = datetime.now(timezone.utc)
    flow = flow_detections.flow_unified_event(uuid.uuid4(), {
        "event_type": "NETWORK_FLOW", "timestamp": now,
        "flow_id": "f-ftp", "src_ip": "10.1.1.5", "dst_ip": "203.0.113.5",
        "dst_port": 21, "flow_proto": "tcp", "owner_process": "ftp",
    })
    assert "Flow To Cleartext Remote Administration Port" in {m.title for m in sigma.evaluate(flow)}
    https = flow_detections.flow_unified_event(uuid.uuid4(), {
        "event_type": "NETWORK_FLOW", "timestamp": now,
        "flow_id": "f-https", "src_ip": "10.1.1.5", "dst_ip": "203.0.113.5",
        "dst_port": 443, "flow_proto": "tcp", "owner_process": "curl",
    })
    assert "Flow To Cleartext Remote Administration Port" not in {
        m.title for m in sigma.evaluate(https)
    }


def test_live_flow_sigma_rules_and_logsource_isolation():
    now = datetime.now(timezone.utc)
    bad = flow_detections.flow_unified_event(uuid.uuid4(), {
        "event_type": "NETWORK_FLOW", "timestamp": now,
        "flow_id": "f-bad", "src_ip": "10.1.1.5", "dst_ip": "45.33.32.200",
        "dst_port": 4444, "flow_proto": "tcp", "owner_process": "curl",
        "dns_qname": "secure-update.top",
    })
    titles = {m.title for m in sigma.evaluate(bad)}
    assert "Flow DNS Query To Frequently Abused TLD" in titles
    assert "Flow To Non-Standard Command And Control Port" in titles
    # A firewall log rule must not fire on an endpoint flow without action.
    assert "Firewall Denied Connection To Non-Standard C2 Port" not in titles
    assert "Firewall Denied Connection To Remote Administration Port" not in titles

    long_q = flow_detections.flow_unified_event(uuid.uuid4(), {
        "event_type": "NETWORK_FLOW", "timestamp": now,
        "flow_id": "f-long", "src_ip": "10.1.1.5", "dst_ip": "45.33.32.200",
        "dst_port": 53, "flow_proto": "udp", "owner_process": "dig",
        "dns_qname": ("x" * 44) + ".tunnel.net",
    })
    assert "Flow DNS Query With Suspiciously Long Label" in {
        m.title for m in sigma.evaluate(long_q)
    }

    benign = flow_detections.flow_unified_event(uuid.uuid4(), {
        "event_type": "NETWORK_FLOW", "timestamp": now,
        "flow_id": "f-good", "src_ip": "10.1.1.5", "dst_ip": "93.184.216.34",
        "dst_port": 443, "flow_proto": "tcp", "owner_process": "curl",
        "dns_qname": "cdn.example.com",
    })
    assert not {m.title for m in sigma.evaluate(benign)} & {
        "Flow DNS Query To Frequently Abused TLD",
        "Flow DNS Query With Suspiciously Long Label",
        "Flow To Non-Standard Command And Control Port",
    }


@pytest.mark.asyncio
async def test_flow_correlation_rules_fire_at_threshold(monkeypatch):
    monkeypatch.setattr(corr, "rc", FakeRedis())
    engine = CorrelationEngine()
    assert all(r.executable for r in engine.rules())

    # Port sweep: 15 distinct destination ports from the same source in window.
    src = f"sweep-{uuid.uuid4().hex[:8]}"
    matches = []
    for i in range(15):
        matches.extend(await engine.evaluate([_flow_event(src, dst_port=2000 + i)]))
    assert [m.rule_id for m in matches] == ["corr-flow-port-sweep"]
    assert matches[0].mitre == ["T1046"]
    assert await engine.evaluate([_flow_event(src, dst_port=2999)]) == []

    # DNS tunneling burst: 5 long-label queries from the same host.
    src2 = f"tunnel-{uuid.uuid4().hex[:8]}"
    long_q = ("z" * 44) + ".tunnel.net"
    matches = []
    for _ in range(5):
        matches.extend(await engine.evaluate([_flow_event(src2, 53, long_q)]))
    assert [m.rule_id for m in matches] == ["corr-flow-dns-tunnel-burst"]
    assert matches[0].observed == 5

    # Firewall repeated denied destination (SIEM firewall source type).
    src3 = f"deny-{uuid.uuid4().hex[:8]}"
    matches = []
    for _ in range(8):
        ev = _flow_event(src3, 4444, source_type="firewall", event_type="network_denied")
        matches.extend(await engine.evaluate([ev]))
    assert [m.rule_id for m in matches] == ["corr-firewall-deny-repeat"]

    # Zeek NXDOMAIN burst (DGA).
    src4 = f"dga-{uuid.uuid4().hex[:8]}"
    matches = []
    for _ in range(20):
        ev = _flow_event(src4, 53, "abc" + uuid.uuid4().hex[:8] + ".top",
                         source_type="zeek", event_type="dns_query",
                         extra={"rcode_name": "NXDOMAIN"})
        matches.extend(await engine.evaluate([ev]))
    assert [m.rule_id for m in matches] == ["corr-dns-nxdomain-burst"]


@pytest.mark.asyncio
async def test_evaluate_flow_creates_alerts_with_flow_evidence(
    db_session, test_agent, monkeypatch,
):
    async def allow(key, ttl):
        return True

    monkeypatch.setattr(sentinelx, "_claim_cooldown", allow)
    monkeypatch.setattr(corr, "rc", FakeRedis())
    data = {
        "event_type": "NETWORK_FLOW", "timestamp": datetime.now(timezone.utc),
        "flow_id": "flow-cov-1", "src_ip": "10.2.2.5", "src_port": 51234,
        "dst_ip": "45.33.32.200", "dst_port": 4444, "flow_proto": "tcp",
        "direction": "outbound", "owner_process": "curl",
        "dns_qname": ("q" * 42) + ".tunnel.net", "flow_sensor": "af_packet",
    }
    alerts = await flow_detections.evaluate_flow(db_session, test_agent.agent_id, data)
    await db_session.commit()
    assert len(alerts) == 2
    stored = (await db_session.execute(
        select(Alert).where(Alert.id.in_([a.id for a in alerts]))
    )).scalars().all()
    assert len(stored) == 2
    assert all(a.event_type == "network_flow" for a in stored)
    tunnel = next(a for a in stored if "Long Label" in a.description)
    port = next(a for a in stored if "Non-Standard Command" in a.description)
    assert tunnel.evidence["source"] == "flow-detection"
    assert tunnel.evidence["engine"] == "sigma"
    assert tunnel.evidence["flow"]["dns_qname"].endswith(".tunnel.net")
    assert port.evidence["flow"]["dst_port"] == 4444
    assert tunnel.mitre_technique_id == "T1071.004"
    assert tunnel.mitre_technique_name == "DNS"
    assert port.mitre_technique_id == "T1571"
    assert port.mitre_technique_name == "Non-Standard Port"


@pytest.mark.asyncio
async def test_network_coverage_api_and_attack_matrix(
    client, user_auth_headers,
):
    r = await client.get("/api/v1/detections/network-coverage", headers=user_auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    fw_titles = {rule["title"] for rule in body["firewall"]["rules"]}
    dns_titles = {rule["title"] for rule in body["dns"]["rules"]}
    assert "Firewall Denied Connection To Remote Administration Port" in fw_titles
    assert "Firewall Denied Connection To Non-Standard C2 Port" in fw_titles
    assert "Flow To Non-Standard Command And Control Port" in fw_titles
    fw_ids = {rule["id"] for rule in body["firewall"]["rules"]}
    assert {"corr-port-sweep", "corr-flow-port-sweep", "corr-firewall-deny-repeat"} <= fw_ids
    assert "DNS Query To Frequently Abused TLD" in dns_titles
    assert "DNS Query With Suspiciously Long Labels" in dns_titles
    assert "DNS TXT Query With Long Encoded Label" in dns_titles
    assert "Flow DNS Query To Frequently Abused TLD" in dns_titles
    assert "Flow DNS Query With Suspiciously Long Label" in dns_titles
    dns_ids = {rule["id"] for rule in body["dns"]["rules"]}
    assert {"corr-flow-dns-tunnel-burst", "corr-dns-nxdomain-burst"} <= dns_ids
    assert "SX-DOMAIN-MALICIOUS" in dns_ids and "SX-IP-MALICIOUS" in fw_ids
    assert any(c["id"] == "sentinelx_firewall_proposals" and c["available"]
               for c in body["firewall"]["capabilities"])
    assert any(c["id"] == "sentinelx_dns_proposals" and c["available"]
               for c in body["dns"]["capabilities"])
    assert "pfirewall" in body["formats"]["firewall"]
    assert "NETWORK_FLOW" in body["formats"]["live"]

    cov = await client.get("/api/v1/detections/coverage?platform=network", headers=user_auth_headers)
    assert cov.status_code == 200, cov.text
    items = {item["technique_id"]: item for item in cov.json()["items"]}
    assert items["T1571"]["technique"] == "Non-Standard Port"
    assert any(r["engine"] == "sigma" for r in items["T1571"]["rules"])
    assert items["T1071.004"]["technique"] == "DNS"
    assert any(r["engine"] == "correlation" for r in items["T1071.004"]["rules"])
    assert "T1046" in items and "T1568.002" in items
    assert items["T1568.002"]["technique"] == "Domain Generation Algorithms"
    assert any(r["engine"] == "sentinelx" for r in items["T1071"]["rules"])
    assert any(r["engine"] == "sentinelx" for r in items["T1071.004"]["rules"])


@pytest.mark.asyncio
async def test_detection_coverage_exposes_explicit_lab_only_blocked_badge(
    client, user_auth_headers,
):
    r = await client.get("/api/v1/detections/coverage", headers=user_auth_headers)
    assert r.status_code == 200, r.text
    validation = r.json()["validation"]
    assert validation["badge"] == "BLOCKED"
    assert validation["gate"] == "AUD-29-13"
    assert validation["scope"] == "lab-only"
    assert "not a production precision/recall claim" in validation["note"]

    net = await client.get("/api/v1/detections/network-coverage", headers=user_auth_headers)
    assert net.status_code == 200, net.text
    assert net.json()["validation"] == validation
