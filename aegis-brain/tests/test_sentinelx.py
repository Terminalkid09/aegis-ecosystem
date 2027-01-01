"""SentinelX automatic enrichment, configurable rules and draft proposals."""
import socket

import pytest
from sqlalchemy import select

from app.database.models import Alert, AuditLog, IPReputation
from app.models.policy import PolicyRule
from app.services import osint_service, sentinelx


def _vt_ip(malicious: int = 15, suspicious: int = 0, harmless: int = 3, undetected: int = 2, abuse: int = 0):
    return {
        "target": "198.51.100.10",
        "sources": {
            "virustotal": {
                "malicious": malicious, "suspicious": suspicious,
                "harmless": harmless, "undetected": undetected,
            },
            "abuseipdb": {"abuseConfidenceScore": abuse},
            "shodan": {"country": "NL", "org": "Example"},
        },
    }


def _vt_domain(malicious: int = 4, suspicious: int = 0):
    return {
        "sources": {
            "virustotal": {
                "malicious": malicious, "suspicious": suspicious,
                "harmless": 10, "undetected": 6,
            },
            "dns": {"error": "resolve_failed"},
        },
    }


def test_evaluate_reports_labels_confidence_and_errors():
    ip_v = sentinelx.evaluate_ip_report("198.51.100.10", _vt_ip(15, 0, 3, 2))
    assert ip_v["label"] == "malicious" and ip_v["confidence"] == 75
    assert sentinelx.evaluate_ip_report("198.51.100.10", _vt_ip(3, 0, 14, 3))["label"] == "suspicious"
    abuse_only = {
        "sources": {
            "virustotal": {"error": "api_key_not_configured"},
            "abuseipdb": {"abuseConfidenceScore": 80},
        }
    }
    verdict = sentinelx.evaluate_ip_report("198.51.100.10", abuse_only)
    assert verdict["label"] == "malicious" and verdict["confidence"] == 80
    none = sentinelx.evaluate_ip_report("198.51.100.10", {"sources": {"virustotal": {"error": "x"}}})
    assert none["label"] == "unknown" and none["confidence"] == 0

    dom = sentinelx.evaluate_domain_report("evil.example", _vt_domain(4, 0))
    assert dom["label"] == "malicious" and dom["confidence"] == 80
    assert sentinelx.evaluate_domain_report("evil.example", _vt_domain(1, 0))["label"] == "suspicious"
    assert sentinelx.evaluate_domain_report("evil.example", _vt_domain(0, 0))["label"] == "known"
    unknown = sentinelx.evaluate_domain_report(
        "evil.example", {"sources": {"virustotal": {"error": "api_key_not_configured"}}}
    )
    assert unknown["label"] == "unknown"


def test_extract_alert_indicators_uses_structured_evidence_and_skips_files():
    alert = Alert(
        agent_id="00000000-0000-0000-0000-000000000001",
        severity="HIGH",
        process_name="curl",
        event_type="CONNECTION_ESTABLISHED",
        description="connection to 45.33.32.157 from C:\\Windows\\System32\\cmd.exe to Evil-Domain.Example.",
        evidence={
            "dst_ip": "45.33.32.157",
            "src_ip": "10.0.0.5",
            "dns_qname": "c2.evil-domain.example.",
            "remote": "45.33.32.156:443",
            "process_path": "C:\\Windows\\System32\\cmd.exe",
            "artifact": "dropper.dll",
        },
    )
    ips, domains = sentinelx.extract_alert_indicators(alert)
    assert "45.33.32.157" in ips and "45.33.32.156" in ips
    assert "10.0.0.5" not in ips
    assert "evil-domain.example" in domains and "c2.evil-domain.example" in domains
    assert not any(d.endswith((".exe", ".dll")) for d in domains)


@pytest.mark.asyncio
async def test_fetch_domain_info_runs_virustotal_without_dns(monkeypatch):
    async def fake_vt(client, domain, db=None):
        return {"malicious": 3, "suspicious": 0, "harmless": 8, "undetected": 1}

    def fail_dns(host):
        raise socket.gaierror("no resolution")

    monkeypatch.setattr(osint_service, "_virustotal_domain_lookup", fake_vt)
    monkeypatch.setattr(socket, "gethostbyname", fail_dns)
    result = await osint_service.fetch_domain_info("malware.example")
    assert result["sources"]["dns"]["error"] == "resolve_failed"
    assert result["sources"]["virustotal"]["malicious"] == 3


@pytest.mark.asyncio
async def test_rules_are_configurable_via_apsettings_with_validation(client, db_session, admin_auth_headers, user_auth_headers):
    r = await client.get("/api/v1/sentinelx/rules", headers=user_auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    ids = {rule["id"] for rule in body["rules"]}
    assert ids == {r["id"] for r in sentinelx.DEFAULT_RULES}
    assert set(body["providers"]) == {"virustotal", "abuseipdb", "shodan"}
    assert body["rules"][0]["enabled"] is True

    r = await client.patch(
        "/api/v1/sentinelx/rules/SX-IP-MALICIOUS",
        json={"enabled": False}, headers=user_auth_headers,
    )
    assert r.status_code == 403
    r = await client.patch(
        "/api/v1/sentinelx/rules/SX-IP-MALICIOUS",
        json={"unknown_field": 1}, headers=admin_auth_headers,
    )
    assert r.status_code == 422
    r = await client.patch(
        "/api/v1/sentinelx/rules/SX-IP-MALICIOUS",
        json={"min_confidence": 200}, headers=admin_auth_headers,
    )
    assert r.status_code == 422
    r = await client.patch(
        "/api/v1/sentinelx/rules/NOPE", json={"enabled": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 404

    r = await client.patch(
        "/api/v1/sentinelx/rules/SX-IP-MALICIOUS",
        json={"enabled": False, "auto_propose": False, "min_confidence": 70},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    rule = r.json()
    assert rule["enabled"] is False and rule["auto_propose"] is False
    assert rule["min_confidence"] == 70
    again = await client.get("/api/v1/sentinelx/rules", headers=user_auth_headers)
    ip_rule = next(x for x in again.json()["rules"] if x["id"] == "SX-IP-MALICIOUS")
    assert ip_rule["enabled"] is False and ip_rule["auto_propose"] is False
    assert ip_rule["min_confidence"] == 70
    audits = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "sentinelx.rule_update")
    )).scalars().all()
    assert any(row.resource_id == "SX-IP-MALICIOUS" for row in audits)

    # Disabled/auto_propose false is enforced in verdict matching.
    verdict = sentinelx.evaluate_ip_report("198.51.100.10", _vt_ip(15, 0, 3, 2))
    rules = await sentinelx.load_rules(db_session, include_internal=True)
    assert sentinelx._match_rules(rules, verdict) == []


@pytest.mark.asyncio
async def test_enrichment_creates_alert_and_draft_firewall_proposal_with_dedupe(
    db_session, test_agent, monkeypatch,
):
    async def allow(key, ttl):
        return True

    monkeypatch.setattr(sentinelx, "_claim_cooldown", allow)
    ip = "45.33.32.158"
    data = _vt_ip(15, 0, 3, 2, abuse=80)
    data["target"] = ip
    await sentinelx.save_cached_report(db_session, "ip", ip, data)
    verdict, _ = await sentinelx.enrich_ip(db_session, ip, fetch_missing=False)
    assert verdict["label"] == "malicious" and verdict["confidence"] == 80
    await db_session.commit()
    rep = (await db_session.execute(
        select(IPReputation).where(IPReputation.ip_address == ip)
    )).scalars().first()
    assert rep is not None and rep.label == "malicious" and rep.confidence == 80

    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", process_name="curl",
        event_type="CONNECTION_ESTABLISHED",
        description=f"outbound connection to {ip}",
        evidence={"dst_ip": ip, "src_ip": "10.0.0.5"},
    )
    db_session.add(alert)
    await db_session.commit()
    created = await sentinelx.handle_alert_verdicts(db_session, alert, [verdict])
    await db_session.commit()
    assert len(created) == 1
    ev = created[0].evidence
    assert ev["source"] == "sentinelx" and ev["sentinelx_rule_id"] == "SX-IP-MALICIOUS"
    rule_id = ev["proposed_rule_id"]
    explanation = ev["explanation"]
    assert explanation["version"] == 1
    assert explanation["severity"]["level"] == "HIGH"
    assert any(f["name"] == "indicator" and f["value"] == ip
               for f in explanation["facts"])
    assert any(f["name"] == "proposal.rule_id" for f in explanation["facts"])
    assert any(u["field"] == "proposal.approval" for u in explanation["unknowns"])
    assert any("admin approval" in i["statement"] for i in explanation["inferences"])
    rule = await db_session.get(PolicyRule, rule_id)
    assert rule.state == "proposed" and rule.created_by == "sentinelx"
    assert rule.provider == "aegis_agent" and rule.action == "block"
    assert rule.target == str(test_agent.agent_id)
    assert rule.scope == "egress" and rule.match.get("dst_cidr") == f"{ip}/32"
    assert rule.ticket_ref == "SENTINELX:SX-IP-MALICIOUS"

    # A second alert for the same IP reuses the active proposal (no duplicates).
    alert2 = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", process_name="wget",
        event_type="CONNECTION_ESTABLISHED", description=f"again {ip}",
        evidence={"dst_ip": ip},
    )
    db_session.add(alert2)
    await db_session.commit()
    created2 = await sentinelx.handle_alert_verdicts(db_session, alert2, [verdict])
    await db_session.commit()
    assert len(created2) == 1
    assert created2[0].evidence["proposed_rule_id"] == rule_id
    assert created2[0].evidence["proposed_state"] == "duplicate"
    rows = (await db_session.execute(
        select(PolicyRule).where(PolicyRule.value == ip, PolicyRule.created_by == "sentinelx")
    )).scalars().all()
    assert len(rows) == 1


@pytest.mark.asyncio
async def test_sinkhole_dns_proposal_dedupe_respects_action(db_session):
    import uuid

    domain = f"sinkhole-{uuid.uuid4().hex[:10]}.example"
    await sentinelx.save_cached_report(db_session, "domain", domain, _vt_domain(4, 0))
    await db_session.commit()
    verdict, _ = await sentinelx.enrich_domain(db_session, domain, fetch_missing=False)
    assert verdict["label"] == "malicious"
    rule = {
        **sentinelx._DEFAULT_BY_ID["SX-DOMAIN-MALICIOUS"],
        "dns_action": "sinkhole",
    }
    first, outcome, note = await sentinelx._propose_rule(
        db_session, rule, verdict, agent_id=None, source_alert_id=None, role=None,
    )
    await db_session.flush()
    assert first is not None and outcome == "proposed" and note is None
    assert first.action == "sinkhole"
    second, outcome2, note2 = await sentinelx._propose_rule(
        db_session, rule, verdict, agent_id=None, source_alert_id=None, role=None,
    )
    await db_session.commit()
    assert second is not None and second.id == first.id
    assert outcome2 == "duplicate" and note2 is None
    rows = (await db_session.execute(
        select(PolicyRule).where(
            PolicyRule.value == domain,
            PolicyRule.provider == "dns_sinkhole",
            PolicyRule.action == "sinkhole",
        )
    )).scalars().all()
    assert len(rows) == 1


@pytest.mark.asyncio
async def test_flow_verdicts_propose_dns_and_firewall_only_from_cached_intel(
    db_session, test_agent, monkeypatch,
):
    async def allow(key, ttl):
        return True

    monkeypatch.setattr(sentinelx, "_claim_cooldown", allow)
    ip = "45.33.32.170"
    domain = "malware-flow.example"
    db_session.add(IPReputation(
        ip_address=ip, label="malicious", confidence=90, source="seed", details={},
    ))
    await sentinelx.save_cached_report(db_session, "domain", domain, _vt_domain(4, 0))
    await db_session.commit()

    flow = {
        "flow_id": "f-sx-1", "src_ip": "10.0.0.9", "src_port": 51111,
        "dst_ip": ip, "dst_port": 443, "flow_proto": "tcp", "direction": "outbound",
        "owner_process": "curl", "dns_qname": domain,
    }
    created = await sentinelx.observe_flow(db_session, test_agent.agent_id, flow)
    await db_session.commit()
    types = sorted(a.event_type for a in created)
    assert types == ["sentinelx_domain_verdict", "sentinelx_ip_verdict"]
    proposals = (await db_session.execute(
        select(PolicyRule).where(PolicyRule.created_by == "sentinelx")
    )).scalars().all()
    by_provider = {p.provider: p for p in proposals}
    assert set(by_provider) == {"aegis_agent", "dns_sinkhole"}
    fw = by_provider["aegis_agent"]
    assert fw.value == ip and fw.scope == "egress" and fw.target == str(test_agent.agent_id)
    dns = by_provider["dns_sinkhole"]
    assert dns.value == domain and dns.selector == "domain" and dns.action == "block"
    assert dns.scope == "both" and dns.target_type is None

    # Second flow: cooldown-permitting, policy dedupe keeps one active rule each.
    created_again = await sentinelx.observe_flow(db_session, test_agent.agent_id, flow)
    await db_session.commit()
    assert all(a.evidence.get("proposed_state") == "duplicate" for a in created_again)
    rows = (await db_session.execute(
        select(PolicyRule).where(PolicyRule.created_by == "sentinelx")
    )).scalars().all()
    assert len(rows) == 2


@pytest.mark.asyncio
async def test_sentinelx_api_lists_verdicts_and_proposals_with_target_label(
    client, db_session, test_agent, admin_auth_headers, user_auth_headers, monkeypatch,
):
    async def allow(key, ttl):
        return True

    monkeypatch.setattr(sentinelx, "_claim_cooldown", allow)
    ip = "45.33.32.171"
    data = _vt_ip(15, 0, 3, 2)
    data["target"] = ip
    await sentinelx.save_cached_report(db_session, "ip", ip, data)
    verdict, _ = await sentinelx.enrich_ip(db_session, ip, fetch_missing=False)
    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", process_name="curl",
        event_type="CONNECTION_ESTABLISHED", description=f"to {ip}",
        evidence={"dst_ip": ip},
    )
    db_session.add(alert)
    await db_session.commit()
    await sentinelx.handle_alert_verdicts(db_session, alert, [verdict])
    await db_session.commit()

    verdicts = await client.get("/api/v1/sentinelx/verdicts", headers=user_auth_headers)
    assert verdicts.status_code == 200, verdicts.text
    items = verdicts.json()["items"]
    assert any(x["event_type"] == "sentinelx_ip_verdict" and x["agent_hostname"] == "test-host" for x in items)
    assert any(x["evidence"].get("proposed_rule_id") for x in items)

    proposals = await client.get("/api/v1/sentinelx/proposals", headers=user_auth_headers)
    assert proposals.status_code == 200, proposals.text
    p_items = proposals.json()["items"]
    match = next(x for x in p_items if x["value"] == ip)
    assert match["state"] == "proposed" and match["target_label"] == "test-host"
    assert match["provider"] == "aegis_agent"
    assert match["ticket_ref"] == "SENTINELX:SX-IP-MALICIOUS"


@pytest.mark.asyncio
async def test_enrichment_propagates_indicator_fields_and_notifies(
    db_session, test_agent, monkeypatch,
):
    from app.database.models import ThreatReport
    from app.services import alert_enrichment, telegram_notifier

    async def allow(key, ttl):
        return True

    monkeypatch.setattr(sentinelx, "_claim_cooldown", allow)
    ip = "45.33.32.158"
    digest = "b" * 64
    verdict = sentinelx.evaluate_ip_report(ip, _vt_ip(15, 0, 3, 2, abuse=80))
    verdict["indicator"] = ip
    verdict["indicator_type"] = "ip"
    data = _vt_ip(15, 0, 3, 2, abuse=80)
    data["target"] = ip

    async def fake_enrich_ip(db, value, fetch_missing=True):
        return verdict, data

    async def fake_report(alert, osint_data):
        return {"summary": "mock", "confidence": "medium",
                "recommended_actions": [], "detailed_analysis": ""}

    notified = []
    published = []

    async def fake_notify(db, alert):
        notified.append(alert)

    monkeypatch.setattr(sentinelx, "enrich_ip", fake_enrich_ip)
    monkeypatch.setattr(alert_enrichment, "generate_threat_report", fake_report)
    monkeypatch.setattr(telegram_notifier, "notify_alert", fake_notify)
    monkeypatch.setattr(
        "app.services.alert_bus.publish_alert",
        lambda alert: published.append(alert),
        raising=False,
    )

    class _SessionContext:
        async def __aenter__(self):
            return db_session

        async def __aexit__(self, *exc):
            return False

    monkeypatch.setattr(alert_enrichment, "AsyncSessionLocal", lambda: _SessionContext())

    alert = Alert(
        agent_id=test_agent.agent_id,
        severity="HIGH",
        process_name="curl.exe",
        event_type="PROCESS_CREATED",
        description="outbound connection",
        evidence={
            "dst_ip": ip,
            "process": {"cmdline": "curl https://c2.evil.example/beacon"},
            "artifact": {"sha256": digest},
        },
    )
    db_session.add(alert)
    await db_session.commit()

    await alert_enrichment.enrich_alert(alert.id)
    await db_session.commit()

    rows = (await db_session.execute(
        select(Alert).where(Alert.event_type == "sentinelx_ip_verdict")
    )).scalars().all()
    assert rows
    sentinel_alert = rows[-1]
    assert sentinel_alert.evidence["context"]["indicator_fields"] == ["evidence.dst_ip"]
    assert sentinel_alert.evidence["context"]["source_command_line"].startswith("curl https://")
    assert any(item.id == sentinel_alert.id for item in notified)
    assert any(item.id == sentinel_alert.id for item in published)
    report = (await db_session.execute(
        select(ThreatReport).where(ThreatReport.alert_id == alert.id)
    )).scalars().first()
    assert report is not None
    assert "evidence.dst_ip" in report.osint_data["_extraction"]["indicator_fields"]
    assert digest in report.osint_data["_extraction"]["hashes"]
