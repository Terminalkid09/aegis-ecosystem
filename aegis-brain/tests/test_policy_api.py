"""WS-N N5 API: success and rejected paths (auth, validation, shared IP)."""
import os
import shutil

import pytest
import redis.asyncio as redis
from sqlalchemy import select

from app.core.config import settings
from app.core.redis_utils import get_redis_url
from app.database.models import AuditLog, FlowRecord

SINKHOLE_BASE = {
    "action": "sinkhole", "selector": "domain", "value": "ads.example",
    "ttl_s": 120, "scope": "both", "reason": "block ads domain",
    "provider": "dns_sinkhole",
}


@pytest.mark.asyncio
async def test_policy_api_rejects_unauthorised_and_invalid_requests(
    client, admin_auth_headers, user_auth_headers,
):
    r = await client.post("/api/v1/policy/rules", json=SINKHOLE_BASE, headers=user_auth_headers)
    assert r.status_code == 403
    r = await client.post("/api/v1/policy/rules", json=SINKHOLE_BASE, headers=admin_auth_headers)
    assert r.status_code == 201
    rule = r.json()
    assert rule["state"] == "proposed"

    # Validation rejection (shared IP refusal) has the literal detail.
    bad = await client.post(
        "/api/v1/policy/rules",
        json={**SINKHOLE_BASE, "action": "block", "selector": "ip", "value": "8.8.8.8",
              "provider": "nftables", "scope": "egress"},
        headers=admin_auth_headers,
    )
    assert bad.status_code == 422
    assert bad.json()["detail"].startswith("shared infrastructure refusal: 8.8.8.8")

    # Apply before approve is refused; approve needs admin; dry-run returns literal text.
    r = await client.post(f"/api/v1/policy/rules/{rule['id']}/apply", headers=admin_auth_headers)
    assert r.status_code == 409
    r = await client.post(f"/api/v1/policy/rules/{rule['id']}/approve", headers=user_auth_headers)
    assert r.status_code == 403
    r = await client.post(f"/api/v1/policy/rules/{rule['id']}/approve", headers=admin_auth_headers)
    assert r.status_code == 200 and r.json()["state"] == "approved"
    r = await client.post(f"/api/v1/policy/rules/{rule['id']}/dry-run", headers=admin_auth_headers)
    assert r.status_code == 200
    assert "dnsmasq --test --conf-file=" in r.json()["dry_run"]
    assert "address=/ads.example/" in r.json()["dry_run"]
    listed = await client.get("/api/v1/policy/rules", headers=user_auth_headers)
    assert listed.status_code == 200 and any(x["id"] == rule["id"] for x in listed.json())
    devs = await client.get(f"/api/v1/policy/rules/{rule['id']}/devices", headers=admin_auth_headers)
    assert devs.status_code == 200 and devs.json()[0]["status"] == "pending"


@pytest.mark.asyncio
async def test_firewall_dns_split_routes_dns_block_and_targets(
    client, admin_auth_headers, test_agent,
):
    dns_payload = {
        "action": "block", "selector": "domain_suffix", "value": "nxdomain.example",
        "ttl_s": 120, "reason": "block domain through NXDOMAIN",
    }
    r = await client.post("/api/v1/dns/rules", json=dns_payload, headers=admin_auth_headers)
    assert r.status_code == 201, r.text
    dns_rule = r.json()
    assert dns_rule["provider"] == "dns_sinkhole" and dns_rule["scope"] == "both"
    assert dns_rule["action"] == "block"

    # DNS endpoint forces the DNS provider; firewall endpoint refuses DNS rules.
    r = await client.post(
        "/api/v1/dns/rules", json={**dns_payload, "provider": "nftables"}, headers=admin_auth_headers,
    )
    assert r.status_code == 422
    r = await client.post("/api/v1/firewall/rules", json=SINKHOLE_BASE, headers=admin_auth_headers)
    assert r.status_code == 422 and "dns" in r.json()["detail"].lower()

    firewall_payload = {
        "action": "block", "selector": "ip", "value": "203.0.113.10",
        "ttl_s": 300, "scope": "egress", "reason": "block test destination",
        "provider": "nftables",
    }
    r = await client.post("/api/v1/firewall/rules", json=firewall_payload, headers=admin_auth_headers)
    assert r.status_code == 201, r.text
    firewall_rule = r.json()

    agent_payload = {
        "action": "block", "selector": "ip", "value": "203.0.113.11",
        "ttl_s": 300, "scope": "egress", "reason": "block test destination on agent",
        "provider": "aegis_agent", "target_type": "agent", "target": str(test_agent.agent_id),
    }
    r = await client.post("/api/v1/firewall/rules", json=agent_payload, headers=admin_auth_headers)
    assert r.status_code == 201, r.text
    agent_rule = r.json()
    assert agent_rule["target_label"] == "test-host"
    fetched = await client.get(f"/api/v1/firewall/rules/{agent_rule['id']}", headers=admin_auth_headers)
    assert fetched.status_code == 200 and fetched.json()["target_label"] == "test-host"

    fw_list = await client.get("/api/v1/firewall/rules", headers=admin_auth_headers)
    dns_list = await client.get("/api/v1/dns/rules", headers=admin_auth_headers)
    assert fw_list.status_code == 200 and dns_list.status_code == 200
    fw_ids = {x["id"] for x in fw_list.json()}
    dns_ids = {x["id"] for x in dns_list.json()}
    assert firewall_rule["id"] in fw_ids and dns_rule["id"] not in fw_ids
    assert dns_rule["id"] in dns_ids and firewall_rule["id"] not in dns_ids
    assert (await client.get(f"/api/v1/firewall/rules/{dns_rule['id']}", headers=admin_auth_headers)).status_code == 404
    assert (await client.get(f"/api/v1/dns/rules/{firewall_rule['id']}", headers=admin_auth_headers)).status_code == 404

    dry = await client.post(f"/api/v1/dns/rules/{dns_rule['id']}/dry-run", headers=admin_auth_headers)
    assert dry.status_code == 200, dry.text
    text = dry.json()["dry_run"]
    assert "local=/nxdomain.example/" in text and "address=/nxdomain.example/" not in text

    targets = await client.get("/api/v1/firewall/targets", headers=admin_auth_headers)
    assert targets.status_code == 200
    body = targets.json()
    assert "agents" in body and "groups" in body
    assert any(
        agent["agent_id"] == str(test_agent.agent_id) and agent["hostname"] == "test-host"
        for agent in body["agents"]
    )

    # Legacy /policy list still sees both families.
    legacy = await client.get("/api/v1/policy/rules", headers=admin_auth_headers)
    legacy_ids = {x["id"] for x in legacy.json()}
    assert {dns_rule["id"], firewall_rule["id"]}.issubset(legacy_ids)


@pytest.mark.asyncio
async def test_dns_sinkhole_rule_applies_and_rolls_back_via_api(
    client, admin_auth_headers, monkeypatch, tmp_path,
):
    from pathlib import Path
    if not (shutil.which(settings.POLICY_DNSMASQ_BIN) or Path(settings.POLICY_DNSMASQ_BIN).exists()):
        pytest.skip("dnsmasq binary not installed in this environment")
    monkeypatch.setattr(settings, "POLICY_DNSMASQ_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "POLICY_DNSMASQ_RELOAD_CMD", "")
    r = await client.post("/api/v1/policy/rules", json=SINKHOLE_BASE, headers=admin_auth_headers)
    rule_id = r.json()["id"]
    await client.post(f"/api/v1/policy/rules/{rule_id}/approve", headers=admin_auth_headers)
    applied = await client.post(f"/api/v1/policy/rules/{rule_id}/apply", headers=admin_auth_headers)
    assert applied.status_code == 200
    body = applied.json()
    assert body["state"] == "applied" and body["expires_at"] and body["rollback_token"]
    files = list(tmp_path.glob("aegis-*.conf"))
    assert len(files) == 1 and "address=/ads.example/" in files[0].read_text(encoding="utf-8")
    devs = await client.get(f"/api/v1/policy/rules/{rule_id}/devices", headers=admin_auth_headers)
    assert devs.json()[0]["status"] == "applied" and devs.json()[0]["applied_ruleset_hash"]
    rolled = await client.post(f"/api/v1/policy/rules/{rule_id}/rollback", headers=admin_auth_headers)
    assert rolled.status_code == 200 and rolled.json()["state"] == "rolled_back"
    assert list(tmp_path.glob("aegis-*.conf")) == []


@pytest.mark.asyncio
async def test_capture_session_api_and_agent_upload(
    client, admin_auth_headers, user_auth_headers, agent_auth_headers, test_agent, db_session, monkeypatch, tmp_path,
):
    rc = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        await rc.ping()
    except Exception:
        await rc.aclose()
        pytest.skip("real Redis is required for capture command queue")
    await rc.aclose()
    monkeypatch.setattr(settings, "POLICY_CAPTURE_DIR", str(tmp_path))
    payload = {
        "agent_id": str(test_agent.agent_id), "iface": "eth0",
        "reason": "capture test session", "duration_s": 10,
        "max_bytes": 4096, "max_packets": 100,
    }
    r = await client.post("/api/v1/capture/sessions", json=payload, headers=admin_auth_headers)
    assert r.status_code == 201, r.text
    session = r.json()
    assert session["state"] == "requested"
    # Wrong agent cannot upload this session.
    other_headers = {**agent_auth_headers, "X-Agent-Id": "00000000-0000-0000-0000-000000000099"}
    pcap = b"\xd4\xc3\xb2\xa1" + b"\x00" * 60
    r_bad = await client.post(
        f"/api/v1/capture/sessions/{session['id']}/upload",
        headers=other_headers,
        files={"file": ("x.pcap", pcap, "application/vnd.tcpdump.pcap")},
    )
    assert r_bad.status_code in (401, 403, 404, 409, 422)
    # Non-pcap is refused.
    r_not_pcap = await client.post(
        f"/api/v1/capture/sessions/{session['id']}/upload",
        headers=agent_auth_headers,
        files={"file": ("x.pcap", b"not a pcap", "application/octet-stream")},
    )
    assert r_not_pcap.status_code == 422
    # No file yet: download is a clean 404 for an authorized analyst.
    missing = await client.get(
        f"/api/v1/capture/sessions/{session['id']}/download", headers=admin_auth_headers,
    )
    assert missing.status_code == 404
    r_up = await client.post(
        f"/api/v1/capture/sessions/{session['id']}/upload",
        headers=agent_auth_headers,
        files={"file": ("x.pcap", pcap, "application/vnd.tcpdump.pcap")},
    )
    assert r_up.status_code == 200, r_up.text
    done = r_up.json()
    assert done["state"] == "completed" and done["file_bytes"] == len(pcap) and done["file_sha256"]
    assert os.path.exists(tmp_path / f"{session['id']}-x.pcap")
    # Viewer/user cannot download; analyst/admin can and gets the exact pcap.
    denied = await client.get(
        f"/api/v1/capture/sessions/{session['id']}/download", headers=user_auth_headers,
    )
    assert denied.status_code == 403
    download = await client.get(
        f"/api/v1/capture/sessions/{session['id']}/download", headers=admin_auth_headers,
    )
    assert download.status_code == 200 and download.content == pcap
    assert "attachment" in download.headers.get("content-disposition", "")
    audit = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "capture.download")
    )).scalars().all()
    assert any(row.resource_id == session["id"] for row in audit)
    stop = await client.post(
        f"/api/v1/capture/sessions/{session['id']}/stop", headers=admin_auth_headers,
    )
    assert stop.status_code == 409  # already completed: refused, never half-stopped
    row = await client.get(f"/api/v1/capture/sessions/{session['id']}", headers=admin_auth_headers)
    assert row.status_code == 200 and row.json()["state"] == "completed"
    listed = await client.get(
        f"/api/v1/capture/sessions?agent_id={test_agent.agent_id}",
        headers=user_auth_headers,
    )
    assert listed.status_code == 200
    assert any(x["id"] == session["id"] for x in listed.json())
    legacy = await client.get("/api/v1/policy/capture/sessions", headers=user_auth_headers)
    assert legacy.status_code == 200 and any(x["id"] == session["id"] for x in legacy.json())


@pytest.mark.asyncio
async def test_flows_return_agent_hostname_for_enrolled_agents(
    client, admin_auth_headers, db_session, test_agent,
):
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    db_session.add(FlowRecord(
        agent_id=str(test_agent.agent_id), flow_id="f-host", timestamp=now,
        src_ip="10.0.0.5", src_port=51244, dst_ip="203.0.113.10", dst_port=443,
        flow_proto="tcp", direction="outbound", flow_state="closed",
        flow_bytes=4096, flow_packets=12, owner_process="curl",
        dns_qname="ads.example", flow_sensor="conntrack", flow_truncated=False,
    ))
    db_session.add(FlowRecord(
        agent_id="exporter-1", exporter="edge-router", flow_id="f-exp", timestamp=now,
        src_ip="10.0.0.6", dst_ip="198.51.100.7", flow_proto="udp",
        dns_qname="example.test", flow_sensor="netflow", flow_truncated=False,
    ))
    await db_session.commit()
    r = await client.get("/api/v1/flows?hours=24&limit=50", headers=admin_auth_headers)
    assert r.status_code == 200, r.text
    by_id = {flow["flow_id"]: flow for flow in r.json()["flows"]}
    assert by_id["f-host"]["agent_hostname"] == "test-host"
    assert by_id["f-exp"]["agent_hostname"] is None
