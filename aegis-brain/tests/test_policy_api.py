"""WS-N N5 API: success and rejected paths (auth, validation, shared IP)."""
import os
import shutil

import pytest
import redis.asyncio as redis

from app.core.config import settings
from app.core.redis_utils import get_redis_url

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
    client, admin_auth_headers, user_auth_headers, agent_auth_headers, test_agent, monkeypatch, tmp_path,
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
    r = await client.post("/api/v1/policy/capture/sessions", json=payload, headers=admin_auth_headers)
    assert r.status_code == 201, r.text
    session = r.json()
    assert session["state"] == "requested"
    # Wrong agent cannot upload this session.
    other_headers = {**agent_auth_headers, "X-Agent-Id": "00000000-0000-0000-0000-000000000099"}
    pcap = b"\xd4\xc3\xb2\xa1" + b"\x00" * 60
    r_bad = await client.post(
        f"/api/v1/policy/capture/sessions/{session['id']}/upload",
        headers=other_headers,
        files={"file": ("x.pcap", pcap, "application/vnd.tcpdump.pcap")},
    )
    assert r_bad.status_code in (401, 403, 404, 409, 422)
    # Non-pcap is refused.
    r_not_pcap = await client.post(
        f"/api/v1/policy/capture/sessions/{session['id']}/upload",
        headers=agent_auth_headers,
        files={"file": ("x.pcap", b"not a pcap", "application/octet-stream")},
    )
    assert r_not_pcap.status_code == 422
    r_up = await client.post(
        f"/api/v1/policy/capture/sessions/{session['id']}/upload",
        headers=agent_auth_headers,
        files={"file": ("x.pcap", pcap, "application/vnd.tcpdump.pcap")},
    )
    assert r_up.status_code == 200, r_up.text
    done = r_up.json()
    assert done["state"] == "completed" and done["file_bytes"] == len(pcap) and done["file_sha256"]
    assert os.path.exists(tmp_path / f"{session['id']}-x.pcap")
    stop = await client.post(
        f"/api/v1/policy/capture/sessions/{session['id']}/stop", headers=admin_auth_headers,
    )
    assert stop.status_code == 409  # already completed: refused, never half-stopped
    row = await client.get(f"/api/v1/policy/capture/sessions/{session['id']}", headers=admin_auth_headers)
    assert row.status_code == 200 and row.json()["state"] == "completed"
    listed = await client.get(
        f"/api/v1/policy/capture/sessions?agent_id={test_agent.agent_id}",
        headers=user_auth_headers,
    )
    assert listed.status_code == 200
    assert any(x["id"] == session["id"] for x in listed.json())
