"""WS-H registry/API: fixed decoy set, idempotency, retire, distribution, inventory."""
import hashlib
import json

import pytest
import redis.asyncio as redis
from sqlalchemy import select

from app.core.redis_utils import get_redis_url
from app.models.honeytoken import HoneytokenFile
from app.services.command_queue import (
    command_queue_name, dead_letter_queue_name, pop_commands, processing_queue_name,
)


@pytest.fixture
async def real_redis():
    rc = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        await rc.ping()
    except Exception:
        await rc.aclose()
        pytest.skip("real Redis is required for honeytoken command tests")
    yield rc
    await rc.aclose()


async def _clean(agent_id: str, rc):
    for key in (
        command_queue_name(agent_id), processing_queue_name(agent_id),
        dead_letter_queue_name(agent_id),
    ):
        await rc.delete(key)


@pytest.mark.asyncio
async def test_generate_is_fixed_idempotent_and_safe(
    client, admin_auth_headers, user_auth_headers, test_agent, db_session,
):
    aid = str(test_agent.agent_id)
    forbidden = await client.post(
        f"/api/v1/honeytoken/agents/{aid}/generate",
        json={"profile": "linux"}, headers=user_auth_headers,
    )
    assert forbidden.status_code == 403
    r = await client.post(
        f"/api/v1/honeytoken/agents/{aid}/generate",
        json={"profile": "windows"}, headers=admin_auth_headers,
    )
    assert r.status_code == 201
    rows = r.json()
    assert len(rows) == 5
    ids = [x["canary_id"] for x in rows]
    assert len(set(ids)) == 5
    paths = [x["path"] for x in rows]
    assert len(set(paths)) == 5
    assert any(p.endswith(r"\.aws\credentials") for p in paths)
    assert any(p.endswith(r"\.ssh\id_rsa.bak") for p in paths)
    assert all(x["state"] == "active" for x in rows)
    assert all(x["mode"] == "defense" for x in rows)

    db_rows = (await db_session.execute(
        select(HoneytokenFile).where(HoneytokenFile.agent_id == aid)
    )).scalars().all()
    assert len(db_rows) == 5
    by_kind = {row.kind: row for row in db_rows}
    for row in db_rows:
        assert row.mode == "defense"
        assert row.sha256 == hashlib.sha256(row.content.encode("utf-8")).hexdigest()
        assert "canary_id" not in row.content
        assert ".invalid" not in row.content
        assert "AEGIS DECOY" not in row.content
        assert row.decoy_username and not row.decoy_username.startswith("aegis-decoy-")
        assert row.decoy_username in ("m.rossi", "l.bianchi", "a.verdi", "g.ferrari", "s.conti",
                                      "d.marino", "f.ricci", "e.gallo", "c.romano", "p.colombo")
    assert "-----BEGIN RSA PRIVATE KEY-----" in by_kind["ssh_key"].content
    assert "-----END RSA PRIVATE KEY-----" in by_kind["ssh_key"].content
    assert "BEGIN OPENSSH PRIVATE KEY" not in by_kind["ssh_key"].content
    assert "AKIA" in by_kind["aws_creds"].content
    assert "AKIADECOY" not in by_kind["aws_creds"].content
    assert "AKIA" + "IOSFODNN7EXAMPLE" not in by_kind["aws_creds"].content
    assert "aws_secret_access_key = " in by_kind["aws_creds"].content
    assert "name,url,username,password,note" in by_kind["browser_export"].content
    assert "corp.local" in by_kind["password_file"].content
    assert "corp.local" in by_kind["browser_export"].content

    again = await client.post(
        f"/api/v1/honeytoken/agents/{aid}/generate",
        json={"profile": "windows"}, headers=admin_auth_headers,
    )
    assert again.status_code == 201
    assert [x["canary_id"] for x in again.json()] == ids or set(
        x["canary_id"] for x in again.json()
    ) == set(ids)
    assert len(again.json()) == 5

    bad = await client.post(
        f"/api/v1/honeytoken/agents/{aid}/generate",
        json={"profile": "macos"}, headers=admin_auth_headers,
    )
    assert bad.status_code == 422
    bad_mode = await client.post(
        f"/api/v1/honeytoken/agents/{aid}/generate",
        json={"profile": "windows", "mode": "stealth"}, headers=admin_auth_headers,
    )
    assert bad_mode.status_code == 422
    missing = await client.post(
        "/api/v1/honeytoken/agents/00000000-0000-0000-0000-000000000000/generate",
        json={"profile": "linux"}, headers=admin_auth_headers,
    )
    assert missing.status_code == 404


@pytest.mark.asyncio
async def test_lab_mode_and_custom_org_domain(
    client, admin_auth_headers, test_agent, db_session, monkeypatch,
):
    from app.database.models import Agent
    from app.core.config import settings

    lab_agent = Agent(
        agent_id=__import__("uuid").uuid4(), hostname="lab-host", os_type="linux",
        agent_type="unified", device_token_hash="x",
    )
    db_session.add(lab_agent)
    await db_session.commit()
    await db_session.refresh(lab_agent)
    lab_id = str(lab_agent.agent_id)
    r = await client.post(
        f"/api/v1/honeytoken/agents/{lab_id}/generate",
        json={"profile": "linux", "mode": "lab"}, headers=admin_auth_headers,
    )
    assert r.status_code == 201
    rows = r.json()
    assert all(x["mode"] == "lab" for x in rows)
    for row in rows:
        assert row["decoy_username"].startswith("aegis-decoy-")
    db_rows = (await db_session.execute(
        select(HoneytokenFile).where(HoneytokenFile.agent_id == lab_id)
    )).scalars().all()
    assert all(f"# canary_id: {row.canary_id}" in row.content for row in db_rows)
    assert any(".invalid" in row.content for row in db_rows)

    domain_agent = Agent(
        agent_id=__import__("uuid").uuid4(), hostname="defense-host", os_type="windows",
        agent_type="unified", device_token_hash="x",
    )
    db_session.add(domain_agent)
    await db_session.commit()
    await db_session.refresh(domain_agent)
    monkeypatch.setattr(settings, "HONEYTOKEN_ORG_DOMAIN", "acme-widgets.local")
    r = await client.post(
        f"/api/v1/honeytoken/agents/{domain_agent.agent_id}/generate",
        json={"profile": "windows"}, headers=admin_auth_headers,
    )
    assert r.status_code == 201
    db_rows = (await db_session.execute(
        select(HoneytokenFile).where(HoneytokenFile.agent_id == str(domain_agent.agent_id))
    )).scalars().all()
    assert all(".invalid" not in row.content for row in db_rows)
    assert any("acme-widgets.local" in row.content for row in db_rows)


@pytest.mark.asyncio
async def test_distribute_retire_and_inventory_reconciliation(
    client, admin_auth_headers, agent_auth_headers, test_agent, db_session, real_redis,
):
    aid = str(test_agent.agent_id)
    await _clean(aid, real_redis)
    await client.post(
        f"/api/v1/honeytoken/agents/{aid}/generate",
        json={"profile": "linux"}, headers=admin_auth_headers,
    )
    listed = (await client.get(
        f"/api/v1/honeytoken/files?agent_id={aid}", headers=admin_auth_headers
    )).json()
    assert len(listed) == 5
    rows = {r["canary_id"]: r for r in listed}

    # C5 DECOY_INSTALL: full decoy content, sha256 and canary id in the payload.
    dist = await client.post(
        f"/api/v1/honeytoken/agents/{aid}/distribute",
        json={}, headers=admin_auth_headers,
    )
    assert dist.status_code == 200 and dist.json()["count"] == 5
    cmds = await pop_commands(real_redis, aid, 10)
    assert len(cmds) == 1 and cmds[0]["command"] == "DECOY_INSTALL"
    decoys = cmds[0]["decoys"]
    assert len(decoys) == 5
    assert all(d["canary_id"] and d["path"] and d["content"] and len(d["sha256"]) == 64 for d in decoys)

    # One retired decoy is never re-issued and queues DECOY_REMOVE.
    first_id = listed[0]["canary_id"]
    retired = await client.post(
        f"/api/v1/honeytoken/files/{first_id}/retire", headers=admin_auth_headers
    )
    assert retired.status_code == 200 and retired.json()["state"] == "retired"
    rm = await pop_commands(real_redis, aid, 10)
    assert len(rm) == 1 and rm[0]["command"] == "DECOY_REMOVE"
    assert len(rm[0]["decoys"]) == 1 and "content" not in rm[0]["decoys"][0]
    await client.post(
        f"/api/v1/honeytoken/agents/{aid}/generate",
        json={"profile": "linux"}, headers=admin_auth_headers,
    )
    after = (await client.get(
        f"/api/v1/honeytoken/files?agent_id={aid}", headers=admin_auth_headers
    )).json()
    assert len(after) == 5
    assert next(x for x in after if x["canary_id"] == first_id)["state"] == "retired"

    # Out-of-band deletion reported by DECOY_INVENTORY ACK marks the file lost.
    entries = []
    target_id = listed[1]["canary_id"]
    for cid, row in rows.items():
        if cid == first_id:
            continue
        entries.append({
            "canary_id": cid,
            "present": cid != target_id,
            "sha256": "" if cid == target_id else row["sha256"],
        })
    ack = await client.post(
        "/api/v1/telemetry/commands/ack",
        json={
            "command": "DECOY_INVENTORY",
            "status": "ok",
            "details": json.dumps({"mechanism": "open-inotify", "inventory": entries}),
        },
        headers=agent_auth_headers,
    )
    assert ack.status_code == 200
    files = (await client.get(
        f"/api/v1/honeytoken/files?agent_id={aid}", headers=admin_auth_headers
    )).json()
    by_id = {x["canary_id"]: x for x in files}
    assert by_id[target_id]["state"] == "lost"
    assert by_id[target_id]["mechanism"] == "open-inotify"
    assert by_id[first_id]["state"] == "retired"
    others = [cid for cid in rows if cid not in (first_id, target_id)]
    assert all(by_id[cid]["state"] == "active" for cid in others)

    await db_session.refresh(test_agent)
    assert (test_agent.capabilities or {}).get("honeytoken") == "open-inotify"

    # Heartbeat capability persistence (H3): each host declares its mechanism.
    hb = await client.post(
        "/api/v1/telemetry/heartbeat",
        json={"agent_version": "5.0.0", "capabilities": {"honeytoken": "audit-4663"}},
        headers=agent_auth_headers,
    )
    assert hb.status_code == 200
    await db_session.refresh(test_agent)
    assert test_agent.capabilities["honeytoken"] == "audit-4663"
