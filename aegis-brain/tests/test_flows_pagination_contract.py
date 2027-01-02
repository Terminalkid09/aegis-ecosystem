"""Flows read API: offset/total contract, filters, validation and auth."""
from datetime import datetime, timedelta, timezone

import pytest

from app.core.security import create_access_token, hash_password
from app.database.models import FlowRecord, User


def _flow(agent_id, timestamp, index, **overrides):
    data = dict(
        agent_id=str(agent_id),
        flow_id=f"flow-{index}",
        timestamp=timestamp,
        src_ip=f"10.0.{index // 250}.{index % 250 + 1}",
        src_port=50000 + index,
        dst_ip="203.0.113.10",
        dst_port=443,
        flow_proto="tcp",
        direction="outbound",
        flow_state="closed",
        flow_bytes=1000 + index,
        flow_packets=10 + index,
        owner_process="curl",
        dns_qname="example.test",
        flow_sensor="conntrack",
        flow_truncated=False,
    )
    data.update(overrides)
    return FlowRecord(**data)


async def _seed_flows(db_session, test_agent):
    now = datetime.now(timezone.utc)
    rows = [
        _flow(test_agent.agent_id, now - timedelta(seconds=i), i)
        for i in range(53)
    ]
    rows.extend([
        _flow(
            "exporter-1", now - timedelta(seconds=1), 100,
            exporter="edge-router", src_ip="10.9.0.1",
            dst_ip="198.51.100.7", flow_sensor="netflow",
        ),
        _flow(
            "exporter-1", now - timedelta(seconds=2), 101,
            exporter="edge-router", src_ip="10.9.0.2",
            dst_ip="198.51.100.8", flow_sensor="netflow",
        ),
    ])
    db_session.add_all(rows)
    await db_session.commit()


async def _viewer_headers(db_session):
    viewer = User(
        username="viewer-flows",
        email="viewer-flows@example.com",
        password_hash=hash_password("viewerpass123"),
        role="viewer",
        active=True,
    )
    db_session.add(viewer)
    await db_session.commit()
    await db_session.refresh(viewer)
    token, _, _ = create_access_token(subject=str(viewer.id), role=viewer.role)
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_flows_offset_total_and_stable_order(client, admin_auth_headers, test_agent, db_session):
    await _seed_flows(db_session, test_agent)

    r1 = await client.get(
        "/api/v1/flows?hours=24&limit=20&offset=0", headers=admin_auth_headers,
    )
    assert r1.status_code == 200, r1.text
    p1 = r1.json()
    assert p1["total"] == 55
    assert p1["offset"] == 0 and p1["limit"] == 20
    assert p1["count"] == 20 and len(p1["flows"]) == 20
    assert p1["flows"][0]["flow_id"] == "flow-0"  # newest first
    assert p1["flows"][0]["agent_hostname"] == "test-host"
    page1_ids = [f["id"] for f in p1["flows"]]
    timestamps = [f["timestamp"] for f in p1["flows"]]
    assert timestamps == sorted(timestamps, reverse=True)

    r2 = await client.get(
        "/api/v1/flows?hours=24&limit=20&offset=40", headers=admin_auth_headers,
    )
    assert r2.status_code == 200, r2.text
    p2 = r2.json()
    assert p2["total"] == 55 and p2["offset"] == 40 and p2["count"] == 15
    assert {f["id"] for f in p2["flows"]}.isdisjoint(page1_ids)


@pytest.mark.asyncio
async def test_flows_filters_combine_with_total_and_offset(client, admin_auth_headers, test_agent, db_session):
    await _seed_flows(db_session, test_agent)

    r = await client.get(
        "/api/v1/flows?hours=24&exporter=edge-router&limit=1&offset=0",
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 2 and body["count"] == 1

    r2 = await client.get(
        "/api/v1/flows?hours=24&exporter=edge-router&limit=1&offset=1",
        headers=admin_auth_headers,
    )
    assert r2.status_code == 200
    assert r2.json()["total"] == 2 and r2.json()["count"] == 1
    assert r2.json()["flows"][0]["id"] != body["flows"][0]["id"]

    r_combo = await client.get(
        "/api/v1/flows?hours=24&exporter=edge-router&src_ip=10.9.0.2"
        "&dst_ip=198.51.100.8&flow_sensor=netflow",
        headers=admin_auth_headers,
    )
    assert r_combo.status_code == 200
    combo = r_combo.json()
    assert combo["total"] == 1 and combo["count"] == 1
    assert combo["flows"][0]["flow_id"] == "flow-101"

    r_empty = await client.get(
        "/api/v1/flows?hours=24&src_ip=192.0.2.99", headers=admin_auth_headers,
    )
    assert r_empty.status_code == 200
    assert r_empty.json()["total"] == 0 and r_empty.json()["count"] == 0


@pytest.mark.asyncio
async def test_flows_validation_auth_viewer_and_metadata_only(
    client, admin_auth_headers, test_agent, db_session,
):
    await _seed_flows(db_session, test_agent)
    viewer_headers = await _viewer_headers(db_session)

    assert (await client.get("/api/v1/flows")).status_code == 401
    viewer = await client.get("/api/v1/flows?limit=5", headers=viewer_headers)
    assert viewer.status_code == 200, viewer.text

    for url in (
        "/api/v1/flows?hours=0",
        "/api/v1/flows?hours=721",
        "/api/v1/flows?limit=0",
        "/api/v1/flows?limit=501",
        "/api/v1/flows?offset=-1",
    ):
        r = await client.get(url, headers=admin_auth_headers)
        assert r.status_code == 422, (url, r.status_code, r.text)

    r = await client.get(
        "/api/v1/flows?hours=24&limit=1", headers=admin_auth_headers,
    )
    flow = r.json()["flows"][0]
    assert "payload" not in flow and "pcap" not in flow and "raw" not in flow
    assert set(flow) == {
        "id", "agent_id", "exporter", "flow_id", "timestamp",
        "src_ip", "src_port", "dst_ip", "dst_port", "flow_proto",
        "direction", "flow_state", "flow_bytes", "flow_packets",
        "owner_process", "dns_qname", "flow_sensor", "flow_truncated",
        "agent_hostname",
    }


@pytest.mark.asyncio
async def test_flows_offset_bound_and_control_chars_rejected(
    client, admin_auth_headers, test_agent, db_session,
):
    await _seed_flows(db_session, test_agent)

    # The BIGINT ceiling is a valid empty page; one above must be a 422,
    # never an asyncpg overflow (500).
    big = await client.get(
        "/api/v1/flows?hours=24&limit=5&offset=9223372036854775807",
        headers=admin_auth_headers,
    )
    assert big.status_code == 200, big.text
    assert big.json()["count"] == 0
    assert big.json()["total"] == 55
    assert big.json()["offset"] == 9223372036854775807
    overflow = await client.get(
        "/api/v1/flows?offset=9223372036854775808", headers=admin_auth_headers,
    )
    assert overflow.status_code == 422, overflow.text

    # NUL/control bytes must fail validation before reaching PostgreSQL.
    for query in (
        "src_ip=%00", "dst_ip=10.0.0.1%00", "exporter=%00",
        "flow_sensor=conntrack%00", "exporter=bad%0Aname",
    ):
        r = await client.get(f"/api/v1/flows?{query}", headers=admin_auth_headers)
        assert r.status_code == 422, (query, r.status_code, r.text)

    # Filter values stay bound parameters: SQL metacharacters are literal data.
    literal = await client.get(
        "/api/v1/flows?hours=24&src_ip=%27%20OR%201%3D1--",
        headers=admin_auth_headers,
    )
    assert literal.status_code == 200
    assert literal.json()["total"] == 0 and literal.json()["count"] == 0
