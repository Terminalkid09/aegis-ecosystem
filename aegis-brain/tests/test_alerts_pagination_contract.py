"""Alerts read API: exact total, server-side search and stable paging."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.core.security import create_access_token, hash_password
from app.database.models import Agent, Alert, User


def _alert(agent_id, timestamp, *, severity="HIGH", resolved=False,
           process_name="fresh.exe", description="fresh alert"):
    return Alert(
        agent_id=agent_id,
        severity=severity,
        event_type="PROCESS_CREATED",
        process_name=process_name,
        process_path=f"C:/tmp/{process_name}",
        description=description,
        is_resolved=resolved,
        timestamp=timestamp,
    )


async def _seed_alerts(db_session, test_agent):
    now = datetime.now(timezone.utc)
    # Same timestamp on purpose: stable ordering uses id as the tie-breaker.
    db_session.add_all([
        _alert(test_agent.agent_id, now, process_name=f"fresh-{i}.exe")
        for i in range(55)
    ])
    db_session.add_all([
        _alert(
            test_agent.agent_id,
            now - timedelta(hours=1, seconds=i),
            severity="LOW",
            process_name=f"older-needle-{i}.exe",
            description="older unique match",
        )
        for i in range(5)
    ])
    db_session.add_all([
        _alert(
            test_agent.agent_id,
            now - timedelta(hours=2, seconds=i),
            severity="HIGH",
            resolved=True,
            process_name=f"resolved-{i}.exe",
        )
        for i in range(2)
    ])
    # Second host to prove hostname is searchable server-side.
    other = Agent(
        agent_id=uuid.uuid4(),
        hostname="needle-host",
        os_type="linux",
        agent_type="unified",
        device_token_hash=hash_password("agent-secret-2"),
    )
    db_session.add(other)
    await db_session.flush()
    db_session.add(_alert(
        other.agent_id,
        now - timedelta(hours=3),
        process_name="host-target.exe",
        description="on needle host",
    ))
    db_session.add(_alert(
        test_agent.agent_id,
        now - timedelta(hours=4),
        process_name="percent.exe",
        description="100% cpu literal marker",
    ))
    await db_session.commit()


async def _viewer_headers(db_session):
    viewer = User(
        username="viewer-read",
        email="viewer-read@example.com",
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
async def test_alerts_page_total_paging_and_stable_order(client, admin_auth_headers, test_agent, db_session):
    await _seed_alerts(db_session, test_agent)

    r1 = await client.get(
        "/api/v1/telemetry/alerts/page?is_resolved=false&limit=50&skip=0",
        headers=admin_auth_headers,
    )
    assert r1.status_code == 200, r1.text
    p1 = r1.json()
    assert p1["total"] == 62  # 55 fresh + 5 older-needle + 1 percent + 1 host target
    assert p1["skip"] == 0 and p1["limit"] == 50
    assert len(p1["items"]) == 50
    page1_ids = [a["id"] for a in p1["items"]]
    assert page1_ids == sorted(page1_ids, reverse=True)  # same timestamp -> id desc
    assert not any(a["process_name"].startswith("older-needle") for a in p1["items"])

    r2 = await client.get(
        "/api/v1/telemetry/alerts/page?is_resolved=false&limit=50&skip=50",
        headers=admin_auth_headers,
    )
    assert r2.status_code == 200, r2.text
    p2 = r2.json()
    assert p2["total"] == 62
    assert len(p2["items"]) == 12
    ids2 = {a["id"] for a in p2["items"]}
    assert ids2.isdisjoint(page1_ids)
    assert any(a["process_name"] == "older-needle-0.exe" for a in p2["items"])


@pytest.mark.asyncio
async def test_alerts_page_server_side_search_and_combined_filters(client, admin_auth_headers, test_agent, db_session):
    await _seed_alerts(db_session, test_agent)

    r = await client.get(
        "/api/v1/telemetry/alerts/page?is_resolved=false&limit=2&skip=0&q=older-needle",
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 5
    assert len(body["items"]) == 2
    assert all("older-needle" in a["process_name"].lower() for a in body["items"])

    r_alias = await client.get(
        "/api/v1/telemetry/alerts/page?is_resolved=false&limit=50&search=older-needle",
        headers=admin_auth_headers,
    )
    assert r_alias.status_code == 200
    assert r_alias.json()["total"] == 5

    r_combo = await client.get(
        "/api/v1/telemetry/alerts/page?is_resolved=false&severity=LOW&q=older-needle",
        headers=admin_auth_headers,
    )
    assert r_combo.status_code == 200
    assert r_combo.json()["total"] == 5

    r_miss = await client.get(
        "/api/v1/telemetry/alerts/page?is_resolved=false&severity=HIGH&q=older-needle",
        headers=admin_auth_headers,
    )
    assert r_miss.status_code == 200
    assert r_miss.json()["total"] == 0 and r_miss.json()["items"] == []

    r_host = await client.get(
        "/api/v1/telemetry/alerts/page?q=needle-host",
        headers=admin_auth_headers,
    )
    assert r_host.status_code == 200
    assert r_host.json()["total"] == 1
    assert r_host.json()["items"][0]["agent_hostname"] == "needle-host"

    # LIKE wildcards are literals, not patterns.
    r_pct = await client.get(
        "/api/v1/telemetry/alerts/page?q=100%25",
        headers=admin_auth_headers,
    )
    assert r_pct.status_code == 200
    assert r_pct.json()["total"] == 1
    assert r_pct.json()["items"][0]["process_name"] == "percent.exe"


@pytest.mark.asyncio
async def test_alerts_legacy_list_keeps_shape_and_exposes_total_header(client, admin_auth_headers, test_agent, db_session):
    await _seed_alerts(db_session, test_agent)

    r = await client.get(
        "/api/v1/telemetry/alerts?is_resolved=false&limit=50&skip=0",
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    assert isinstance(r.json(), list)
    assert len(r.json()) == 50
    assert r.headers["x-total-count"] == "62"
    assert r.headers["x-limit"] == "50"
    assert r.headers["x-offset"] == "0"

    r_search = await client.get(
        "/api/v1/telemetry/alerts?is_resolved=false&limit=2&skip=0&q=older-needle",
        headers=admin_auth_headers,
    )
    assert r_search.status_code == 200
    rows = r_search.json()
    assert isinstance(rows, list) and len(rows) == 2
    assert r_search.headers["x-total-count"] == "5"
    assert all("older-needle" in a["process_name"].lower() for a in rows)


@pytest.mark.asyncio
async def test_alerts_contract_validation_auth_and_viewer(
    client, admin_auth_headers, test_agent, db_session,
):
    await _seed_alerts(db_session, test_agent)
    viewer_headers = await _viewer_headers(db_session)

    unauth = await client.get("/api/v1/telemetry/alerts/page?limit=10")
    assert unauth.status_code == 401
    viewer = await client.get(
        "/api/v1/telemetry/alerts/page?limit=10", headers=viewer_headers,
    )
    assert viewer.status_code == 200, viewer.text
    viewer_list = await client.get(
        "/api/v1/telemetry/alerts?q=older-needle", headers=viewer_headers,
    )
    assert viewer_list.status_code == 200

    for url in (
        "/api/v1/telemetry/alerts/page?limit=0",
        "/api/v1/telemetry/alerts/page?limit=1001",
        "/api/v1/telemetry/alerts/page?skip=-1",
        "/api/v1/telemetry/alerts/page?q=" + "a" * 201,
        "/api/v1/telemetry/alerts?limit=1001",
        "/api/v1/telemetry/alerts?skip=-1",
    ):
        r = await client.get(url, headers=admin_auth_headers)
        assert r.status_code == 422, (url, r.status_code, r.text)
