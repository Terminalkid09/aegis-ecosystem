"""Contract tests for the read-only Time Machine window."""
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from app.database.models import Agent, Alert, FlowRecord, Incident, SiemEvent, Telemetry
from app.services.time_machine import (
    build_time_machine,
    normalize_at,
    normalize_minutes,
)


def test_normalize_rejects_future_and_assumes_utc_for_naive_datetimes():
    now = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
    assert normalize_at(datetime(2026, 12, 23, 11, 59), now=now) == datetime(
        2026, 12, 23, 11, 59, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="future"):
        normalize_at(now + timedelta(minutes=10), now=now)
    assert normalize_minutes(0) == 1
    assert normalize_minutes(99999) == 1440


@pytest.mark.asyncio
async def test_time_machine_is_closed_window_and_excludes_records_after_at(db_session):
    now = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
    at = now - timedelta(minutes=10)
    agent_id = uuid4()
    db_session.add(Agent(
        agent_id=agent_id, hostname="tm-host", os_type="linux", agent_type="unified",
        last_seen=now, created_at=now - timedelta(days=1),
    ))
    db_session.add_all([
        SiemEvent(
            time=at - timedelta(minutes=20), source="fw", source_type="firewall",
            event_id="too-old", severity="low", message="before window", hostname="tm-host",
        ),
        SiemEvent(
            time=at - timedelta(minutes=5), source="fw", source_type="firewall",
            event_id="inside-1", severity="high", message="inside window", hostname="tm-host",
        ),
        SiemEvent(
            time=at, source="fw", source_type="firewall",
            event_id="inside-edge", severity="medium", message="at boundary", hostname="tm-host",
        ),
        SiemEvent(
            time=at + timedelta(minutes=5), source="fw", source_type="firewall",
            event_id="after-at", severity="critical", message="after at", hostname="tm-host",
        ),
        SiemEvent(
            time=at - timedelta(minutes=4), source="kraken", source_type="kraken",
            event_id="kraken-inside", severity="high", message="kraken in window",
            hostname="kraken-sensor", extra={"kraken": {"sensor": "ssh", "session_id": "s-1"}},
        ),
        SiemEvent(
            time=at + timedelta(minutes=4), source="kraken", source_type="kraken",
            event_id="kraken-after", severity="high", message="kraken after at",
            hostname="kraken-sensor",
        ),
        Alert(
            agent_id=agent_id, timestamp=at - timedelta(minutes=3), severity="high",
            process_name="evil.exe", event_type="MALWARE", description="alert inside window",
        ),
        Alert(
            agent_id=agent_id, timestamp=at + timedelta(minutes=3), severity="critical",
            process_name="later.exe", event_type="MALWARE", description="alert after at",
        ),
        Incident(
            title="incident inside window", severity="high", status="open",
            created_at=at - timedelta(minutes=3), updated_at=at - timedelta(minutes=2),
        ),
        Incident(
            title="incident after at", severity="critical", status="open",
            created_at=at - timedelta(minutes=3), updated_at=at + timedelta(minutes=2),
        ),
        Telemetry(
            device_id=agent_id, timestamp=at - timedelta(minutes=1), cpu_usage=12.5, ram_usage=40.0,
        ),
        Telemetry(
            device_id=agent_id, timestamp=at + timedelta(minutes=1), cpu_usage=99.0, ram_usage=99.0,
        ),
        FlowRecord(
            agent_id=str(agent_id), timestamp=at - timedelta(minutes=1),
            src_ip="10.0.0.5", dst_ip="203.0.113.9", dst_port=443, flow_proto="tcp",
            flow_bytes=512, owner_process="curl",
        ),
        FlowRecord(
            agent_id=str(agent_id), timestamp=at + timedelta(minutes=1),
            src_ip="10.0.0.5", dst_ip="203.0.113.10", dst_port=443, flow_proto="tcp",
            flow_bytes=999, owner_process="later",
        ),
    ])
    await db_session.commit()

    result = await build_time_machine(
        db_session, at=at, minutes=15, limit=100, now=now,
    )

    assert result["at"] == at.isoformat()
    assert result["window_start"] == (at - timedelta(minutes=15)).isoformat()
    assert result["window_end"] == at.isoformat()
    assert result["totals"] == {
        "events": 2, "kraken_events": 1, "alerts": 1, "incidents": 1,
        "telemetry": 1, "flows": 1, "total": 7,
    }
    titles = [item["title"] for item in result["items"]]
    assert "inside window" in titles
    assert "at boundary" in titles
    assert "Kraken ssh: kraken in window" in titles
    assert "alert inside window" in titles
    assert "incident inside window" in titles
    assert "before window" not in titles
    assert "after at" not in titles
    assert "alert after at" not in titles
    assert "incident after at" not in titles
    assert all(item["time"] <= at.isoformat() for item in result["items"])
    assert {item["source"] for item in result["items"]} == {
        "siem", "deception", "alert", "incident", "telemetry",
    }
    assert result["counts"]["siem"] == 2
    assert result["severity_counts"]["HIGH"] >= 3
    assert result["flow_count"] == 1
    assert result["flows"][0]["dst_ip"] == "203.0.113.9"
    assert result["hosts"][0] == {"host": "tm-host", "events": 3}

    with pytest.raises(ValueError, match="future"):
        await build_time_machine(db_session, at=now + timedelta(minutes=30), now=now)


@pytest.mark.asyncio
async def test_time_machine_api_route_requires_auth_and_validates_at(
    client, admin_auth_headers,
):
    now = datetime.now(timezone.utc)
    at = now - timedelta(minutes=2)
    unauth = await client.get("/api/v1/time-machine", params={"at": at.isoformat()})
    assert unauth.status_code == 401

    ok = await client.get(
        "/api/v1/time-machine",
        params={"at": at.isoformat(), "minutes": 30},
        headers=admin_auth_headers,
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["at"] == at.isoformat()
    assert body["window_minutes"] == 30
    assert "totals" in body and "items" in body and "flows" in body

    future = await client.get(
        "/api/v1/time-machine",
        params={"at": (now + timedelta(hours=1)).isoformat()},
        headers=admin_auth_headers,
    )
    assert future.status_code == 422

    bad_minutes = await client.get(
        "/api/v1/time-machine",
        params={"minutes": 99999},
        headers=admin_auth_headers,
    )
    assert bad_minutes.status_code == 422
