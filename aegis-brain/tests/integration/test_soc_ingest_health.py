"""Read-only log-source health API tests for the SOC workbench."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.database.models import LogSource, SiemEvent
from app.services import soc_ingest_health


def _event(source: str, when: datetime, event_id: str) -> SiemEvent:
    return SiemEvent(
        time=when,
        source=source,
        source_type="windows_event",
        event_id=event_id,
        severity="INFO",
        ocsf_class_uid=1007,
    )


async def test_ingest_health_reports_states_and_recent_volume(
        client, db_session, admin_auth_headers):
    now = datetime.now(timezone.utc)
    db_session.add_all([
        LogSource(
            name="healthy-src", source_type="windows_event", parser="windows",
            enabled=True, events_total=100, events_invalid=5,
            last_event_at=now - timedelta(minutes=5),
        ),
        LogSource(
            name="stale-src", source_type="syslog", parser="syslog",
            enabled=True, events_total=50, events_invalid=0,
            last_event_at=now - timedelta(hours=3),
        ),
        LogSource(
            name="error-src", source_type="syslog", parser="syslog",
            enabled=True, events_total=10, last_event_at=now - timedelta(minutes=2),
            last_error="parser failed on 3 lines",
        ),
        LogSource(
            name="empty-src", source_type="syslog", parser="syslog",
            enabled=True, events_total=0, last_event_at=None,
        ),
        LogSource(
            name="disabled-src", source_type="syslog", parser="syslog",
            enabled=False, events_total=7, last_event_at=now - timedelta(hours=2),
        ),
    ])
    db_session.add_all([
        _event("healthy-src", now - timedelta(minutes=5), "ih-1"),
        _event("healthy-src", now - timedelta(minutes=4), "ih-2"),
        _event("healthy-src", now - timedelta(minutes=3), "ih-3"),
        _event("unregistered-src", now - timedelta(minutes=10), "ih-4"),
    ])
    await db_session.flush()

    response = await client.get(
        "/api/v1/soc/ingest-health",
        params={"stale_after_seconds": 3600, "lookback_seconds": 86400},
        headers=admin_auth_headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["overall"] == "degraded"
    assert body["stale_after_seconds"] == 3600
    assert body["lookback_seconds"] == 86400
    assert body["summary"]["registered"] == 5
    assert body["summary"]["enabled"] == 4
    assert body["summary"]["unregistered_recent"] == 1
    assert body["summary"]["by_state"] == {
        "healthy": 1, "stale": 1, "degraded": 1, "no_data": 1, "disabled": 1,
    }

    items = {item["name"]: item for item in body["items"]}
    healthy = items["healthy-src"]
    assert healthy["state"] == "healthy"
    assert healthy["recent_events"] == 3
    assert healthy["events_total"] == 100
    assert healthy["events_invalid"] == 5
    assert healthy["invalid_ratio"] == round(5 / 105, 4)
    assert healthy["age_seconds"] >= 290
    assert healthy["recent_last_event_at"] is not None
    assert items["stale-src"]["state"] == "stale"
    assert items["stale-src"]["recent_events"] == 0
    assert items["error-src"]["state"] == "degraded"
    assert items["error-src"]["last_error"] == "parser failed on 3 lines"
    assert items["empty-src"]["state"] == "no_data"
    assert items["empty-src"]["age_seconds"] is None
    assert items["disabled-src"]["state"] == "disabled"
    assert len(body["unregistered_recent"]) == 1
    unregistered = body["unregistered_recent"][0]
    assert unregistered["name"] == "unregistered-src"
    assert unregistered["recent_events"] == 1
    assert unregistered["recent_last_event_at"] is not None


async def test_ingest_health_thresholds_change_state_and_lookback(
        client, db_session, admin_auth_headers):
    now = datetime.now(timezone.utc)
    db_session.add(LogSource(
        name="fresh-src", source_type="syslog", parser="syslog",
        enabled=True, events_total=1, last_event_at=now - timedelta(minutes=5),
    ))
    db_session.add_all([
        _event("fresh-src", now - timedelta(minutes=5), "ih-t1"),
        _event("fresh-src", now - timedelta(minutes=30), "ih-t2"),
    ])
    await db_session.flush()

    default_resp = await client.get(
        "/api/v1/soc/ingest-health",
        params={"stale_after_seconds": 3600, "lookback_seconds": 86400},
        headers=admin_auth_headers,
    )
    assert default_resp.status_code == 200, default_resp.text
    default_body = default_resp.json()
    assert default_body["overall"] == "ok"
    assert default_body["items"][0]["state"] == "healthy"
    assert default_body["items"][0]["recent_events"] == 2

    tight_resp = await client.get(
        "/api/v1/soc/ingest-health",
        params={"stale_after_seconds": 60, "lookback_seconds": 600},
        headers=admin_auth_headers,
    )
    assert tight_resp.status_code == 200, tight_resp.text
    tight_body = tight_resp.json()
    assert tight_body["items"][0]["state"] == "stale"
    assert tight_body["items"][0]["recent_events"] == 1
    assert tight_body["overall"] == "degraded"

    bad_stale = await client.get(
        "/api/v1/soc/ingest-health",
        params={"stale_after_seconds": 10}, headers=admin_auth_headers)
    assert bad_stale.status_code == 422
    bad_lookback = await client.get(
        "/api/v1/soc/ingest-health",
        params={"lookback_seconds": 10}, headers=admin_auth_headers)
    assert bad_lookback.status_code == 422


async def test_ingest_health_requires_auth(client):
    response = await client.get("/api/v1/soc/ingest-health")
    assert response.status_code in {401, 403}


async def test_ingest_health_service_validates_bounds(db_session):
    with pytest.raises(ValueError, match="stale_after_seconds"):
        await soc_ingest_health.get_ingest_health(
            db_session, stale_after_seconds=1)
    with pytest.raises(ValueError, match="lookback_seconds"):
        await soc_ingest_health.get_ingest_health(
            db_session, lookback_seconds=1)
