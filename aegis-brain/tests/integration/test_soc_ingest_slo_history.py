"""Ingest SLO configuration and explicit health snapshot history."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import uuid

import pytest
from sqlalchemy import func, select

from app.database.models import AuditLog, LogSource, SiemEvent


def _event(source: str, when: datetime, event_id: str) -> SiemEvent:
    return SiemEvent(
        time=when,
        source=source,
        source_type="windows_event",
        event_id=event_id,
        severity="INFO",
        ocsf_class_uid=1007,
    )


@pytest.mark.asyncio
async def test_ingest_slo_evaluation_snapshots_and_history(
    client, db_session, admin_auth_headers, user_auth_headers
):
    suffix = uuid.uuid4().hex[:6]
    good = f"good-slo-{suffix}"
    bad = f"bad-slo-{suffix}"
    disabled = f"disabled-slo-{suffix}"
    unregistered = f"unreg-slo-{suffix}"
    now = datetime.now(timezone.utc)

    db_session.add_all([
        LogSource(
            name=good, source_type="windows_event", parser="windows",
            enabled=True, events_total=100, events_invalid=2,
            last_event_at=now - timedelta(minutes=2),
        ),
        LogSource(
            name=bad, source_type="syslog", parser="syslog",
            enabled=True, events_total=10, events_invalid=5,
            last_event_at=now - timedelta(hours=2),
        ),
        LogSource(
            name=disabled, source_type="syslog", parser="syslog",
            enabled=False, events_total=7, events_invalid=0,
            last_event_at=now - timedelta(hours=3),
        ),
    ])
    db_session.add_all([
        _event(good, now - timedelta(minutes=2), f"slo-{suffix}-1"),
        _event(good, now - timedelta(minutes=3), f"slo-{suffix}-2"),
        _event(good, now - timedelta(minutes=4), f"slo-{suffix}-3"),
        _event(unregistered, now - timedelta(minutes=5), f"slo-{suffix}-u"),
    ])
    await db_session.commit()

    # No SLO configured: read-only health still reports lag/drop counters.
    initial = await client.get(
        "/api/v1/soc/ingest-health",
        params={"stale_after_seconds": 3600, "lookback_seconds": 86400},
        headers=admin_auth_headers,
    )
    assert initial.status_code == 200, initial.text
    initial_body = initial.json()
    assert initial_body["dropped_semantics"] == "rejected_invalid_lines_not_stored"
    assert initial_body["summary"]["slo"] == {
        "configured": 0, "ok": 0, "breach": 0, "disabled": 0, "not_configured": 3,
    }
    initial_items = {item["name"]: item for item in initial_body["items"]}
    for name in (good, bad, disabled):
        item = initial_items[name]
        assert item["slo"] is None
        assert item["slo_status"] == "not_configured"
        assert item["slo_compliant"] is None
        assert item["slo_breaches"] == []
        assert item["events_dropped"] == item["events_invalid"]
        assert item["lag_seconds"] == item["age_seconds"]
        assert item["dropped_semantics"] == "rejected_invalid_lines_not_stored"
    assert initial_items[good]["events_dropped"] == 2
    assert initial_items[bad]["events_dropped"] == 5

    # RBAC, missing source and payload validation.
    unauth_slo = await client.get("/api/v1/soc/ingest-health/slo")
    assert unauth_slo.status_code in {401, 403}
    forbidden_put = await client.put(
        f"/api/v1/soc/ingest-health/slo/{good}",
        json={"enabled": True, "stale_after_seconds": 3600},
        headers=user_auth_headers,
    )
    assert forbidden_put.status_code == 403
    forbidden_snap = await client.post(
        "/api/v1/soc/ingest-health/snapshot", json={},
        headers=user_auth_headers,
    )
    assert forbidden_snap.status_code == 403
    missing_source = await client.put(
        "/api/v1/soc/ingest-health/slo/missing-source",
        json={"enabled": True, "stale_after_seconds": 3600},
        headers=admin_auth_headers,
    )
    assert missing_source.status_code == 404
    no_threshold = await client.put(
        f"/api/v1/soc/ingest-health/slo/{good}",
        json={"enabled": True}, headers=admin_auth_headers,
    )
    assert no_threshold.status_code == 400
    assert "threshold" in no_threshold.text
    bad_stale = await client.put(
        f"/api/v1/soc/ingest-health/slo/{good}",
        json={"enabled": True, "stale_after_seconds": 10},
        headers=admin_auth_headers,
    )
    assert bad_stale.status_code == 422
    bad_ratio = await client.put(
        f"/api/v1/soc/ingest-health/slo/{good}",
        json={"enabled": True, "max_invalid_ratio": 1.5},
        headers=admin_auth_headers,
    )
    assert bad_ratio.status_code == 422

    good_slo_payload = {
        "enabled": True,
        "stale_after_seconds": 3600,
        "min_recent_events": 1,
        "max_invalid_ratio": 0.1,
    }
    bad_slo_payload = {
        "enabled": True,
        "stale_after_seconds": 3600,
        "min_recent_events": 1,
        "max_invalid_ratio": 0.2,
    }
    good_put = await client.put(
        f"/api/v1/soc/ingest-health/slo/{good}",
        json=good_slo_payload, headers=admin_auth_headers)
    assert good_put.status_code == 200, good_put.text
    good_slo = good_put.json()
    assert good_slo["source_name"] == good
    assert good_slo["enabled"] is True
    assert good_slo["stale_after_seconds"] == 3600
    assert good_slo["min_recent_events"] == 1
    assert good_slo["max_invalid_ratio"] == 0.1
    assert good_slo["updated_by"] is not None
    bad_put = await client.put(
        f"/api/v1/soc/ingest-health/slo/{bad}",
        json=bad_slo_payload, headers=admin_auth_headers)
    assert bad_put.status_code == 200, bad_put.text
    assert bad_put.json()["source_name"] == bad

    slo_list = await client.get("/api/v1/soc/ingest-health/slo", headers=admin_auth_headers)
    assert slo_list.status_code == 200
    assert slo_list.json()["total"] == 2
    assert {item["source_name"] for item in slo_list.json()["items"]} == {good, bad}

    evaluated = await client.get(
        "/api/v1/soc/ingest-health",
        params={"stale_after_seconds": 3600, "lookback_seconds": 86400},
        headers=admin_auth_headers,
    )
    assert evaluated.status_code == 200, evaluated.text
    evaluated_body = evaluated.json()
    assert evaluated_body["summary"]["slo"] == {
        "configured": 2, "ok": 1, "breach": 1, "disabled": 0, "not_configured": 1,
    }
    ev_items = {item["name"]: item for item in evaluated_body["items"]}
    good_item = ev_items[good]
    assert good_item["slo_status"] == "ok"
    assert good_item["slo_compliant"] is True
    assert good_item["slo_breaches"] == []
    assert good_item["slo"]["min_recent_events"] == 1
    bad_item = ev_items[bad]
    assert bad_item["slo_status"] == "breach"
    assert bad_item["slo_compliant"] is False
    assert set(bad_item["slo_breaches"]) == {"stale", "min_recent_events", "invalid_ratio"}
    assert bad_item["invalid_ratio"] == round(5 / 15, 4)
    assert ev_items[disabled]["slo_status"] == "not_configured"
    assert ev_items[disabled]["slo_compliant"] is None

    # Disabled SLO is reported as disabled with no breaches, then re-enabled.
    disabled_put = await client.put(
        f"/api/v1/soc/ingest-health/slo/{good}",
        json={**good_slo_payload, "enabled": False}, headers=admin_auth_headers)
    assert disabled_put.status_code == 200
    assert disabled_put.json()["enabled"] is False
    after_disable = await client.get(
        "/api/v1/soc/ingest-health", headers=admin_auth_headers)
    disabled_item = {
        item["name"]: item for item in after_disable.json()["items"]}[good]
    assert disabled_item["slo_status"] == "disabled"
    assert disabled_item["slo_compliant"] is None
    assert disabled_item["slo_breaches"] == []
    enabled_put = await client.put(
        f"/api/v1/soc/ingest-health/slo/{good}",
        json=good_slo_payload, headers=admin_auth_headers)
    assert enabled_put.status_code == 200
    assert enabled_put.json()["enabled"] is True

    before_sources = {
        row.name: (row.events_total, row.events_invalid, row.enabled)
        for row in (await db_session.execute(select(LogSource))).scalars().all()
    }
    before_events = int((await db_session.execute(
        select(func.count(SiemEvent.id)))).scalar() or 0)

    # Explicit snapshot persists health counters and SLO result without mutating data.
    first_snap = await client.post(
        "/api/v1/soc/ingest-health/snapshot", json={},
        headers=admin_auth_headers,
    )
    assert first_snap.status_code == 200, first_snap.text
    snap_body = first_snap.json()
    assert snap_body["snapshot_count"] == len(evaluated_body["items"])
    assert snap_body["overall"] == evaluated_body["overall"]
    assert snap_body["dropped_semantics"] == "rejected_invalid_lines_not_stored"
    snap_items = {item["source_name"]: item for item in snap_body["items"]}
    good_snap = snap_items[good]
    assert good_snap["state"] == "healthy"
    assert good_snap["lag_seconds"] == good_snap["age_seconds"]
    assert good_snap["lag_seconds"] is not None
    assert good_snap["recent_events"] == 3
    assert good_snap["events_total"] == 100
    assert good_snap["events_invalid"] == 2
    assert good_snap["events_dropped"] == 2
    assert good_snap["invalid_ratio"] == round(2 / 102, 4)
    assert good_snap["slo_status"] == "ok"
    assert good_snap["compliant"] is True
    assert good_snap["breaches"] == []
    assert good_snap["slo_config"] == {
        "enabled": True, "stale_after_seconds": 3600,
        "min_recent_events": 1, "max_invalid_ratio": 0.1,
    }
    bad_snap = snap_items[bad]
    assert bad_snap["state"] == "stale"
    assert bad_snap["recent_events"] == 0
    assert bad_snap["events_dropped"] == 5
    assert bad_snap["slo_status"] == "breach"
    assert bad_snap["compliant"] is False
    assert set(bad_snap["breaches"]) == {"stale", "min_recent_events", "invalid_ratio"}
    assert bad_snap["slo_config"]["max_invalid_ratio"] == 0.2
    disabled_snap = snap_items[disabled]
    assert disabled_snap["state"] == "disabled"
    assert disabled_snap["slo_status"] == "not_configured"
    assert disabled_snap["compliant"] is None
    assert disabled_snap["slo_config"] is None

    after_sources = {
        row.name: (row.events_total, row.events_invalid, row.enabled)
        for row in (await db_session.execute(select(LogSource))).scalars().all()
    }
    assert after_sources == before_sources
    assert int((await db_session.execute(
        select(func.count(SiemEvent.id)))).scalar() or 0) == before_events

    # New event then second snapshot: history is ordered newest first and filtered.
    db_session.add(_event(
        good, now - timedelta(seconds=20), f"slo-{suffix}-new"))
    await db_session.commit()
    second_snap = await client.post(
        "/api/v1/soc/ingest-health/snapshot", json={},
        headers=admin_auth_headers,
    )
    assert second_snap.status_code == 200, second_snap.text
    assert second_snap.json()["snapshot_count"] == snap_body["snapshot_count"]

    good_history = await client.get(
        "/api/v1/soc/ingest-health/history",
        params={"source": good, "hours": 24, "limit": 50},
        headers=admin_auth_headers,
    )
    assert good_history.status_code == 200, good_history.text
    good_hist_body = good_history.json()
    assert good_hist_body["total"] == 2
    assert good_hist_body["source"] == good
    assert [item["recent_events"] for item in good_hist_body["items"]] == [4, 3]
    assert all(item["source_name"] == good for item in good_hist_body["items"])
    assert good_hist_body["items"][0]["slo_status"] == "ok"

    all_history = await client.get(
        "/api/v1/soc/ingest-health/history",
        params={"hours": 24, "limit": 500}, headers=admin_auth_headers)
    assert all_history.status_code == 200
    expected_total = 2 * snap_body["snapshot_count"]
    assert all_history.json()["total"] == expected_total
    captured = [item["captured_at"] for item in all_history.json()["items"]]
    assert captured == sorted(captured, reverse=True)

    unknown_history = await client.get(
        "/api/v1/soc/ingest-health/history",
        params={"source": f"missing-{suffix}"}, headers=admin_auth_headers)
    assert unknown_history.status_code == 200
    assert unknown_history.json()["total"] == 0

    assert (await client.get(
        "/api/v1/soc/ingest-health/history",
        params={"hours": 0}, headers=admin_auth_headers)).status_code == 422
    assert (await client.get(
        "/api/v1/soc/ingest-health/history",
        params={"hours": 169}, headers=admin_auth_headers)).status_code == 422
    assert (await client.get(
        "/api/v1/soc/ingest-health/history",
        params={"limit": 0}, headers=admin_auth_headers)).status_code == 422
    assert (await client.get(
        "/api/v1/soc/ingest-health/history")).status_code in {401, 403}

    # Deleting an SLO removes the config but keeps captured history rows.
    deleted = await client.delete(
        f"/api/v1/soc/ingest-health/slo/{bad}", headers=admin_auth_headers)
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["deleted"] is True
    assert (await client.get(
        "/api/v1/soc/ingest-health/slo", headers=admin_auth_headers)).json()["total"] == 1
    deleted_again = await client.delete(
        f"/api/v1/soc/ingest-health/slo/{bad}", headers=admin_auth_headers)
    assert deleted_again.status_code == 404
    after_delete_health = await client.get(
        "/api/v1/soc/ingest-health", headers=admin_auth_headers)
    bad_now = {
        item["name"]: item for item in after_delete_health.json()["items"]}[bad]
    assert bad_now["slo_status"] == "not_configured"
    assert bad_now["slo"] is None
    bad_history = await client.get(
        "/api/v1/soc/ingest-health/history",
        params={"source": bad, "hours": 24, "limit": 50}, headers=admin_auth_headers)
    assert bad_history.status_code == 200
    assert bad_history.json()["total"] == 2
    assert bad_history.json()["items"][0]["slo_config"]["max_invalid_ratio"] == 0.2

    audits = list((await db_session.execute(
        select(AuditLog.action).where(AuditLog.action.like("soc_ingest_%"))
    )).scalars().all())
    assert audits.count("soc_ingest_slo_update") >= 4
    assert audits.count("soc_ingest_health_snapshot") == 2
    assert audits.count("soc_ingest_slo_delete") == 1
