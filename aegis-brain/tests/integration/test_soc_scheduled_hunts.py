"""Opt-in scheduled hunts: hash/count change detection, case notes and bounds."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import uuid

import pytest
from sqlalchemy import func, select

from app.core.security import create_access_token, hash_password
from app.database.models import (
    Alert,
    AuditLog,
    CustomRule,
    SiemEvent,
    SocHuntSchedule,
    User,
)


def _event(marker: str, when: datetime, event_id: str) -> SiemEvent:
    return SiemEvent(
        time=when,
        source="sched-src",
        source_type="windows_event",
        event_id=event_id,
        severity="INFO",
        ocsf_class_uid=1007,
        hostname="sched-host",
        message=f"match {marker}",
        search_text=f"scheduled marker {marker}",
    )


async def _role_headers(db_session, role: str) -> dict:
    suffix = uuid.uuid4().hex[:8]
    user = User(
        username=f"{role}-{suffix}",
        email=f"{role}-{suffix}@example.com",
        password_hash=hash_password("testpass123"),
        role=role,
        active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    token, _, _ = create_access_token(subject=str(user.id), role=user.role)
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_scheduled_hunt_change_detection_and_case_notes(
    client, db_session, admin_auth_headers, user_auth_headers
):
    marker = f"schedmarker{uuid.uuid4().hex[:8]}"
    now = datetime.now(timezone.utc)
    db_session.add(_event(marker, now - timedelta(minutes=1), f"sc-{uuid.uuid4().hex[:6]}"))
    await db_session.commit()

    case_resp = await client.post(
        "/api/v1/soc/hunting/cases",
        json={"title": "Scheduled hunt case"}, headers=admin_auth_headers,
    )
    assert case_resp.status_code == 200, case_resp.text
    case_id = case_resp.json()["id"]

    query_name = f"sched-query-{uuid.uuid4().hex[:8]}"
    query_resp = await client.post(
        "/api/v1/soc/saved-queries",
        json={
            "name": query_name,
            "kind": "search",
            "params": {"text": marker, "hours": 24, "limit": 50},
            "is_shared": False,
        },
        headers=admin_auth_headers,
    )
    assert query_resp.status_code == 200, query_resp.text
    saved_query_id = query_resp.json()["id"]

    # Bounds, ownership and RBAC checks.
    bad_interval = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/schedules",
        json={"saved_query_id": saved_query_id, "interval_seconds": 10},
        headers=admin_auth_headers,
    )
    assert bad_interval.status_code == 422
    missing_query = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/schedules",
        json={"saved_query_id": 999999}, headers=admin_auth_headers,
    )
    assert missing_query.status_code == 404
    forbidden = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/schedules",
        json={"saved_query_id": saved_query_id}, headers=user_auth_headers,
    )
    assert forbidden.status_code == 403
    analyst = await _role_headers(db_session, "analyst")
    private = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/schedules",
        json={"saved_query_id": saved_query_id, "enabled": True}, headers=analyst,
    )
    assert private.status_code == 403
    assert "private" in private.text
    unauth = await client.get(f"/api/v1/soc/hunting/cases/{case_id}/schedules")
    assert unauth.status_code in {401, 403}
    forbidden_due = await client.post(
        "/api/v1/soc/hunting/schedules/run-due", json={"limit": 10},
        headers=user_auth_headers,
    )
    assert forbidden_due.status_code == 403

    created = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/schedules",
        json={
            "saved_query_id": saved_query_id,
            "name": "watch-marker",
            "interval_seconds": 3600,
            "enabled": True,
        },
        headers=admin_auth_headers,
    )
    assert created.status_code == 200, created.text
    schedule = created.json()
    schedule_id = schedule["id"]
    assert schedule["enabled"] is True
    assert schedule["interval_seconds"] == 3600
    assert schedule["next_run_at"] is not None
    assert schedule["last_result_hash"] is None
    assert schedule["last_result_count"] is None

    listed = await client.get(
        f"/api/v1/soc/hunting/cases/{case_id}/schedules",
        headers=admin_auth_headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["id"] == schedule_id

    patched = await client.patch(
        f"/api/v1/soc/hunting/schedules/{schedule_id}",
        json={"interval_seconds": 7200, "name": "watch-marker-v2"},
        headers=admin_auth_headers,
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["interval_seconds"] == 7200
    assert patched.json()["name"] == "watch-marker-v2"
    empty_patch = await client.patch(
        f"/api/v1/soc/hunting/schedules/{schedule_id}",
        json={}, headers=admin_auth_headers)
    assert empty_patch.status_code == 400
    missing_schedule = await client.patch(
        "/api/v1/soc/hunting/schedules/999999", json={"enabled": False},
        headers=admin_auth_headers)
    assert missing_schedule.status_code == 404
    disabled = await client.patch(
        f"/api/v1/soc/hunting/schedules/{schedule_id}",
        json={"enabled": False}, headers=admin_auth_headers)
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] is False
    assert disabled.json()["next_run_at"] is None
    enabled = await client.patch(
        f"/api/v1/soc/hunting/schedules/{schedule_id}",
        json={"enabled": True}, headers=admin_auth_headers)
    assert enabled.status_code == 200
    assert enabled.json()["next_run_at"] is not None

    before_alerts = int((await db_session.execute(
        select(func.count(Alert.id)))).scalar() or 0)
    before_rules = int((await db_session.execute(
        select(func.count(CustomRule.id)))).scalar() or 0)

    # First run: baseline note with run ID and result hash.
    first = await client.post(
        f"/api/v1/soc/hunting/schedules/{schedule_id}/run",
        headers=admin_auth_headers,
    )
    assert first.status_code == 200, first.text
    first_body = first.json()
    assert first_body["schedule_run"]["outcome"] == "first_run"
    assert first_body["schedule_run"]["change_detected"] is False
    assert first_body["run"]["result_count"] == 1
    first_run_id = first_body["run"]["id"]
    first_hash = first_body["run"]["result_hash"]
    first_evidence = first_body["evidence"]
    assert first_evidence is not None
    assert first_evidence["label"] == "scheduled_hunt_baseline"
    assert f"run_id={first_run_id}" in first_evidence["note"]
    assert f"result_hash={first_hash}" in first_evidence["note"]
    assert first_body["schedule"]["last_result_hash"] == first_hash
    assert first_body["schedule"]["last_result_count"] == 1
    assert first_body["automatic_suppression"] is False
    assert first_body["automatic_actions"] is False
    assert int((await db_session.execute(
        select(func.count(Alert.id)))).scalar() or 0) == before_alerts
    assert int((await db_session.execute(
        select(func.count(CustomRule.id)))).scalar() or 0) == before_rules

    # A new matching event changes count and hash -> change note.
    db_session.add(_event(
        marker, now - timedelta(seconds=30), f"sc-{uuid.uuid4().hex[:6]}"))
    await db_session.commit()
    second = await client.post(
        f"/api/v1/soc/hunting/schedules/{schedule_id}/run",
        headers=admin_auth_headers,
    )
    assert second.status_code == 200, second.text
    second_body = second.json()
    assert second_body["schedule_run"]["outcome"] == "changed"
    assert second_body["schedule_run"]["change_detected"] is True
    assert second_body["schedule_run"]["previous_hash"] == first_hash
    assert second_body["schedule_run"]["previous_count"] == 1
    assert second_body["schedule_run"]["result_count"] == 2
    second_hash = second_body["run"]["result_hash"]
    assert second_hash != first_hash
    second_evidence = second_body["evidence"]
    assert second_evidence is not None
    assert second_evidence["label"] == "scheduled_hunt_change"
    assert f"run_id={second_body['run']['id']}" in second_evidence["note"]
    assert f"result_hash={second_hash}" in second_evidence["note"]
    assert f"previous_hash={first_hash}" in second_evidence["note"]
    assert second_body["schedule"]["last_result_count"] == 2

    # No new data -> unchanged, no extra case note and no suppression.
    third = await client.post(
        f"/api/v1/soc/hunting/schedules/{schedule_id}/run",
        headers=admin_auth_headers,
    )
    assert third.status_code == 200, third.text
    third_body = third.json()
    assert third_body["schedule_run"]["outcome"] == "unchanged"
    assert third_body["schedule_run"]["change_detected"] is False
    assert third_body["run"]["result_hash"] == second_hash
    assert third_body["evidence"] is None
    assert int((await db_session.execute(
        select(func.count(Alert.id)))).scalar() or 0) == before_alerts

    evidence_list = await client.get(
        f"/api/v1/soc/hunting/cases/{case_id}/evidence",
        headers=admin_auth_headers)
    assert evidence_list.status_code == 200
    assert evidence_list.json()["total"] == 2
    assert {item["label"] for item in evidence_list.json()["items"]} == {
        "scheduled_hunt_baseline", "scheduled_hunt_change"}

    runs_resp = await client.get(
        f"/api/v1/soc/hunting/schedules/{schedule_id}/runs",
        headers=admin_auth_headers)
    assert runs_resp.status_code == 200
    assert runs_resp.json()["total"] == 3
    assert [item["outcome"] for item in runs_resp.json()["items"]] == [
        "unchanged", "changed", "first_run"]

    # run-due picks up an enabled schedule whose next_run_at is in the past.
    schedule_row = await db_session.get(SocHuntSchedule, schedule_id)
    assert schedule_row is not None
    schedule_row.next_run_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    await db_session.commit()
    due = await client.post(
        "/api/v1/soc/hunting/schedules/run-due",
        json={"limit": 10}, headers=admin_auth_headers,
    )
    assert due.status_code == 200, due.text
    due_body = due.json()
    assert due_body["due"] >= 1
    assert due_body["ran"] == due_body["due"]
    matching = [item for item in due_body["results"] if item["schedule_id"] == schedule_id]
    assert len(matching) == 1
    assert matching[0]["schedule_run"]["outcome"] == "unchanged"
    assert matching[0]["schedule"]["next_run_at"] is not None
    assert due_body["automatic_suppression"] is False
    assert due_body["automatic_actions"] is False
    await db_session.refresh(schedule_row)
    assert schedule_row.next_run_at > datetime.now(timezone.utc)

    # Nothing is due immediately after advancing next_run_at.
    again_due = await client.post(
        "/api/v1/soc/hunting/schedules/run-due",
        json={"limit": 10}, headers=admin_auth_headers,
    )
    assert again_due.status_code == 200
    assert again_due.json()["due"] == 0

    actions = list((await db_session.execute(
        select(AuditLog.action).where(AuditLog.action.like("soc_hunt_schedule%"))
    )).scalars().all())
    assert "soc_hunt_schedule_create" in actions
    assert "soc_hunt_schedule_update" in actions
    assert actions.count("soc_hunt_schedule_run") == 3
    assert "soc_hunt_schedules_run_due" in actions
