"""Versioned SOC correlation rules: API, bounded evaluation, dedupe and audit."""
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
    SocCorrelationMatch,
    SocCorrelationRule,
    User,
)
from app.services import soc_correlation_rules


def _event(hostname: str, when: datetime, event_id: str, category: str, **kwargs) -> SiemEvent:
    values = {
        "time": when,
        "source": "windows-event",
        "source_type": "windows_event",
        "event_id": event_id,
        "severity": "MEDIUM",
        "ocsf_class_uid": 1007,
        "hostname": hostname,
        "category": category,
        "process_name": "cmd.exe",
        "message": f"host {hostname} category {category}",
    }
    values.update(kwargs)
    return SiemEvent(**values)


def _stages() -> list[dict]:
    return [
        {"field": "category", "operator": "equals", "value": "discovery"},
        {"field": "category", "operator": "equals", "value": "credential_access"},
        {"field": "category", "operator": "equals", "value": "lateral_movement"},
    ]


async def _viewer_headers(db_session):
    suffix = uuid.uuid4().hex[:8]
    user = User(
        username=f"viewer-{suffix}",
        email=f"viewer-{suffix}@example.com",
        password_hash=hash_password("testpass123"),
        role="viewer",
        active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    token, _, _ = create_access_token(subject=str(user.id), role=user.role)
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_correlation_rule_versions_validation_and_rbac(
    client, db_session, admin_auth_headers, user_auth_headers
):
    payload = {
        "name": "discovery-credential-lateral",
        "description": "Discovery then credential access then lateral movement",
        "severity": "HIGH",
        "entity_type": "hostname",
        "window_seconds": 600,
        "stages": _stages(),
        "mitre_technique_id": "T1021",
        "enabled": True,
    }
    created = await client.post(
        "/api/v1/soc/correlation/rules", json=payload, headers=admin_auth_headers)
    assert created.status_code == 200, created.text
    v1 = created.json()
    assert v1["version"] == 1
    assert v1["enabled"] is True
    assert v1["immutable_definition"] is True
    assert v1["stages"] == _stages()

    v2_resp = await client.post(
        "/api/v1/soc/correlation/rules",
        json={**payload, "enabled": False, "window_seconds": 900},
        headers=admin_auth_headers,
    )
    assert v2_resp.status_code == 200, v2_resp.text
    v2 = v2_resp.json()
    assert v2["version"] == 2
    assert v2["enabled"] is False
    assert v2["window_seconds"] == 900

    # Enabling a new version disables the old one; only one active version per name.
    patched = await client.patch(
        f"/api/v1/soc/correlation/rules/{v2['id']}",
        json={"enabled": True}, headers=admin_auth_headers,
    )
    assert patched.status_code == 200, patched.text
    body = patched.json()
    assert body["rule"]["enabled"] is True
    assert body["disabled_other_versions"] == [v1["id"]]
    old_rule = await db_session.get(SocCorrelationRule, v1["id"])
    assert old_rule.enabled is False

    listed = await client.get(
        "/api/v1/soc/correlation/rules",
        params={"name": payload["name"]}, headers=admin_auth_headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 2
    assert [item["version"] for item in listed.json()["items"]] == [2, 1]

    fetched = await client.get(
        f"/api/v1/soc/correlation/rules/{v2['id']}", headers=admin_auth_headers)
    assert fetched.status_code == 200
    assert fetched.json()["id"] == v2["id"]
    missing = await client.get(
        "/api/v1/soc/correlation/rules/999999", headers=admin_auth_headers)
    assert missing.status_code == 404

    # Invalid definitions are rejected before any row is written.
    invalid_field = await client.post(
        "/api/v1/soc/correlation/rules",
        json={**payload, "name": "bad-field",
              "stages": [{"field": "drop_table", "operator": "equals", "value": "x"}]},
        headers=admin_auth_headers,
    )
    assert invalid_field.status_code == 400
    extra_key = await client.post(
        "/api/v1/soc/correlation/rules",
        json={**payload, "name": "bad-key",
              "stages": [{"field": "category", "operator": "equals", "value": "x", "sql": "1=1"}]},
        headers=admin_auth_headers,
    )
    assert extra_key.status_code == 400
    bad_severity = await client.post(
        "/api/v1/soc/correlation/rules",
        json={**payload, "name": "bad-sev", "severity": "SEVERE"},
        headers=admin_auth_headers,
    )
    assert bad_severity.status_code == 400
    bad_window = await client.post(
        "/api/v1/soc/correlation/rules",
        json={**payload, "name": "bad-window", "window_seconds": 10},
        headers=admin_auth_headers,
    )
    assert bad_window.status_code == 422
    forbidden = await client.post(
        "/api/v1/soc/correlation/rules", json=payload, headers=user_auth_headers)
    assert forbidden.status_code == 403
    viewer = await _viewer_headers(db_session)
    evaluate_forbidden = await client.post(
        "/api/v1/soc/correlation/evaluate", json={"dry_run": True}, headers=viewer)
    assert evaluate_forbidden.status_code == 403
    unauth = await client.get("/api/v1/soc/correlation/rules")
    assert unauth.status_code in {401, 403}

    actions = list((await db_session.execute(
        select(AuditLog.action).where(AuditLog.action.like("soc_correlation_%"))
    )).scalars().all())
    assert "soc_correlation_rule_create" in actions
    assert "soc_correlation_rule_update" in actions


@pytest.mark.asyncio
async def test_correlation_evaluate_dry_run_apply_dedupe_and_evidence(
    client, db_session, admin_auth_headers
):
    now = datetime.now(timezone.utc)
    rule_payload = {
        "name": "sequence-test",
        "description": "three stage chain",
        "severity": "CRITICAL",
        "entity_type": "hostname",
        "window_seconds": 600,
        "stages": _stages(),
        "mitre_technique_id": "T1021",
        "enabled": True,
    }
    created = await client.post(
        "/api/v1/soc/correlation/rules", json=rule_payload, headers=admin_auth_headers)
    assert created.status_code == 200, created.text
    rule = created.json()

    db_session.add_all([
        _event("host-a", now - timedelta(minutes=5), "c-e1", "discovery"),
        _event("host-a", now - timedelta(minutes=4), "c-e2", "credential_access"),
        _event("host-a", now - timedelta(minutes=3), "c-e3", "lateral_movement", pid=4321),
        # Other host never completes the sequence.
        _event("host-b", now - timedelta(minutes=5), "c-e4", "discovery"),
        _event("host-b", now - timedelta(minutes=2), "c-e5", "lateral_movement"),
        # Chain with the first event outside the 600s window.
        _event("host-c", now - timedelta(minutes=20), "c-e6", "discovery"),
        _event("host-c", now - timedelta(minutes=4), "c-e7", "credential_access"),
        _event("host-c", now - timedelta(minutes=3), "c-e8", "lateral_movement"),
        # Disabled rule with matching events must not run.
    ])
    disabled_resp = await client.post(
        "/api/v1/soc/correlation/rules",
        json={**rule_payload, "name": "disabled-rule", "enabled": False},
        headers=admin_auth_headers,
    )
    assert disabled_resp.status_code == 200
    await db_session.commit()

    before_alerts = int((await db_session.execute(
        select(func.count(Alert.id)))).scalar() or 0)
    before_rules = int((await db_session.execute(
        select(func.count(CustomRule.id)))).scalar() or 0)

    preview = await client.post(
        "/api/v1/soc/correlation/evaluate", json={"dry_run": True},
        headers=admin_auth_headers)
    assert preview.status_code == 200, preview.text
    body = preview.json()
    assert body["dry_run"] is True
    assert body["rules_scanned"] == 1
    assert body["match_count"] == 1
    assert body["emitted_alert_count"] == 0
    match = body["matches"][0]
    assert match["rule_id"] == rule["id"]
    assert match["rule_version"] == 1
    assert match["entity_type"] == "hostname"
    assert match["entity_value"] == "host-a"
    assert match["event_ids"] == ["c-e1", "c-e2", "c-e3"]
    assert match["stage_count"] == 3
    assert match["emitted"] is False
    assert match["already_emitted"] is False
    assert len(match["dedupe_key"]) == 64
    assert body["automatic_actions"] is False
    assert int((await db_session.execute(
        select(func.count(Alert.id)))).scalar() or 0) == before_alerts
    assert int((await db_session.execute(
        select(func.count(SocCorrelationMatch.id)))).scalar() or 0) == 0

    applied = await client.post(
        "/api/v1/soc/correlation/evaluate", json={"dry_run": False},
        headers=admin_auth_headers)
    assert applied.status_code == 200, applied.text
    applied_body = applied.json()
    assert applied_body["dry_run"] is False
    assert applied_body["match_count"] == 1
    assert applied_body["emitted_alert_count"] == 1
    emitted = applied_body["matches"][0]
    assert emitted["emitted"] is True
    assert emitted["already_emitted"] is False
    assert emitted["alert_id"] is not None
    alert = await db_session.get(Alert, emitted["alert_id"])
    assert alert is not None
    assert alert.event_type == "CORRELATION_RULE"
    assert alert.severity == "CRITICAL"
    assert alert.pid == 4321
    assert alert.mitre_technique_id == "T1021"
    assert alert.description.startswith("[CORRELATION_RULE sequence-test v1]")
    evidence = alert.evidence
    assert evidence["detector"] == "correlation_rule"
    assert evidence["rule_id"] == rule["id"]
    assert evidence["rule_version"] == 1
    assert evidence["dedupe_key"] == emitted["dedupe_key"]
    assert evidence["entity"] == {"type": "hostname", "value": "host-a"}
    assert evidence["source_event_ids"] == ["c-e1", "c-e2", "c-e3"]
    assert len(evidence["stages"]) == 3
    assert evidence["stages"][0]["event_id"] == "c-e1"
    assert evidence["stages"][2]["matched_value"] == "lateral_movement"
    assert evidence["auto_response"] is False

    match_row = await db_session.get(SocCorrelationMatch, emitted["match_id"])
    assert match_row is not None
    assert match_row.alert_id == alert.id
    assert match_row.dedupe_key == emitted["dedupe_key"]

    # Re-evaluating the same events must not emit a duplicate alert.
    again = await client.post(
        "/api/v1/soc/correlation/evaluate", json={"dry_run": False},
        headers=admin_auth_headers)
    assert again.status_code == 200, again.text
    again_body = again.json()
    assert again_body["match_count"] == 1
    assert again_body["emitted_alert_count"] == 0
    assert again_body["matches"][0]["already_emitted"] is True
    assert again_body["matches"][0]["alert_id"] == alert.id
    alerts = list((await db_session.execute(
        select(Alert).where(Alert.event_type == "CORRELATION_RULE")
    )).scalars().all())
    assert len(alerts) == 1
    assert int((await db_session.execute(
        select(func.count(CustomRule.id)))).scalar() or 0) == before_rules

    matches_resp = await client.get(
        "/api/v1/soc/correlation/matches",
        params={"rule_id": rule["id"]}, headers=admin_auth_headers)
    assert matches_resp.status_code == 200
    assert matches_resp.json()["total"] == 1
    assert matches_resp.json()["items"][0]["event_ids"] == ["c-e1", "c-e2", "c-e3"]

    audit = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "soc_correlation_evaluate")
        .order_by(AuditLog.id.asc())
    )).scalars().all()
    assert len(audit) == 3
    assert audit[0].details["dry_run"] is True
    assert audit[0].details["emitted_alert_count"] == 0
    assert audit[1].details["dry_run"] is False
    assert audit[1].details["emitted_alert_count"] == 1
    assert audit[2].details["emitted_alert_count"] == 0


@pytest.mark.asyncio
async def test_correlation_service_bounded_scan_and_disabled_rule_skipped(
    db_session, admin_user
):
    now = datetime.now(timezone.utc)
    rule = await soc_correlation_rules.create_rule(
        db_session, name="bounded-scan", description=None, severity="MEDIUM",
        entity_type="hostname", window_seconds=300,
        stages=[{"field": "category", "operator": "equals", "value": "discovery"},
                {"field": "category", "operator": "contains", "value": "credential"}],
        enabled=True, created_by=admin_user.id,
    )
    await soc_correlation_rules.create_rule(
        db_session, name="disabled-bounded", description=None, severity="LOW",
        entity_type="hostname", window_seconds=300,
        stages=[{"field": "category", "operator": "equals", "value": "discovery"}],
        enabled=False, created_by=admin_user.id,
    )
    for index in range(105):
        db_session.add(_event(
            "host-z", now - timedelta(seconds=200 - index), f"b-e{index}", "discovery"))
    db_session.add(_event(
        "host-z", now - timedelta(seconds=1), "b-e-cred", "credential_access"))
    await db_session.flush()

    result = await soc_correlation_rules.evaluate_rules(
        db_session, dry_run=True, now=now, limit_rules=10, max_events=100)
    assert result["rules_scanned"] == 1
    assert result["events_scanned"] == 100
    assert result["events_truncated"] is True
    assert result["rules_skipped"] == 0
    with pytest.raises(ValueError, match="max_events"):
        await soc_correlation_rules.evaluate_rules(
            db_session, dry_run=True, now=now, max_events=50)
    with pytest.raises(ValueError, match="limit_rules"):
        await soc_correlation_rules.evaluate_rules(
            db_session, dry_run=True, now=now, limit_rules=0)
    assert rule.id is not None
