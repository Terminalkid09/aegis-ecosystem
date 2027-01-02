"""K3 UI support endpoints: attacker actions feed and camouflage overview."""
import uuid
from pathlib import Path

import pytest
from sqlalchemy import delete, select

from app.core.config import settings
from app.models.models import AttackCommand, AttackEvent, CredentialAttempt
from honeypot import identity


async def _cleanup_event(db, session_id: str) -> None:
    event = (await db.execute(
        select(AttackEvent).where(AttackEvent.session_id == session_id)
    )).scalars().first()
    if event is None:
        return
    await db.execute(delete(AttackCommand).where(AttackCommand.event_id == event.id))
    await db.execute(delete(CredentialAttempt).where(CredentialAttempt.event_id == event.id))
    await db.delete(event)
    await db.commit()


@pytest.mark.asyncio
async def test_events_actions_returns_redacted_commands_and_safe_credentials(
    client, db_session, analyst_auth_headers, viewer_auth_headers
):
    sid = f"k3-actions-{uuid.uuid4().hex[:8]}"
    try:
        ingested = await client.post(
            "/api/v1/events/ingest",
            headers={"X-Internal-API-Key": settings.INTERNAL_API_KEY},
            json={
                "sensor_type": "smtp",
                "attacker_ip": "203.0.113.80",
                "attacker_port": 44447,
                "sensor_port": 2525,
                "session_id": sid,
                "username": "admin@acme.local",
                "password": "smtp-plain-secret",
                "commands": [
                    "MAIL FROM:<admin@acme.local>",
                    "curl -u bob:actions-secret http://198.51.100.4/x",
                ],
            },
        )
        assert ingested.status_code == 201, ingested.text
        # A legacy unredacted command row must be redacted at read time.
        event = (await db_session.execute(
            select(AttackEvent).where(AttackEvent.session_id == sid)
        )).scalars().one()
        db_session.add(AttackCommand(
            event_id=event.id,
            command="curl -u bob:legacy-actions-secret http://198.51.100.4/y",
        ))
        await db_session.commit()
        assert (await client.get("/api/v1/events/actions")).status_code == 401
        assert (
            await client.get("/api/v1/events/actions", headers=viewer_auth_headers)
        ).status_code == 403
        res = await client.get(
            "/api/v1/events/actions?limit=200", headers=analyst_auth_headers
        )
        assert res.status_code == 200
        body = res.json()
        ours = [item for item in body["items"] if item["session_id"] == sid]
        assert {item["kind"] for item in ours} == {"command", "credential"}
        command = next(item for item in ours if item["kind"] == "command" and "/x" in item["summary"])
        assert command["sensor_type"] == "smtp"
        assert command["summary"] == "curl -u bob:*** http://198.51.100.4/x"
        legacy = next(item for item in ours if item["kind"] == "command" and "/y" in item["summary"])
        assert legacy["summary"] == "curl -u bob:*** http://198.51.100.4/y"
        assert legacy["redacted"] is True
        credential = next(item for item in ours if item["kind"] == "credential")
        assert credential["password_present"] is True
        assert "password" not in credential
        assert body["counts"]["by_sensor"].get("smtp", 0) >= 3
        assert body["counts"]["total"] == len(body["items"])
        raw = res.text
        assert "smtp-plain-secret" not in raw
        assert "actions-secret" not in raw

        assert (await client.get("/api/v1/events/attacker-view")).status_code == 401
        view = await client.get(
            "/api/v1/events/attacker-view?limit=200", headers=analyst_auth_headers
        )
        assert view.status_code == 200
        view_body = view.json()
        assert len(view_body["sensors"]) == 9
        ours_view = [item for item in view_body["actions"] if item["session_id"] == sid]
        assert ours_view
        assert all(item["interpretation"]["mitre"]["id"] for item in ours_view)
        assert all(item["interpretation"]["explanation"] for item in ours_view)
        assert "why_attacker_targets" in view_body["sensors"][0]
        assert "smtp-plain-secret" not in view.text
        assert "actions-secret" not in view.text
    finally:
        await _cleanup_event(db_session, sid)


@pytest.mark.asyncio
async def test_camouflage_overview_is_honest_and_covers_all_nine_sensors(
    client, admin_auth_headers
):
    assert (await client.get("/api/v1/ops/deception/camouflage")).status_code == 401
    res = await client.get(
        "/api/v1/ops/deception/camouflage", headers=admin_auth_headers
    )
    assert res.status_code == 200
    body = res.json()
    sensors = {row["sensor"]: row for row in body["sensors"]}
    assert set(sensors) == {
        "ssh", "http", "ftp", "telnet", "smb", "rdp", "smtp", "mysql", "redis",
    }
    assert sensors["rdp"]["interaction"] == "banner_only"
    assert sensors["smtp"]["interaction"] == "emulated_dialogue"
    assert "not guaranteed" in body["note"]
    assert "No claim of undetectability" in body["note"]
    checklist = {item["id"]: item["status"] for item in body["checklist"]}
    assert checklist["no_real_execution"] == "implemented"
    assert checklist["reproducible_fingerprint_drift"] == "partial"
    vm = body["high_interaction_vm"]
    assert "caveat" in vm and "serial console" in vm["caveat"]
    assert vm["guest"].startswith("Debian 12 XFCE + xrdp")


@pytest.mark.asyncio
async def test_operator_view_and_internal_estate_sync_are_separated(
    client, admin_auth_headers
):
    assert (await client.get("/api/v1/ops/deception/operator-view")).status_code == 401
    res = await client.get("/api/v1/ops/deception/operator-view", headers=admin_auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    estate = identity.current()
    raw = res.text
    for secret in (
        estate["vm"]["password"],
        estate["redis"]["requirepass"],
        estate["redis"]["masterauth"],
    ):
        assert secret not in raw
    assert body["redaction"]["secrets_included"] is False
    assert "password" not in body["estate"]["vm"]
    assert body["estate"]["domain"] == estate["domain"]
    checks = {item["id"]: item for item in body["checks"]}
    assert checks["estate_single_source"]["status"] == "pass"
    assert checks["operator_redaction"]["status"] == "pass"
    assert checks["legacy_defaults_removed"]["status"] == "pass"
    assert checks["estate_persistence"]["status"] in {"pass", "partial", "warn"}
    assert checks["fingerprint_parity"]["status"] == "partial"
    assert len(body["sensors"]) == 9
    assert all(view["hostname"] == estate["hosts"][view["sensor"]] for view in body["sensors"])

    assert (await client.get("/api/v1/ops/deception/estate")).status_code in {401, 403}
    denied = await client.get(
        "/api/v1/ops/deception/estate", headers=admin_auth_headers
    )
    assert denied.status_code in {401, 403}
    internal = await client.get(
        "/api/v1/ops/deception/estate",
        headers={"X-Internal-API-Key": settings.INTERNAL_API_KEY},
    )
    assert internal.status_code == 200, internal.text
    synced = internal.json()
    assert synced["estate_id"] == estate["estate_id"]
    assert synced["vm"]["password"] == estate["vm"]["password"]


def test_standalone_dashboard_has_actions_consumption_and_camouflage_panels():
    root = Path(__file__).resolve().parents[2]
    html = (root / "app" / "templates" / "dashboard.html").read_text(encoding="utf-8")
    js = (root / "app" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
    for marker in (
        "actionsChart", "actions-list", "consumption-panel", "camouflage-panel",
        "camouflage-body", "attacker-view-panel", "attacker-view-body",
        "operator-view-panel", "operator-view-body",
    ):
        assert marker in html
    for endpoint in (
        "api/v1/events/actions",
        "api/v1/events/attacker-view",
        "api/v1/ops/deception/vm",
        "api/v1/ops/sensors/telemetry",
        "api/v1/ops/deception/camouflage",
        "api/v1/ops/deception/operator-view",
    ):
        assert endpoint in js
    assert "A container sensor is not a VM" in js
