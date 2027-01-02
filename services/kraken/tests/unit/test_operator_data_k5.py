"""Operator data pipeline (K5): redacted console, VM telemetry and event detail.

Covers the additive operator-facing data contract: redacted bounded VM serial
telemetry (``data:read``), normalized event detail (no sample path, legacy
commands redacted, credential presence flags, context) and the additive
``context`` filter on the event list.
"""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import delete, select

from app.core.config import settings
from app.core.redaction import redact_command, redact_console
from app.core.security import hash_credential
from app.models.models import (
    AttackCommand,
    AttackEvent,
    AuditLog,
    CredentialAttempt,
    MalwareSample,
)
from app.services import deception_vm


def test_redact_console_masks_secrets_per_line_and_preserves_structure():
    raw = (
        "systemd[1]: Reached target Multi-User System.\n"
        "login: password=serial-secret\n"
        "Authorization: Bearer tok-abc123\n"
        "curl -u admin:urlsecret http://198.51.100.9/x\n"
    )
    safe = redact_console(raw, max_chars=4096)
    assert "serial-secret" not in safe
    assert "tok-abc123" not in safe
    assert "urlsecret" not in safe
    assert "password=***" in safe
    assert "Authorization: Bearer ***" in safe
    assert safe.startswith("systemd[1]: Reached target Multi-User System.\n")
    assert safe.endswith("\n")
    assert safe.count("\n") == raw.count("\n")


def test_redact_console_bounds_tail_and_handles_empty():
    assert redact_console("anything", max_chars=0) == ""
    assert redact_console(None) == ""
    raw = ("a" * 50) + "\n" + "tail-token=topsecret\n"
    safe = redact_console(raw, max_chars=24)
    assert len(safe) <= 24
    assert "topsecret" not in safe


def test_vm_serial_tail_is_redacted_and_bounded(monkeypatch, tmp_path):
    mgr = deception_vm.DeceptionVmManager()
    vm_id = "vm-0123456789ab"
    sock = tmp_path / "qmp.sock"
    sock.write_text("placeholder", encoding="utf-8")
    mgr._instance = {"vm_id": vm_id, "qmp_socket": str(sock)}
    raw = (
        b"systemd[1]: ready\n"
        b"cloud-init: password=serial-secret-value\n"
        b"Authorization: Bearer serial-token-123\n"
    )
    monkeypatch.setattr(
        deception_vm, "_read_serial_ring", lambda sock_path, timeout=1.5: raw
    )
    out = mgr.serial(vm_id, max_bytes=4096)
    assert out["returned_bytes"] == len(raw)
    assert out["bytes"] == len(raw)
    assert out["redacted"] is True
    assert "serial-secret-value" not in out["tail"]
    assert "serial-token-123" not in out["tail"]
    assert "password=***" in out["tail"]
    assert "systemd[1]: ready" in out["tail"]
    assert "best-effort redaction" in out["redaction"]


async def _cleanup_event(db, session_id: str) -> None:
    event = (await db.execute(
        select(AttackEvent).where(AttackEvent.session_id == session_id)
    )).scalars().first()
    if event is None:
        return
    for model in (AttackCommand, CredentialAttempt, MalwareSample):
        await db.execute(delete(model).where(model.event_id == event.id))
    await db.execute(delete(AttackEvent).where(AttackEvent.id == event.id))
    await db.commit()
    db.expire_all()


@pytest.mark.asyncio
async def test_event_detail_redacts_legacy_command_and_hides_sample_path(
    client, db_session, analyst_auth_headers
):
    sid = f"k5-detail-{uuid.uuid4().hex[:8]}"
    try:
        ingested = await client.post(
            "/api/v1/events/ingest",
            headers={"X-Internal-API-Key": settings.INTERNAL_API_KEY},
            json={
                "sensor_type": "ssh",
                "attacker_ip": "203.0.113.90",
                "attacker_port": 44448,
                "sensor_port": 22,
                "session_id": sid,
                "username": "root",
                "password": "detail-plain-secret",
                "ntlm_hash": "NTLM-response-material",
                "commands": ["id"],
            },
        )
        assert ingested.status_code == 201, ingested.text
        event = (await db_session.execute(
            select(AttackEvent).where(AttackEvent.session_id == sid)
        )).scalars().one()
        db_session.add(AttackCommand(
            event_id=event.id,
            command="curl -u bob:legacy-detail-secret http://198.51.100.7/x",
        ))
        db_session.add(MalwareSample(
            event_id=event.id,
            filename="artifact.bin",
            sha256="a" * 64,
            path="/srv/kraken/private/artifact.bin",
            size=42,
        ))
        await db_session.commit()

        res = await client.get(
            f"/api/v1/events/{sid}", headers=analyst_auth_headers
        )
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["context"] == "sensor"
        assert "legacy-detail-secret" not in res.text
        assert any(c["command"] == "curl -u bob:*** http://198.51.100.7/x" for c in body["commands"])
        assert len(body["credentials"]) == 1
        cred = body["credentials"][0]
        assert cred["password_present"] is True
        assert cred["ntlm_hash_present"] is True
        assert "detail-plain-secret" not in res.text
        assert "NTLM-response-material" not in res.text
        assert len(body["malware_samples"]) == 1
        sample = body["malware_samples"][0]
        assert sample["filename"] == "artifact.bin"
        assert sample["sha256"] == "a" * 64
        assert sample["size"] == 42
        assert "path" not in sample
        assert "/srv/kraken/private" not in res.text
    finally:
        await _cleanup_event(db_session, sid)


@pytest.mark.asyncio
async def test_event_list_context_filter_is_additive_and_validated(
    client, db_session, analyst_auth_headers
):
    sid_sensor = f"k5-sensor-{uuid.uuid4().hex[:8]}"
    sid_lab = f"k5-lab-{uuid.uuid4().hex[:8]}"
    try:
        for sid, extra in ((sid_sensor, {}), (sid_lab, {"context": "lab"})):
            ingested = await client.post(
                "/api/v1/events/ingest",
                headers={"X-Internal-API-Key": settings.INTERNAL_API_KEY},
                json={
                    "sensor_type": "http",
                    "attacker_ip": "203.0.113.91",
                    "attacker_port": 44449,
                    "sensor_port": 8080,
                    "session_id": sid,
                    **extra,
                },
            )
            assert ingested.status_code == 201, ingested.text
        ctx_sensor = await client.get(
            "/api/v1/events/?context=sensor&limit=200",
            headers=analyst_auth_headers,
        )
        ctx_lab = await client.get(
            "/api/v1/events/?context=lab&limit=200",
            headers=analyst_auth_headers,
        )
        assert ctx_sensor.status_code == 200 and ctx_lab.status_code == 200
        sensor_ids = {row["session_id"] for row in ctx_sensor.json()}
        lab_ids = {row["session_id"] for row in ctx_lab.json()}
        assert sid_sensor in sensor_ids and sid_sensor not in lab_ids
        assert sid_lab in lab_ids and sid_lab not in sensor_ids
        bad = await client.get(
            "/api/v1/events/?context=other", headers=analyst_auth_headers
        )
        assert bad.status_code == 422
        assert (await client.get("/api/v1/events/?context=lab")).status_code == 401
    finally:
        await _cleanup_event(db_session, sid_sensor)
        await _cleanup_event(db_session, sid_lab)


def _fake_vm_status(active: bool) -> dict:
    instance = {
        "vm_id": "vm-0123456789ab",
        "profile": "high_interaction",
        "status": "running",
        "generation": 1,
        "host": "127.0.0.1",
        "port": 43210,
        "guest_port": 22,
        "ttl_seconds": 60,
        "memory_mb": 1024,
        "cpus": 1,
    }
    return {
        "profile": "high_interaction",
        "runtime_implemented": True,
        "available": True,
        "status": "available",
        "reasons": [],
        "limits": {"max_concurrent_vms": 1},
        "network_policy": "QEMU user network restrict=on",
        "telemetry": "one-way guest serial console; no guest agent",
        "active": active,
        "instance": instance if active else None,
        "last_stop_reason": None,
    }


@pytest.mark.asyncio
async def test_vm_telemetry_endpoint_rbac_and_honest_disabled_state(
    client, viewer_auth_headers, analyst_auth_headers, monkeypatch
):
    assert (await client.get("/api/v1/ops/deception/vm/telemetry")).status_code == 401
    assert (
        await client.get(
            "/api/v1/ops/deception/vm/telemetry", headers=viewer_auth_headers
        )
    ).status_code == 403

    monkeypatch.setattr(deception_vm, "get_status", lambda: _fake_vm_status(False))
    res = await client.get(
        "/api/v1/ops/deception/vm/telemetry", headers=analyst_auth_headers
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["active"] is False
    assert body["available"] is True
    serial = body["serial"]
    assert serial["available"] is False
    assert serial["tail"] == ""
    assert serial["reason"] == "no active high-interaction VM"
    assert body["correlation"]["with_attack_sessions"] is False
    prov = body["provenance"]
    assert prov["source_kind"] == "kvm-guest"
    assert any("no guest agent" in item for item in prov["not_observed"])
    assert "attachment" not in body and "path" not in res.text


@pytest.mark.asyncio
async def test_vm_telemetry_endpoint_returns_redacted_serial_with_provenance(
    client, analyst_auth_headers, monkeypatch
):
    monkeypatch.setattr(deception_vm, "get_status", lambda: _fake_vm_status(True))
    monkeypatch.setattr(
        deception_vm,
        "get_serial",
        lambda vm_id, max_bytes=2048: {
            "vm_id": vm_id,
            "bytes": 120,
            "returned_bytes": 64,
            "tail": "login: password=***\nsystemd[1]: ready\n",
            "redacted": True,
            "redaction": "best-effort redaction of literal secrets in console lines",
        },
    )
    res = await client.get(
        "/api/v1/ops/deception/vm/telemetry?max_bytes=64",
        headers=analyst_auth_headers,
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["active"] is True
    assert body["instance"]["vm_id"] == "vm-0123456789ab"
    serial = body["serial"]
    assert serial["available"] is True
    assert serial["redacted"] is True
    assert serial["returned_bytes"] == 64
    assert "password=***" in serial["tail"]
    assert "***" in serial["redaction"] or "best-effort" in serial["redaction"]
    assert body["provenance"]["redaction"].startswith("best-effort")
    assert body["correlation"]["with_attack_sessions"] is False
    assert body["correlation"]["session_timeline_candidate"] is True
    overflow = await client.get(
        "/api/v1/ops/deception/vm/telemetry?max_bytes=999999",
        headers=analyst_auth_headers,
    )
    assert overflow.status_code == 422


def test_redaction_strips_ansi_and_masks_more_cli_secret_shapes():
    raw = (
        "\x1b[31mpass\x1b[0mword=ansi-secret\x1b[0m\n"
        "mysql -uroot -pdb-secret corpdb\n"
        "redis-cli -h cache01 -a redis-secret PING\n"
        "PGPASSWORD=pg-secret psql -h db\n"
        "Authorization: Bearer already-masked\n"
    )
    safe = redact_console(raw, max_chars=4096)
    for secret in ("ansi-secret", "db-secret", "redis-secret", "pg-secret"):
        assert secret not in safe, secret
    assert "\x1b[" not in safe
    assert "password=***" in safe
    assert "mysql -uroot -p*** corpdb" in safe
    assert "redis-cli -h cache01 -a *** PING" in safe
    assert "PGPASSWORD=*** psql" in safe
    assert "password=ansi-secret" not in redact_command("\x1b[31mpass\x1b[0mword=ansi-secret")


def test_public_instance_hides_host_paths_and_base_image():
    mgr = deception_vm.DeceptionVmManager()
    mgr._instance = {
        "vm_id": "vm-0123456789ab",
        "profile": "high_interaction",
        "status": "running",
        "qmp_socket": "/srv/private/qmp.sock",
        "base_image": "/srv/private/base.img",
        "overlay": "/srv/private/overlay.qcow2",
        "instance_dir": "/srv/private/instances/vm-0123456789ab",
        "stderr_log": "/srv/private/qemu.stderr.log",
    }
    public = mgr._public_instance()
    assert public is not None
    for key in ("base_image", "overlay", "instance_dir", "stderr_log", "qmp_socket"):
        assert key not in public
    assert "/srv/private" not in str(public)


T0 = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)


def _vm_telemetry(*, active: bool = True, available: bool = True, tail: str = "") -> dict:
    started = T0 - timedelta(minutes=5)
    expires = T0 + timedelta(minutes=10)
    instance = {
        "vm_id": "vm-0123456789ab",
        "profile": "high_interaction",
        "status": "running",
        "generation": 1,
        "started_at": started.isoformat(),
        "expires_at": expires.isoformat(),
        "ttl_seconds": 900,
        "host": "127.0.0.1",
        "port": 43210,
        "guest_port": 22,
        "forwards": [
            {"host": "127.0.0.1", "port": 43210, "guest_port": 22},
            {"host": "127.0.0.1", "port": 43211, "guest_port": 3389},
        ],
        "base_image": "/srv/private/base.img",
        "overlay": "/srv/private/overlay.qcow2",
        "instance_dir": "/srv/private/instances/vm-0123456789ab",
        "serial": {"available": bool(active and available), "tail": tail},
    }
    return {
        "active": active,
        "available": available,
        "status": "available" if available else "not available",
        "instance": instance if active else None,
        "serial": {
            "available": bool(active and available),
            "vm_id": "vm-0123456789ab" if active else None,
            "bytes": len(tail.encode("utf-8")),
            "returned_bytes": len(tail.encode("utf-8")),
            "tail": tail,
            "redacted": bool(tail),
            "redaction": "best-effort redaction",
        },
    }


def test_session_vm_correlation_is_candidate_only_with_overlap_and_guest_port():
    window = {
        "started_at": (T0 - timedelta(minutes=1)).isoformat(),
        "ended_at": (T0 + timedelta(minutes=1)).isoformat(),
    }
    none_active = deception_vm.build_session_correlation(
        _vm_telemetry(active=False, tail=""), started_at=window["started_at"],
        ended_at=window["ended_at"], sensor_type="ssh", sensor_port=22,
    )
    assert none_active["status"] == "unavailable"
    assert none_active["correlated"] is False
    assert none_active["confidence"] == "none"
    assert none_active["serial"]["available"] is False
    assert none_active["serial"]["tail"] == ""
    assert none_active["vm"] is None
    assert any(
        "no active VM" in item for item in none_active["provenance"]["observed"]
    )
    assert not any(
        "active VM metadata" in item for item in none_active["provenance"]["observed"]
    )

    raw_tail = "login: password=candidate-secret\nAuthorization: Bearer candidate-token\n"
    candidate = deception_vm.build_session_correlation(
        _vm_telemetry(tail=raw_tail), started_at=window["started_at"],
        ended_at=window["ended_at"], sensor_type="rdp", sensor_port=3389,
    )
    assert candidate["status"] == "candidate"
    assert candidate["correlated"] is True
    assert candidate["confidence"] == "candidate"
    assert candidate["match_basis"] == ["time_window_overlap", "guest_port_match"]
    assert candidate["matched_forwards"][0]["guest_port"] == 3389
    assert candidate["serial"]["available"] is True
    assert "candidate-secret" not in candidate["serial"]["tail"]
    assert "candidate-token" not in candidate["serial"]["tail"]
    assert "password=***" in candidate["serial"]["tail"]
    assert "best-effort" in candidate["serial"]["redaction"]
    serialized = str(candidate)
    assert "/srv/private" not in serialized and "base_image" not in serialized
    assert "candidate" in candidate["note"] and "does not prove" in candidate["note"]
    assert any("identity" in item for item in candidate["provenance"]["not_observed"])

    wrong_port = deception_vm.build_session_correlation(
        _vm_telemetry(tail=raw_tail), started_at=window["started_at"],
        ended_at=window["ended_at"], sensor_type="ssh", sensor_port=2222,
    )
    assert wrong_port["status"] == "time_window_only"
    assert wrong_port["correlated"] is False
    assert wrong_port["match_basis"] == ["time_window_overlap"]
    assert wrong_port["serial"]["available"] is False
    assert wrong_port["serial"]["tail"] == ""
    assert "candidate-secret" not in str(wrong_port)

    outside = deception_vm.build_session_correlation(
        _vm_telemetry(tail=raw_tail),
        started_at=(T0 - timedelta(hours=2)).isoformat(),
        ended_at=(T0 - timedelta(hours=1)).isoformat(),
        sensor_type="ssh", sensor_port=22,
    )
    assert outside["status"] == "not_correlated"
    assert outside["correlated"] is False
    assert outside["match_basis"] == ["guest_port_match"]
    assert outside["serial"]["available"] is False
    assert outside["serial"]["tail"] == ""


@pytest.mark.asyncio
async def test_session_timeline_attaches_candidate_vm_block_and_never_leaks_paths(
    client, db_session, analyst_auth_headers, monkeypatch
):
    sid = f"k5-vm-timeline-{uuid.uuid4().hex[:8]}"
    now = datetime.now(timezone.utc)
    raw_tail = "login: password=timeline-vm-secret\n"
    status = _vm_telemetry(tail=raw_tail)
    status["instance"]["started_at"] = (now - timedelta(minutes=2)).isoformat()
    status["instance"]["expires_at"] = (now + timedelta(minutes=10)).isoformat()
    monkeypatch.setattr(deception_vm, "get_status", lambda: status)
    monkeypatch.setattr(
        deception_vm,
        "get_serial",
        lambda vm_id, max_bytes=2048: {
            "vm_id": vm_id,
            "bytes": len(raw_tail),
            "returned_bytes": len(raw_tail),
            "tail": raw_tail,
            "redacted": True,
            "redaction": "best-effort redaction",
        },
    )
    try:
        ingested = await client.post(
            "/api/v1/events/ingest",
            headers={"X-Internal-API-Key": settings.INTERNAL_API_KEY},
            json={
                "sensor_type": "ssh",
                "attacker_ip": "203.0.113.95",
                "attacker_port": 44455,
                "sensor_port": 22,
                "session_id": sid,
                "username": "root",
                "password": "timeline-plain-secret",
                "commands": ["id"],
            },
        )
        assert ingested.status_code == 201, ingested.text
        res = await client.get(
            f"/api/v1/events/{sid}/timeline", headers=analyst_auth_headers
        )
        assert res.status_code == 200, res.text
        body = res.json()
        vm = body["vm_telemetry"]
        assert vm["status"] == "candidate"
        assert vm["correlated"] is True
        assert vm["matched_forwards"][0]["guest_port"] == 22
        assert vm["serial"]["available"] is True
        assert "password=***" in vm["serial"]["tail"]
        assert "timeline-vm-secret" not in res.text
        assert "timeline-plain-secret" not in res.text
        assert "/srv/private" not in res.text and "base_image" not in res.text
        assert body["items"]
        assert body["provenance"]["not_observed"]

        monkeypatch.setattr(deception_vm, "get_status", lambda: _vm_telemetry(active=False))
        res_none = await client.get(
            f"/api/v1/events/{sid}/timeline", headers=analyst_auth_headers
        )
        assert res_none.status_code == 200
        vm_none = res_none.json()["vm_telemetry"]
        assert vm_none["status"] == "unavailable"
        assert vm_none["correlated"] is False
        assert vm_none["serial"]["tail"] == ""
    finally:
        await _cleanup_event(db_session, sid)


def test_qemu_command_ignores_host_user_config(tmp_path):
    cmd = deception_vm.build_qemu_command(
        qemu_bin="qemu-system-x86_64",
        vm_id="vm-0123456789ab",
        overlay=tmp_path / "overlay.qcow2",
        seed_iso=None,
        qmp_sock=tmp_path / "qmp.sock",
        host_port=40123,
        guest_port=22,
        memory_mb=1024,
        cpus=1,
    )
    assert "-no-user-config" in cmd
    assert "-sandbox on,obsolete=deny,spawn=deny" in " ".join(cmd)

@pytest.mark.asyncio
async def test_credentials_summary_aggregates_without_exposing_secrets(
    client, db_session, analyst_auth_headers, viewer_auth_headers
):
    suffix = uuid.uuid4().hex[:8]
    username = f"sum-user-{suffix}"
    sid_base = f"k5-sum-{suffix}"
    sids = [f"{sid_base}-{i}" for i in range(3)]
    secrets = ["sum-plain-secret-a", "sum-plain-secret-b"]
    try:
        entries = (
            (sids[0], {"username": username, "password": secrets[0], "credential_success": False}),
            (sids[1], {"username": username, "password": secrets[1], "credential_success": True}),
            (sids[2], {"username": username}),
        )
        for sid, extra in entries:
            ingested = await client.post(
                "/api/v1/events/ingest",
                headers={"X-Internal-API-Key": settings.INTERNAL_API_KEY},
                json={
                    "sensor_type": "http",
                    "attacker_ip": "203.0.113.92",
                    "attacker_port": 44450,
                    "sensor_port": 8080,
                    "session_id": sid,
                    **extra,
                },
            )
            assert ingested.status_code == 201, ingested.text
        params = {"username": username, "sensor_type": "http", "limit": 5}
        res = await client.get(
            "/api/v1/events/credentials/summary", params=params, headers=analyst_auth_headers
        )
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["filters"] == {"sensor_type": "http", "username": username}
        assert body["limits"] == {"top_usernames": 5, "recent": 5, "by_sensor": 100}
        assert body["total_attempts"] == 3
        assert body["unique_usernames"] == 1
        assert body["accepted_decoy_attempts"] == 1
        assert body["password_present_attempts"] == 2
        assert body["ntlm_hash_present_attempts"] == 0
        assert body["by_sensor"] == [
            {"sensor": "http", "attempts": 3, "accepted_decoy": 1}
        ]
        assert len(body["top_usernames"]) == 1
        top = body["top_usernames"][0]
        assert top["username"] == username
        assert top["attempts"] == 3
        assert top["accepted_decoy"] == 1
        assert top["password_present"] == 2
        assert top["last_seen"]
        assert len(body["recent"]) == 3
        assert all(item["username"] == username for item in body["recent"])
        assert all(item["session_id"] in sids for item in body["recent"])
        assert sum(1 for item in body["recent"] if item["success"]) == 1
        assert sum(1 for item in body["recent"] if item["password_present"]) == 2
        assert "password" not in body["recent"][0]
        assert "ntlm_hash" not in body["recent"][0]
        assert "not a real account compromise" in body["semantics"]
        for secret in secrets:
            assert secret not in res.text
            assert hash_credential(secret) not in res.text
        assert (await client.get(
            "/api/v1/events/credentials/summary", headers=viewer_auth_headers
        )).status_code == 403
        assert (await client.get(
            "/api/v1/events/credentials/summary?limit=0", headers=analyst_auth_headers
        )).status_code == 422
    finally:
        for sid in sids:
            await _cleanup_event(db_session, sid)


@pytest.mark.asyncio
async def test_export_session_is_redacted_bounded_and_audited(
    client, db_session, analyst_auth_headers, analyst_user, viewer_auth_headers
):
    sid = f"k5-exp-{uuid.uuid4().hex[:8]}"
    username = f"export-user-{uuid.uuid4().hex[:6]}"
    password = "export-plain-secret"
    raw_token = "dXNlcjpzZWNyZXQ="
    secret_command = "curl -u bob:export-command-secret http://198.51.100.9/x"
    try:
        ingested = await client.post(
            "/api/v1/events/ingest",
            headers={"X-Internal-API-Key": settings.INTERNAL_API_KEY},
            json={
                "sensor_type": "http",
                "attacker_ip": "203.0.113.93",
                "attacker_port": 44451,
                "sensor_port": 8080,
                "session_id": sid,
                "username": username,
                "password": password,
                "credential_success": False,
                "commands": [f"Authorization: Basic {raw_token}", secret_command],
            },
        )
        assert ingested.status_code == 201, ingested.text
        res = await client.get(
            f"/api/v1/export/sessions/{sid}", headers=analyst_auth_headers
        )
        assert res.status_code == 200, res.text
        assert res.headers["content-type"].startswith("application/json")
        disp = res.headers["content-disposition"]
        assert "attachment" in disp and sid in disp and disp.endswith('.json"')
        body = res.json()
        assert body["export_version"] == 1
        assert body["session_id"] == sid
        assert body["summary"] == {
            "items": 4, "commands": 2, "credentials": 1, "artifacts": 0
        }
        assert body["credentials"] == [{
            "username": username,
            "success": False,
            "password_present": True,
            "ntlm_hash_present": False,
        }]
        timeline = body["timeline"]
        cred_items = [i for i in timeline["items"] if i["kind"] == "credential"]
        assert len(cred_items) == 1
        assert cred_items[0]["data"]["username"] == username
        assert cred_items[0]["data"]["success"] is False
        commands = " ".join(
            item["data"]["command"]
            for item in timeline["items"]
            if item["kind"] == "command"
        )
        assert "curl -u bob:***" in commands
        assert "Authorization: Basic ***" in commands
        for secret in (password, "export-command-secret", raw_token, hash_credential(password)):
            assert secret not in res.text
        audit = (await db_session.execute(
            select(AuditLog).where(
                AuditLog.action == "export.session", AuditLog.target_id == sid
            )
        )).scalars().first()
        assert audit is not None
        assert audit.actor == analyst_user.username
        assert audit.actor_role == "analyst"
        assert audit.detail == {"format": "json", "items": 4, "credentials": 1}
        assert (await client.get(
            "/api/v1/export/sessions/missing-session", headers=analyst_auth_headers
        )).status_code == 404
        assert (await client.get(
            f"/api/v1/export/sessions/{sid}", headers=viewer_auth_headers
        )).status_code == 403
    finally:
        await db_session.execute(
            delete(AuditLog).where(
                AuditLog.action == "export.session", AuditLog.target_id == sid
            )
        )
        await db_session.commit()
        await _cleanup_event(db_session, sid)
