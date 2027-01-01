"""K3 residuals: command redaction, session timeline, real sensor hooks, enrollment."""
import asyncio
import uuid

import asyncssh
import pytest
from sqlalchemy import delete, select

from app.core.config import settings
from app.core.redaction import redact_command, redact_commands
from app.models.models import (
    AttackCommand,
    AttackEvent,
    CredentialAttempt,
    MalwareSample,
)
from app.schemas.schemas import SensorEventIn
from app.services.attack_service import (
    get_session_timeline,
    ingest_sensor_event,
)
from honeypot import runner, telemetry
from honeypot.sensors import http_sensor, smb_sensor, ssh_sensor, telnet_sensor


@pytest.fixture(autouse=True)
def _reset_telemetry():
    telemetry.reset()
    yield
    telemetry.reset()


async def _cleanup_event(db, session_id):
    event = (await db.execute(
        select(AttackEvent).where(AttackEvent.session_id == session_id)
    )).scalars().first()
    if event is None:
        return
    await db.execute(delete(AttackCommand).where(AttackCommand.event_id == event.id))
    await db.execute(delete(CredentialAttempt).where(CredentialAttempt.event_id == event.id))
    await db.execute(delete(MalwareSample).where(MalwareSample.event_id == event.id))
    await db.delete(event)
    await db.commit()


def test_redact_command_masks_common_secret_shapes_and_keeps_evidence():
    assert redact_command("export API_TOKEN=abc123") == "export API_TOKEN=***"
    assert redact_command("curl -u admin:s3cr3t http://198.51.100.4/x") == (
        "curl -u admin:*** http://198.51.100.4/x"
    )
    assert redact_command("wget --password=letmein http://x") == "wget --password=*** http://x"
    assert "hunter2" not in redact_command("sshpass -p hunter2 ssh root@198.51.100.7")
    assert "eyJhbGciOi" not in redact_command("echo Authorization: Bearer eyJhbGciOiJIUzI1NiJ9")
    assert redact_command("tool --token=topsecret password='p w'") == (
        "tool --token=*** password=***"
    )
    assert redact_command("db password:topsecret; echo done") == "db password:***; echo done"
    # Evidence structure stays readable.
    assert redact_command("ls -la /etc; id; cat /etc/passwd") == "ls -la /etc; id; cat /etc/passwd"
    assert redact_command("passwd root") == "passwd root"
    assert redact_commands(["id", "curl -u a:b http://h"]) == ["id", "curl -u a:*** http://h"]
    assert redact_commands(None) == []
    assert len(redact_command("x" * 10000)) <= 4096


@pytest.mark.asyncio
async def test_ingest_redacts_commands_and_timeline_orders_and_hides_secrets(db_session):
    sid = f"k3-timeline-{uuid.uuid4().hex[:8]}"
    payload = SensorEventIn(
        sensor_type="ssh", attacker_ip="203.0.113.50", attacker_port=44444,
        sensor_port=22, session_id=sid, username="root",
        password="plain-password-never-stored",
        commands=[
            "id",
            "export API_TOKEN=abc123",
            "curl -u admin:s3cr3t http://198.51.100.4/x",
            "uname -a",
        ],
    )
    try:
        event = await ingest_sensor_event(db_session, payload)
        cred = (await db_session.execute(
            select(CredentialAttempt).where(CredentialAttempt.event_id == event.id)
        )).scalars().first()
        assert cred.password and cred.password != "plain-password-never-stored"
        stored = [
            row.command for row in (await db_session.execute(
                select(AttackCommand)
                .where(AttackCommand.event_id == event.id)
                .order_by(AttackCommand.id)
            )).scalars().all()
        ]
        assert stored == [
            "id",
            "export API_TOKEN=***",
            "curl -u admin:*** http://198.51.100.4/x",
            "uname -a",
        ]
        db_session.add(MalwareSample(
            event_id=event.id, filename="drop.bin", sha256="c" * 64,
            path="/data/malware/drop.bin", size=12,
        ))
        await db_session.commit()

        timeline = await get_session_timeline(db_session, sid)
        assert timeline["session_id"] == sid
        assert timeline["provenance"]["source"] == "sensor"
        assert timeline["provenance"]["sensor_type"] == "ssh"
        assert "insert times" in timeline["provenance"]["capture_model"]
        kinds = [item["kind"] for item in timeline["items"]]
        assert kinds == ["session", "credential", "command", "command", "command", "command", "artifact"]
        assert [item["sequence"] for item in timeline["items"]] == list(range(len(kinds)))
        assert timeline["items"][0]["data"]["context"] == "sensor"
        assert timeline["items"][0]["data"]["attacker_ip"] == "203.0.113.50"
        command_items = [item for item in timeline["items"] if item["kind"] == "command"]
        assert [item["data"]["command"] for item in command_items] == stored
        assert command_items[0]["sequence"] < command_items[1]["sequence"]
        assert command_items[1]["data"]["redacted"] is False
        cred_item = timeline["items"][1]
        assert cred_item["data"]["username"] == "root"
        assert cred_item["data"]["password_hash_present"] is True
        assert cred_item["data"]["ntlm_hash_present"] is False
        artifact = timeline["items"][-1]
        assert artifact["data"]["filename"] == "drop.bin"
        assert artifact["data"]["sha256"] == "c" * 64
        assert all("data" in item for item in timeline["items"])
        serialized = str(timeline)
        for secret in ("plain-password-never-stored", "s3cr3t", "abc123", "/data/malware/drop.bin"):
            assert secret not in serialized
    finally:
        await _cleanup_event(db_session, sid)


@pytest.mark.asyncio
async def test_timeline_redacts_legacy_unredacted_command_rows(db_session):
    sid = f"k3-legacy-{uuid.uuid4().hex[:8]}"
    event = AttackEvent(
        session_id=sid, attacker_ip="203.0.113.60", attacker_port=44445,
        sensor_type="telnet", sensor_port=23, threat_tags="lab",
    )
    db_session.add(event)
    await db_session.flush()
    db_session.add(AttackCommand(event_id=event.id, command="curl -u bob:legacysecret http://x"))
    await db_session.commit()
    try:
        timeline = await get_session_timeline(db_session, sid)
        item = [i for i in timeline["items"] if i["kind"] == "command"][0]
        assert item["data"]["command"] == "curl -u bob:*** http://x"
        assert item["data"]["redacted"] is True
        assert timeline["provenance"]["source"] == "lab"
        assert timeline["items"][0]["data"]["context"] == "lab"
        assert "legacysecret" not in str(timeline)
    finally:
        await _cleanup_event(db_session, sid)


@pytest.mark.asyncio
async def test_timeline_endpoint_permissions_and_redaction(
    client, db_session, admin_auth_headers, analyst_auth_headers, viewer_auth_headers
):
    sid = f"k3-api-{uuid.uuid4().hex[:8]}"
    try:
        ingested = await client.post(
            "/api/v1/events/ingest",
            headers={"X-Internal-API-Key": settings.INTERNAL_API_KEY},
            json={
                "sensor_type": "http", "attacker_ip": "203.0.113.70",
                "attacker_port": 44446, "sensor_port": 8080,
                "session_id": sid, "username": "admin",
                "password": "api-plain-password",
                "commands": ["GET /login?password=apisecret HTTP/1.1"],
            },
        )
        assert ingested.status_code == 201, ingested.text
        assert (await client.get(f"/api/v1/events/{sid}/timeline")).status_code == 401
        assert (await client.get(
            f"/api/v1/events/{sid}/timeline", headers=viewer_auth_headers
        )).status_code == 403
        res = await client.get(f"/api/v1/events/{sid}/timeline", headers=analyst_auth_headers)
        assert res.status_code == 200
        body = res.json()
        assert body["session_id"] == sid
        assert [i["kind"] for i in body["items"]][:2] == ["session", "credential"]
        command = [i for i in body["items"] if i["kind"] == "command"][0]
        assert command["data"]["command"] == "GET /login?password=*** HTTP/1.1"
        text = res.text
        assert "apisecret" not in text and "api-plain-password" not in text
        assert (await client.get(
            "/api/v1/events/does-not-exist-k3/timeline", headers=analyst_auth_headers
        )).status_code == 404
        # Admin has data:read too.
        assert (await client.get(
            f"/api/v1/events/{sid}/timeline", headers=admin_auth_headers
        )).status_code == 200
    finally:
        await _cleanup_event(db_session, sid)


@pytest.mark.asyncio
async def test_real_http_listener_reports_listener_up():
    sensor = http_sensor.HTTPSensor(host="127.0.0.1", port=0)
    sensor.port = 0  # port=0 is falsy in __init__; bind an ephemeral port
    task = asyncio.create_task(sensor.start())
    was_up = False
    try:
        for _ in range(50):
            entry = {e["sensor"]: e for e in telemetry.snapshot()}.get("http")
            if entry and entry["listener_up"]:
                was_up = True
                break
            await asyncio.sleep(0.02)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert was_up is True
    stopped = {e["sensor"]: e for e in telemetry.snapshot()}["http"]
    assert stopped["listener_up"] is False
    assert stopped["listener_reason"] == "stopped"


@pytest.mark.asyncio
async def test_real_ssh_sensor_records_connection_and_ingest(monkeypatch, tmp_path):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        telemetry.record_ingest("ssh", True, 0.001)
        return True

    monkeypatch.setattr(ssh_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    key = asyncssh.generate_private_key("ssh-ed25519")
    server = await asyncssh.create_server(
        ssh_sensor.server_factory, "127.0.0.1", 0,
        server_host_keys=[key], process_factory=ssh_sensor.handle_client,
    )
    port = server.sockets[0].getsockname()[1]
    try:
        conn = await asyncssh.connect(
            "127.0.0.1", port, username="root", password="pw",
            known_hosts=None, client_keys=None,
        )
        await asyncio.sleep(0.1)
        conn.close()
        await conn.wait_closed()
    finally:
        server.close()
        await server.wait_closed()
    for _ in range(60):
        if payloads:
            break
        await asyncio.sleep(0.05)
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["ssh"]["connections"] >= 1
    assert payloads and payloads[0]["sensor_type"] == "ssh"
    assert payloads[0]["attacker_ip"] == "127.0.0.1"
    assert len(payloads[0]["session_id"]) >= 8
    assert payloads[0]["username"] == "root"


@pytest.mark.asyncio
async def test_real_telnet_sensor_flow_records_connection_and_ingest(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        telemetry.record_ingest("telnet", True, 0.001)
        return True

    async def no_sandbox(session_id):
        return None

    async def no_destroy(session_id):
        return None

    monkeypatch.setattr(telnet_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(telnet_sensor, "_sandbox_create", no_sandbox)
    monkeypatch.setattr(telnet_sensor, "_sandbox_destroy", no_destroy)
    sensor = telnet_sensor.TelnetSensor(host="127.0.0.1", port=0)
    server = await asyncio.start_server(sensor.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        banner = await asyncio.wait_for(reader.read(1024), timeout=3)
        assert b"login:" in banner
        writer.write(b"root\n")
        await writer.drain()
        prompt = await asyncio.wait_for(reader.read(1024), timeout=3)
        assert b"Password:" in prompt
        writer.write(b"pw\n")
        await writer.drain()
        await asyncio.wait_for(reader.read(1024), timeout=3)
        writer.write(b"id\n")
        await writer.drain()
        await asyncio.wait_for(reader.read(1024), timeout=3)
        writer.write(b"exit\n")
        await writer.drain()
        try:
            await asyncio.wait_for(reader.read(1024), timeout=3)
        except (asyncio.TimeoutError, ConnectionResetError):
            pass
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionResetError:
            pass
    finally:
        server.close()
        await server.wait_closed()
    for _ in range(60):
        if payloads:
            break
        await asyncio.sleep(0.05)
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["telnet"]["connections"] == 1
    assert payloads and payloads[0]["sensor_type"] == "telnet"
    assert payloads[0]["username"] == "root"
    assert payloads[0]["attacker_ip"] == "127.0.0.1"
    assert any('command="id"' in cmd for cmd in payloads[0]["commands"])
    assert payloads[0]["commands"][0].startswith("context[observed]")
    assert any("input[observed]" in cmd for cmd in payloads[0]["commands"])
    assert any("output[simulated]" in cmd for cmd in payloads[0]["commands"])


@pytest.mark.asyncio
async def test_real_smb_raw_sensor_records_connection_and_ingest(monkeypatch, tmp_path):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        telemetry.record_ingest("smb", True, 0.001)
        return True

    monkeypatch.setattr(smb_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    sensor = smb_sensor.SMBSensor(host="127.0.0.1", port=1445)
    server = await asyncio.start_server(sensor._handle_raw, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    sensor.port = port
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"\x00" * 40)
        await writer.drain()
        response = await asyncio.wait_for(reader.read(4096), timeout=3)
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()
    for _ in range(60):
        if payloads:
            break
        await asyncio.sleep(0.05)
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["smb"]["connections"] == 1
    assert response
    assert payloads and payloads[0]["sensor_type"] == "smb"
    assert payloads[0]["attacker_ip"] == "127.0.0.1"
    assert payloads[0]["sensor_port"] == port
    assert any("SMB negotiation" in cmd for cmd in payloads[0]["commands"])


class _Resp:
    def __init__(self, status, payload=None):
        self.status_code = status
        self._payload = payload or {}

    def json(self):
        return self._payload


class _FakeEnrollClient:
    def __init__(self, desired, status=200):
        self.desired = desired
        self.status = status
        self.calls = []

    async def get(self, url, headers=None):
        self.calls.append(("GET", url, headers, None))
        return _Resp(self.status, {
            "node_id": "node-1", "version": 3, "config": self.desired, "signature": "sig",
        })

    async def post(self, url, json=None, headers=None):
        self.calls.append(("POST", url, headers, json))
        return _Resp(200, {"status": "online"})


@pytest.mark.asyncio
async def test_enrolled_runner_heartbeat_uses_sensor_key_and_reports_mismatch(monkeypatch):
    monkeypatch.setenv("SENSOR_NODE_ID", "node-1")
    monkeypatch.setenv("SENSOR_KEY", "ks_test_key")
    client = _FakeEnrollClient({"profile": "web-api"})
    resp = await runner._enrolled_heartbeat(client, "web-api", ["http"])
    assert resp.status_code == 200
    assert client.calls[0][0] == "GET"
    assert client.calls[0][1].endswith("/ops/sensors/node-1/config")
    assert client.calls[0][2] == {"X-Sensor-Key": "ks_test_key"}
    heartbeat = client.calls[1]
    assert heartbeat[0] == "POST"
    assert heartbeat[1].endswith("/ops/sensors/node-1/heartbeat")
    assert heartbeat[2] == {"X-Sensor-Key": "ks_test_key"}
    assert heartbeat[3]["applied_version"] == 3
    assert heartbeat[3]["health"]["profile"] == "web-api"
    assert heartbeat[3]["health"]["enabled"] == ["http"]
    assert "ks_test_key" not in str(heartbeat[3])

    mismatch = _FakeEnrollClient({"profile": "office-appliance"})
    await runner._enrolled_heartbeat(mismatch, "web-api", ["http"])
    assert mismatch.calls[1][3]["applied_version"] == 0

    rejected = _FakeEnrollClient({}, status=401)
    assert await runner._enrolled_heartbeat(rejected, "web-api", []) is None
    assert [call[0] for call in rejected.calls] == ["GET"]

    monkeypatch.delenv("SENSOR_NODE_ID")
    monkeypatch.delenv("SENSOR_KEY")
    idle = _FakeEnrollClient({})
    assert await runner._enrolled_heartbeat(idle, "web-api", []) is None
    assert idle.calls == []


def test_operations_ui_has_telemetry_panel_and_events_ui_has_timeline_link():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    html = (root / "app" / "templates" / "operations.html").read_text(encoding="utf-8")
    js = (root / "app" / "static" / "js" / "operations.js").read_text(encoding="utf-8")
    events_html = (root / "app" / "templates" / "events.html").read_text(encoding="utf-8")
    events_js = (root / "app" / "static" / "js" / "events.js").read_text(encoding="utf-8")
    assert 'id="sensor-telemetry-body"' in html
    assert 'id="sensor-telemetry-status"' in html
    assert "/sensors/telemetry" in js
    assert "loadSensorTelemetry" in js and "telemetryBadge" in js
    assert "sensor-telemetry-retry" in js
    assert 'value="smb"' in events_html and 'value="rdp"' in events_html
    assert 'value="smtp"' in events_html and 'value="mysql"' in events_html
    assert 'value="redis"' in events_html
    assert "/timeline" in events_js
