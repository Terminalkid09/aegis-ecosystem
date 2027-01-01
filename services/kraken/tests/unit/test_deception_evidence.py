"""Deception provenance, redaction and listener reliability (K3 brief)."""
from __future__ import annotations

import asyncio
import base64
import ftplib
import io
import json
import socket
import struct
import threading
import uuid

import asyncssh
import pytest
from sqlalchemy import delete, select

from app.core.config import settings
from app.models.models import (
    AttackCommand,
    AttackEvent,
    CredentialAttempt,
    Outbox,
)
from app.schemas.schemas import SensorEventIn
from app.services import attack_service
from app.services.attack_service import get_session_timeline, ingest_sensor_event
from honeypot import evidence, identity, telemetry
from honeypot.runner import _unsupported_profile_payload
from honeypot.sensors import (
    ftp_sensor,
    http_sensor,
    rdp_sensor,
    smb_sensor,
    ssh_sensor,
    telnet_sensor,
)


@pytest.fixture(autouse=True)
def _reset_telemetry():
    telemetry.reset()
    yield
    telemetry.reset()


def _line(commands, prefix, contains=None):
    for item in commands:
        if item.startswith(prefix) and (contains is None or contains in item):
            return item
    return None


async def _wait_for(predicate, timeout=3.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return False


def _port_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            return True
    except OSError:
        return False


def _type3(username="alice", domain="LAB", response=b"R" * 32):
    user = username.encode("utf-16-le")
    dom = domain.encode("utf-16-le")
    header_len = 64
    nt_off = header_len + len(dom) + len(user)
    header = bytearray(header_len)
    header[0:8] = b"NTLMSSP\x00"
    struct.pack_into("<I", header, 8, 3)
    struct.pack_into("<HHI", header, 20, len(response), len(response), nt_off)
    struct.pack_into("<HHI", header, 28, len(dom), len(dom), header_len)
    struct.pack_into("<HHI", header, 36, len(user), len(user), header_len + len(dom))
    return bytes(header) + dom + user + response


def test_evidence_redacts_secrets_preserves_context_and_bounds():
    cookie_line = evidence.input_observed(
        protocol="ssh",
        command="curl -H 'Cookie: sessionid=cookie-secret' https://alice:ghp_secret@example.com/x",
    )
    assert cookie_line.startswith("input[observed]")
    assert "Cookie: ***" in cookie_line
    assert "https://alice:***@example.com/x" in cookie_line
    assert "cookie-secret" not in cookie_line
    assert "ghp_secret" not in cookie_line
    assert len(cookie_line) <= 512

    token_line = evidence.input_observed(
        protocol="ssh",
        command="export API_TOKEN=abc123; sshpass -p hunter2 ssh root@203.0.113.9",
    )
    assert "API_TOKEN=***" in token_line
    assert "sshpass -p ***" in token_line
    assert "abc123" not in token_line and "hunter2" not in token_line

    long_line = evidence.input_observed(
        protocol="http", body_sample="password=" + ("S3CR3T" * 400)
    )
    assert len(long_line) <= 512
    assert "S3CR3T" not in long_line

    context = evidence.context_line(
        protocol="http",
        profile="web-api",
        peer_ip="203.0.113.10",
        peer_port=44444,
        sensor_port=8080,
        session_id="sess-12345678",
        captured_at="2026-12-27T12:00:00+00:00",
    )
    assert context.startswith("context[observed]")
    for token in (
        'protocol="http"',
        'profile="web-api"',
        'mode="emulated"',
        'interaction="emulated"',
        'peer="203.0.113.10:44444"',
        "sensor_port=8080",
        'session_id="sess-12345678"',
        'captured_at="2026-12-27T12:00:00+00:00"',
    ):
        assert token in context


def test_evidence_log_truncation_and_profile_fallback(monkeypatch):
    log = evidence.EvidenceLog(limit=5)
    for index in range(10):
        log.add(f"input[observed] n={index}")
    built = log.build("context[observed] protocol=\"ssh\"")
    assert len(built) == 5
    assert built[0].startswith("context[observed]")
    assert built[-1].startswith("missing[evidence]")
    assert "command_list_limit" in built[-1]

    monkeypatch.setenv("SENSOR_PROFILE", "office-appliance")
    assert evidence.resolve_profile(None) == "office-appliance"
    assert evidence.resolve_profile("smb-ad") == "smb-ad"
    assert evidence.resolve_profile("../bad profile") == "unset"
    loose = evidence.bound_lines([f"line-{i}" for i in range(10)], limit=4)
    assert len(loose) == 4
    assert "command_list_limit" in loose[-1]


@pytest.mark.asyncio
async def test_http_provenance_redaction_and_missing_timeout(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    monkeypatch.setattr(http_sensor, "_post_ingest", fake_ingest)
    sensor = http_sensor.HTTPSensor(
        host="127.0.0.1", port=0, profile_name="web-api"
    )
    sensor.read_timeout = 0.05
    server = await asyncio.start_server(sensor.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        request = (
            "POST /login?password=query-secret HTTP/1.1\r\n"
            "Host: portal.acme.local\r\n"
            "Authorization: Bearer jwt-secret\r\n"
            "Cookie: sessionid=cookie-secret\r\n"
            "Content-Length: 27\r\n\r\n"
            "user=admin&password=body-secret"
        )
        writer.write(request.encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(8192), timeout=3)
        writer.close()
        await writer.wait_closed()
        assert data.startswith(b"HTTP/1.1 401")
        assert await _wait_for(lambda: len(payloads) >= 1)
        payload = payloads[0]
        commands = payload["commands"]
        context = _line(commands, "context[observed]")
        assert context and 'protocol="http"' in context
        assert 'profile="web-api"' in context
        assert 'peer="127.0.0.1:' in context
        request_line = _line(commands, "input[observed]", "request=")
        assert request_line and "password=***" in request_line
        assert "/login" in request_line
        headers_line = _line(commands, "input[observed]", "headers=")
        assert headers_line and "Authorization: Bearer ***" in headers_line
        assert "Cookie: ***" in headers_line
        body_line = _line(commands, "input[observed]", "body_sample=")
        assert body_line and "password=***" in body_line
        response = _line(commands, "response[simulated]")
        assert response and "status=401" in response and "executed=false" in response
        assert payload["username"] == "admin"
        assert payload["password"] == "body-secret"
        assert payload["credential_success"] is False
        assert _line(commands, "input[observed]", "login_username=") is not None
        serialized_commands = json.dumps(commands)
        for secret in ("query-secret", "jwt-secret", "cookie-secret", "body-secret"):
            assert secret not in serialized_commands

        # Idle client: no request must be declared missing, not faked as observed.
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        data = await asyncio.wait_for(reader.read(8192), timeout=3)
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()
    assert data.startswith(b"HTTP/1.1 400")
    assert await _wait_for(lambda: len(payloads) >= 2)
    idle_commands = payloads[1]["commands"]
    missing = _line(idle_commands, "input[missing]")
    assert missing and "request_timeout" in missing
    assert _line(idle_commands, "input[observed]") is None
    response = _line(idle_commands, "response[simulated]")
    assert response and "status=400" in response


@pytest.mark.asyncio
async def test_ssh_provenance_redaction_simulated_output_and_stop_restart(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    async def no_sandbox(session_id):
        return None

    async def no_destroy(session_id):
        return None

    monkeypatch.setattr(ssh_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(ssh_sensor, "_sandbox_create", no_sandbox)
    monkeypatch.setattr(ssh_sensor, "_sandbox_destroy", no_destroy)

    sensor = ssh_sensor.SSHSensor(
        host="127.0.0.1", port=0, profile_name="web-api"
    )
    task = asyncio.create_task(sensor.start())
    try:
        assert await _wait_for(lambda: bool(sensor.bound_port), timeout=5)
        assert await _wait_for(
            lambda: {e["sensor"]: e for e in telemetry.snapshot()}
            .get("ssh", {})
            .get("listener_up")
            is True
        )
        port = sensor.bound_port
        conn = await asyncssh.connect(
            "127.0.0.1",
            port,
            username="root",
            password="ssh-pass-secret",
            known_hosts=None,
            client_keys=None,
        )
        proc = await conn.create_process()
        proc.stdin.write(
            "curl -H 'Cookie: sessionid=ssh-cookie' "
            "https://alice:ghp_secret@example.com/x\n"
        )
        proc.stdin.write("exit\n")
        await proc.stdin.drain()
        await asyncio.wait_for(proc.wait(), timeout=5)
        conn.close()
        await conn.wait_closed()
        assert await _wait_for(lambda: len(payloads) >= 1, timeout=5)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    stopped = {e["sensor"]: e for e in telemetry.snapshot()}["ssh"]
    assert stopped["listener_up"] is False
    assert stopped["listener_reason"] == "stopped"
    assert not _port_open(sensor.bound_port or port)

    payload = payloads[0]
    commands = payload["commands"]
    context = _line(commands, "context[observed]")
    assert context and 'protocol="ssh"' in context
    assert 'profile="web-api"' in context
    assert 'peer="127.0.0.1:' in context
    assert _line(commands, "auth[simulated]", "accept_any=true")
    command_line = _line(commands, "input[observed]", "command=")
    assert command_line and "Cookie: ***" in command_line
    assert "https://alice:***@example.com/x" in command_line
    output_line = _line(commands, "output[simulated]")
    assert output_line and "executed=false" in output_line
    assert _line(commands, "output[broker-sandbox]") is None
    serialized = "\n".join(commands)
    for secret in ("ssh-cookie", "ghp_secret", "ssh-pass-secret"):
        assert secret not in serialized
    assert payload["username"] == "root"
    assert payload["password"] == "ssh-pass-secret"

    # Restart the same listener on a fresh ephemeral port.
    restarted = ssh_sensor.SSHSensor(
        host="127.0.0.1", port=0, profile_name="web-api"
    )
    task2 = asyncio.create_task(restarted.start())
    try:
        assert await _wait_for(lambda: bool(restarted.bound_port), timeout=5)
        assert await _wait_for(
            lambda: {e["sensor"]: e for e in telemetry.snapshot()}
            .get("ssh", {})
            .get("listener_up")
            is True
        )
        assert _port_open(restarted.bound_port)
    finally:
        task2.cancel()
        await asyncio.gather(task2, return_exceptions=True)
    assert not _port_open(restarted.bound_port or 0)


@pytest.mark.asyncio
async def test_ssh_enforces_command_limit_and_oversized_line(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    async def no_sandbox(session_id):
        return None

    async def no_destroy(session_id):
        return None

    monkeypatch.setattr(ssh_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(ssh_sensor, "_sandbox_create", no_sandbox)
    monkeypatch.setattr(ssh_sensor, "_sandbox_destroy", no_destroy)
    monkeypatch.setattr(ssh_sensor, "MAX_COMMANDS", 2)
    monkeypatch.setattr(ssh_sensor, "READ_TIMEOUT", 2.0)
    monkeypatch.setattr(ssh_sensor, "SESSION_TIMEOUT", 5.0)
    sensor = ssh_sensor.SSHSensor(host="127.0.0.1", port=0)
    task = asyncio.create_task(sensor.start())

    async def send(payload_bytes):
        conn = await asyncssh.connect(
            "127.0.0.1",
            sensor.bound_port,
            username="root",
            password="pw",
            known_hosts=None,
            client_keys=None,
        )
        proc = await conn.create_process()
        proc.stdin.write(payload_bytes)
        await proc.stdin.drain()
        await asyncio.wait_for(proc.wait(), timeout=3)
        conn.close()
        await conn.wait_closed()

    try:
        assert await _wait_for(lambda: bool(sensor.bound_port), timeout=5)
        await send("id\nid\nid\n")
        assert await _wait_for(lambda: len(payloads) >= 1, timeout=3)
        limited = payloads[0]
        assert _line(limited["commands"], "input[missing]", "max_commands_reached")
        assert sum(
            "input[observed]" in item and "command=" in item
            for item in limited["commands"]
        ) == 2

        await send("x" * 5000 + "\n")
        assert await _wait_for(lambda: len(payloads) >= 2, timeout=3)
        oversized = payloads[1]
        assert _line(oversized["commands"], "input[missing]", "command_too_long")
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_ssh_shell_read_timeout_closes_idle_session(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    async def no_sandbox(session_id):
        return None

    async def no_destroy(session_id):
        return None

    monkeypatch.setattr(ssh_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(ssh_sensor, "_sandbox_create", no_sandbox)
    monkeypatch.setattr(ssh_sensor, "_sandbox_destroy", no_destroy)
    monkeypatch.setattr(ssh_sensor, "READ_TIMEOUT", 0.15)
    monkeypatch.setattr(ssh_sensor, "SESSION_TIMEOUT", 5.0)
    sensor = ssh_sensor.SSHSensor(host="127.0.0.1", port=0)
    task = asyncio.create_task(sensor.start())
    try:
        assert await _wait_for(lambda: bool(sensor.bound_port), timeout=5)
        conn = await asyncssh.connect(
            "127.0.0.1",
            sensor.bound_port,
            username="root",
            password="pw",
            known_hosts=None,
            client_keys=None,
        )
        proc = await conn.create_process()
        await asyncio.wait_for(proc.wait(), timeout=3)
        conn.close()
        await conn.wait_closed()
        assert await _wait_for(lambda: len(payloads) >= 1, timeout=3)
        assert _line(payloads[0]["commands"], "input[missing]", "shell_timeout")
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_ssh_connection_without_auth_declares_missing(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    monkeypatch.setattr(ssh_sensor, "_post_ingest", fake_ingest)
    server = ssh_sensor.KrakenSSHServer(
        "sess-missing-1234", "203.0.113.5", 44444,
        profile_name="web-api", sensor_port=2222,
    )
    server.connection_lost(None)
    assert await _wait_for(lambda: len(payloads) >= 1)
    commands = payloads[0]["commands"]
    context = _line(commands, "context[observed]")
    assert context and 'protocol="ssh"' in context
    missing = _line(commands, "input[missing]")
    assert missing and "no_commands_or_auth_observed" in missing


@pytest.mark.asyncio
async def test_telnet_idle_timeout_and_redacted_flow(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    async def no_sandbox(session_id):
        return None

    async def no_destroy(session_id):
        return None

    monkeypatch.setattr(telnet_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(telnet_sensor, "_sandbox_create", no_sandbox)
    monkeypatch.setattr(telnet_sensor, "_sandbox_destroy", no_destroy)
    sensor = telnet_sensor.TelnetSensor(
        host="127.0.0.1", port=0, profile_name="office-appliance"
    )
    sensor.login_timeout = 0.1
    task = asyncio.create_task(sensor.start())
    try:
        assert await _wait_for(lambda: bool(sensor.bound_port), timeout=5)
        port = sensor.bound_port

        # Idle client: banner observed, username timeout declared missing.
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        banner = await asyncio.wait_for(reader.read(1024), timeout=3)
        assert b"login:" in banner
        try:
            await asyncio.wait_for(reader.read(1024), timeout=2)
        except (asyncio.TimeoutError, ConnectionResetError):
            pass
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionResetError:
            pass
        assert await _wait_for(lambda: len(payloads) >= 1, timeout=3)
        idle_commands = payloads[0]["commands"]
        idle_context = _line(idle_commands, "context[observed]")
        assert idle_context and 'protocol="telnet"' in idle_context
        missing = _line(idle_commands, "input[missing]")
        assert missing and "username_timeout" in missing
        assert _line(idle_commands, "response[simulated]", "banner=") is not None

        # Active client with a secret command and exit.
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        await asyncio.wait_for(reader.read(1024), timeout=3)
        writer.write(b"root\n")
        await writer.drain()
        await asyncio.wait_for(reader.read(1024), timeout=3)
        writer.write(b"telnet-pass-secret\n")
        await writer.drain()
        await asyncio.wait_for(reader.read(1024), timeout=3)
        writer.write(b"curl -u admin:telnet-secret http://203.0.113.9/x\n")
        await writer.drain()
        await asyncio.wait_for(reader.read(1024), timeout=3)
        writer.write(b"exit\n")
        await writer.drain()
        try:
            await asyncio.wait_for(reader.read(1024), timeout=2)
        except (asyncio.TimeoutError, ConnectionResetError):
            pass
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionResetError:
            pass
        assert await _wait_for(lambda: len(payloads) >= 2, timeout=3)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    active = next(p for p in payloads if p["username"] == "root")
    commands = active["commands"]
    context = _line(commands, "context[observed]")
    assert context and 'protocol="telnet"' in context
    assert 'profile="office-appliance"' in context
    assert _line(commands, "auth[simulated]", "accept_any=true")
    command_line = _line(commands, "input[observed]", "command=")
    assert command_line and "admin:***" in command_line
    assert _line(commands, "output[simulated]", "executed=false") is not None
    serialized = "\n".join(commands)
    for secret in ("telnet-pass-secret", "telnet-secret"):
        assert secret not in serialized
    assert active["password"] == "telnet-pass-secret"
    assert {e["sensor"]: e for e in telemetry.snapshot()}["telnet"]["listener_reason"] == "stopped"


@pytest.mark.asyncio
async def test_telnet_enforces_command_limit_and_oversized_line(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    async def no_sandbox(session_id):
        return None

    async def no_destroy(session_id):
        return None

    monkeypatch.setattr(telnet_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(telnet_sensor, "_sandbox_create", no_sandbox)
    monkeypatch.setattr(telnet_sensor, "_sandbox_destroy", no_destroy)
    sensor = telnet_sensor.TelnetSensor(host="127.0.0.1", port=0)
    sensor.max_commands = 3
    sensor.read_timeout = 0.5
    task = asyncio.create_task(sensor.start())

    async def login():
        reader, writer = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
        await asyncio.wait_for(reader.read(1024), timeout=3)
        writer.write(b"root\n")
        await writer.drain()
        await asyncio.wait_for(reader.read(1024), timeout=3)
        writer.write(b"pw\n")
        await writer.drain()
        await asyncio.wait_for(reader.read(1024), timeout=3)
        return reader, writer

    try:
        assert await _wait_for(lambda: bool(sensor.bound_port), timeout=5)

        reader, writer = await login()
        for _ in range(4):
            writer.write(b"id\n")
            await writer.drain()
        assert await _wait_for(lambda: len(payloads) >= 1, timeout=3)
        writer.close()
        await writer.wait_closed()
        limited = payloads[0]
        assert _line(limited["commands"], "input[missing]", "max_commands_reached")
        assert sum("input[observed]" in item and "command=" in item for item in limited["commands"]) == 3

        reader, writer = await login()
        writer.write(b"x" * 5000 + b"\n")
        await writer.drain()
        assert await _wait_for(lambda: len(payloads) >= 2, timeout=3)
        writer.close()
        await writer.wait_closed()
        oversized = payloads[1]
        assert _line(oversized["commands"], "input[missing]", "command_too_long")
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_telnet_shell_session_timeout_closes_idle_client(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    async def no_sandbox(session_id):
        return None

    async def no_destroy(session_id):
        return None

    monkeypatch.setattr(telnet_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(telnet_sensor, "_sandbox_create", no_sandbox)
    monkeypatch.setattr(telnet_sensor, "_sandbox_destroy", no_destroy)
    sensor = telnet_sensor.TelnetSensor(host="127.0.0.1", port=0)
    sensor.session_timeout = 0.4
    sensor.read_timeout = 5.0
    task = asyncio.create_task(sensor.start())
    try:
        assert await _wait_for(lambda: bool(sensor.bound_port), timeout=5)
        reader, writer = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
        await asyncio.wait_for(reader.read(1024), timeout=3)
        writer.write(b"root\n")
        await writer.drain()
        await asyncio.wait_for(reader.read(1024), timeout=3)
        writer.write(b"pw\n")
        await writer.drain()
        await asyncio.wait_for(reader.read(1024), timeout=3)
        assert await _wait_for(lambda: len(payloads) >= 1, timeout=3)
        assert _line(payloads[0]["commands"], "input[missing]", "shell_timeout")
        writer.close()
        await writer.wait_closed()
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_ftp_commands_responses_artifacts_and_clean_stop(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FTP_PASV_MIN_PORT", 30400)
    monkeypatch.setattr(settings, "FTP_PASV_MAX_PORT", 30410)
    events = []

    async def fake_ingest(payload):
        events.append(payload)
        return True

    monkeypatch.setattr(ftp_sensor, "_post_ingest", fake_ingest)
    sensor = ftp_sensor.FTPSensor(
        host="127.0.0.1", port=0, profile_name="office-appliance"
    )
    task = asyncio.create_task(sensor.start())
    try:
        assert await _wait_for(lambda: bool(sensor.bound_port), timeout=5)
        assert await _wait_for(
            lambda: {e["sensor"]: e for e in telemetry.snapshot()}
            .get("ftp", {})
            .get("listener_up")
            is True
        )
        port = sensor.bound_port

        def client():
            ftp = ftplib.FTP()
            ftp.connect("127.0.0.1", port, timeout=5)
            ftp.login("alice", "s3cret")
            assert "README.txt" in ftp.nlst()
            buf = io.BytesIO()
            ftp.retrbinary("RETR README.txt", buf.write)
            expected_readme = identity.current()["ftp"]["files"]["README.txt"]
            assert expected_readme.replace("\n", "\r\n").encode() == buf.getvalue()
            ftp.storbinary("STOR upload.txt", io.BytesIO(b"captured"))
            ftp.quit()

        await asyncio.to_thread(client)
        assert await _wait_for(lambda: len(events) >= 1, timeout=5)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    stopped = {e["sensor"]: e for e in telemetry.snapshot()}["ftp"]
    assert stopped["listener_up"] is False
    assert stopped["listener_reason"] == "stopped"
    assert not _port_open(sensor.bound_port or port)
    assert sensor._thread is None or not sensor._thread.is_alive()

    event = events[0]
    commands = event["commands"]
    context = _line(commands, "context[observed]")
    assert context and 'protocol="ftp"' in context
    assert 'profile="office-appliance"' in context
    assert 'mode="emulated-service"' in context
    assert 'engine="pyftpdlib"' in context
    assert _line(commands, "input[observed]", 'command="USER alice"') is not None
    assert _line(commands, "input[observed]", "PASS ***") is not None
    assert _line(commands, "response[decoy-engine]", "ftp_code=") is not None
    assert _line(commands, "output[decoy-engine]", "RETR README.txt") is not None
    artifact = _line(commands, "artifact[observed]", "STOR upload.txt")
    assert artifact and "sha256=" in artifact
    assert _line(commands, "auth[simulated]", "accept_any=true") is not None
    serialized = "\n".join(commands)
    assert "s3cret" not in serialized
    assert event["username"] == "alice"
    assert event["password"] == "s3cret"
    assert all(len(item) <= 512 for item in commands)


@pytest.mark.asyncio
async def test_ftp_queue_full_is_visible_as_drop(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FTP_PASV_MIN_PORT", 30420)
    monkeypatch.setattr(settings, "FTP_PASV_MAX_PORT", 30430)
    gate = asyncio.Event()
    started = asyncio.Event()
    ingested = []

    async def slow_ingest(payload):
        ingested.append(payload)
        if len(ingested) == 1:
            started.set()
            await gate.wait()
        return True

    monkeypatch.setattr(ftp_sensor, "_post_ingest", slow_ingest)
    sensor = ftp_sensor.FTPSensor(
        host="127.0.0.1", port=0, profile_name="office-appliance", queue_size=1
    )
    task = asyncio.create_task(sensor.start())
    try:
        assert await _wait_for(lambda: bool(sensor.bound_port), timeout=5)
        port = sensor.bound_port

        def one_client(i):
            ftp = ftplib.FTP()
            ftp.connect("127.0.0.1", port, timeout=5)
            ftp.login(f"user{i}", "pw")
            ftp.quit()

        await asyncio.to_thread(one_client, 1)
        assert await asyncio.wait_for(started.wait(), timeout=5)
        await asyncio.to_thread(one_client, 2)
        await asyncio.sleep(0.2)
        await asyncio.to_thread(one_client, 3)
        assert await _wait_for(
            lambda: {e["sensor"]: e for e in telemetry.snapshot()}
            .get("ftp", {})
            .get("events_dropped", 0)
            >= 1,
            timeout=3,
        )
        entry = {e["sensor"]: e for e in telemetry.snapshot()}["ftp"]
        assert entry["last_error"] == "queue_full"
        gate.set()
        assert await _wait_for(lambda: len(ingested) >= 2, timeout=2)
    finally:
        gate.set()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert len(ingested) == 2


@pytest.mark.asyncio
async def test_smb_raw_timeout_ntlm_provenance_and_clean_stop(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "SMB_SENSOR_ENGINE", "raw")
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    monkeypatch.setattr(smb_sensor, "_post_ingest", fake_ingest)
    sensor = smb_sensor.SMBSensor(
        host="127.0.0.1", port=0, profile_name="smb-ad"
    )
    sensor.read_timeout = 0.08
    task = asyncio.create_task(sensor.start())
    try:
        assert await _wait_for(lambda: bool(sensor.bound_port), timeout=5)
        port = sensor.bound_port

        # Negotiate then idle: session setup timeout is declared.
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"\x00" * 40)
        await writer.drain()
        first_response = await asyncio.wait_for(reader.read(4096), timeout=3)
        assert first_response
        try:
            await asyncio.wait_for(reader.read(4096), timeout=2)
        except (asyncio.TimeoutError, ConnectionResetError):
            pass
        writer.close()
        await writer.wait_closed()
        assert await _wait_for(lambda: len(payloads) >= 1, timeout=3)
        idle = payloads[0]
        commands = idle["commands"]
        context = _line(commands, "context[observed]")
        assert context and 'protocol="smb"' in context
        assert 'profile="smb-ad"' in context
        assert 'engine="raw"' in context
        assert _line(commands, "input[observed]", "SMB negotiation") is not None
        assert _line(commands, "response[simulated]", "stage=\"negotiate\"") is not None
        timeout_line = _line(commands, "input[missing]")
        assert timeout_line and "smb_session_setup_timeout" in timeout_line
        assert idle["sensor_port"] == port

        # Negotiate + NTLM type-3: credentials and provenance captured.
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"\x00" * 40)
        await writer.drain()
        await asyncio.wait_for(reader.read(4096), timeout=3)
        writer.write(_type3())
        await writer.drain()
        challenge = await asyncio.wait_for(reader.read(4096), timeout=3)
        assert challenge
        writer.close()
        await writer.wait_closed()
        assert await _wait_for(lambda: len(payloads) >= 2, timeout=3)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    assert not _port_open(sensor.bound_port or port)
    stopped = {e["sensor"]: e for e in telemetry.snapshot()}["smb"]
    assert stopped["listener_up"] is False
    assert stopped["listener_reason"] == "stopped"

    ntlm_event = payloads[1]
    commands = ntlm_event["commands"]
    assert _line(commands, "input[observed]", "ntlm_type3=true") is not None
    assert _line(commands, "auth[observed]", "ntlm_material=true") is not None
    assert ntlm_event["username"] == "alice"
    assert ntlm_event["ntlm_hash"].startswith("alice::LAB:")
    assert ntlm_event["ntlm_hash"] not in "\n".join(commands)


@pytest.mark.asyncio
async def test_smb_impacket_missing_library_fails_visible(monkeypatch):
    monkeypatch.setattr(settings, "SMB_SENSOR_ENGINE", "impacket")
    monkeypatch.setattr(smb_sensor, "SimpleSMBServer", None)
    sensor = smb_sensor.SMBSensor(
        host="127.0.0.1", port=14450, profile_name="smb-ad"
    )
    with pytest.raises(RuntimeError, match="impacket_unavailable"):
        await sensor.start()
    entry = {e["sensor"]: e for e in telemetry.snapshot()}["smb"]
    assert entry["listener_up"] is False
    assert "impacket_unavailable" in entry["listener_reason"]
    assert sensor.ready.is_set() is False


class _FakeConfig:
    def set(self, *args):
        return None


class _FakeSimpleSMBServer:
    instances = []
    fail_start = False
    stop_event = None

    def __init__(self, listenAddress, listenPort, **kwargs):
        self.host = listenAddress
        self.port = listenPort
        self.config = _FakeConfig()
        self.share = None
        self.callback = None
        self.stop_called = False
        type(self).instances.append(self)
        type(self).stop_event = threading.Event()

    def getServer(self):
        return self

    def getServerConfig(self):
        return self.config

    def processConfigFile(self):
        return None

    def addShare(self, *args, **kwargs):
        self.share = args[0]

    def setSMB2Support(self, value):
        self.smb2 = value

    def setAuthCallback(self, callback):
        self.callback = callback

    def start(self):
        if type(self).fail_start:
            raise RuntimeError("impacket bind failed")
        type(self).stop_event.wait(5)

    def stop(self):
        self.stop_called = True
        type(self).stop_event.set()


@pytest.mark.asyncio
async def test_smb_impacket_start_failure_is_reported(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "SMB_SENSOR_ENGINE", "impacket")
    monkeypatch.setattr(smb_sensor, "SimpleSMBServer", _FakeSimpleSMBServer)
    _FakeSimpleSMBServer.instances = []
    _FakeSimpleSMBServer.fail_start = True
    sensor = smb_sensor.SMBSensor(
        host="127.0.0.1", port=14451, profile_name="smb-ad"
    )
    with pytest.raises(RuntimeError, match="impacket bind failed"):
        await sensor.start()
    entry = {e["sensor"]: e for e in telemetry.snapshot()}["smb"]
    assert entry["listener_up"] is False
    assert "impacket_engine" in entry["listener_reason"]


@pytest.mark.asyncio
async def test_smb_impacket_auth_provenance_queue_drop_and_stop(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "SMB_SENSOR_ENGINE", "impacket")
    monkeypatch.setattr(settings, "SMB_SHARE_NAME", "Finance$")
    monkeypatch.setattr(smb_sensor, "SimpleSMBServer", _FakeSimpleSMBServer)
    monkeypatch.setattr(
        smb_sensor,
        "outputToJohnFormat",
        lambda challenge, user, domain, lanman, ntlm: {
            "hash_string": f"{user}::{domain}:{challenge.hex()}:{ntlm.hex()}"
        },
    )
    _FakeSimpleSMBServer.instances = []
    _FakeSimpleSMBServer.fail_start = False
    gate = asyncio.Event()
    started = asyncio.Event()
    events = []

    async def slow_ingest(payload):
        events.append(payload)
        if len(events) == 1:
            started.set()
            await gate.wait()
        return True

    monkeypatch.setattr(smb_sensor, "_post_ingest", slow_ingest)
    sensor = smb_sensor.SMBSensor(
        host="127.0.0.1", port=14452, profile_name="smb-ad", queue_size=1
    )
    task = asyncio.create_task(sensor.start())
    try:
        assert await asyncio.wait_for(sensor.ready.wait(), timeout=5)
        assert await _wait_for(
            lambda: {e["sensor"]: e for e in telemetry.snapshot()}
            .get("smb", {})
            .get("listener_up")
            is True
        )
        engine = _FakeSimpleSMBServer.instances[-1]
        assert engine.callback is not None
        conn = {
            "ClientIP": "203.0.113.9",
            "ClientPort": 4444,
            "AUTHENTICATE_MESSAGE": {
                "user_name": "alice",
                "domain_name": "LAB",
                "lanman": b"",
                "ntlm": b"A" * 32,
            },
            "CHALLENGE_MESSAGE": {"challenge": b"12345678"},
        }
        engine.callback(engine, conn, "LAB", "alice", "WORKSTATION")
        assert await asyncio.wait_for(started.wait(), timeout=3)
        engine.callback(engine, conn, "LAB", "alice", "WORKSTATION")
        await asyncio.sleep(0.1)
        engine.callback(engine, conn, "LAB", "alice", "WORKSTATION")
        assert await _wait_for(
            lambda: {e["sensor"]: e for e in telemetry.snapshot()}
            .get("smb", {})
            .get("events_dropped", 0)
            >= 1,
            timeout=3,
        )
        entry = {e["sensor"]: e for e in telemetry.snapshot()}["smb"]
        assert entry["last_error"] == "queue_full"
        gate.set()
        assert await _wait_for(lambda: len(events) >= 2, timeout=2)
    finally:
        gate.set()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    assert len(events) == 2
    stopped = {e["sensor"]: e for e in telemetry.snapshot()}["smb"]
    assert stopped["listener_up"] is False
    assert stopped["listener_reason"] == "stopped"
    assert engine.stop_called is True

    first = events[0]
    commands = first["commands"]
    context = _line(commands, "context[observed]")
    assert context and 'protocol="smb"' in context
    assert 'profile="smb-ad"' in context
    assert 'engine="impacket"' in context
    assert _line(commands, "input[observed]", "SMB2 authentication") is not None
    assert _line(commands, "auth[observed]", "ntlmv2") is not None
    assert first["username"] == "alice"
    assert first["domain"] == "LAB"
    assert first["ntlm_hash"].startswith("alice::LAB:3132333435363738:")
    assert first["ntlm_hash"] not in "\n".join(commands)


@pytest.mark.asyncio
async def test_rdp_banner_valid_invalid_idle_and_clean_stop(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    monkeypatch.setattr(rdp_sensor, "_post_ingest", fake_ingest)
    sensor = rdp_sensor.RDPSensor(
        host="127.0.0.1", port=0, profile_name="smb-ad"
    )
    sensor.read_timeout = 0.08
    sensor.hold_time = 0.0
    task = asyncio.create_task(sensor.start())
    try:
        assert await _wait_for(lambda: bool(sensor.bound_port), timeout=5)
        port = sensor.bound_port

        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(bytes.fromhex("0300000b06e00000000000"))
        await writer.drain()
        confirm = await asyncio.wait_for(reader.read(4096), timeout=3)
        writer.close()
        await writer.wait_closed()
        assert confirm.startswith(b"\x03\x00")
        assert await _wait_for(lambda: len(payloads) >= 1, timeout=3)
        valid_commands = payloads[0]["commands"]
        context = _line(valid_commands, "context[observed]")
        assert context and 'protocol="rdp"' in context
        assert 'profile="smb-ad"' in context
        assert 'mode="emulated-banner"' in context
        assert _line(valid_commands, "input[observed]", "x224_valid=true") is not None
        response = _line(valid_commands, "response[simulated]")
        assert response and "RDP negotiation (banner only; no authentication relay)" in response
        assert "banner_only=true" in response and "auth_relay=false" in response

        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"HELLO")
        await writer.drain()
        invalid_response = await asyncio.wait_for(reader.read(4096), timeout=3)
        writer.close()
        await writer.wait_closed()
        assert invalid_response == b""
        assert await _wait_for(lambda: len(payloads) >= 2, timeout=3)
        invalid_commands = payloads[1]["commands"]
        assert _line(invalid_commands, "input[observed]", "x224_valid=false") is not None
        assert _line(invalid_commands, "response[missing]", "invalid_x224_request") is not None
        assert _line(invalid_commands, "response[simulated]") is None

        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        idle_response = await asyncio.wait_for(reader.read(4096), timeout=3)
        writer.close()
        await writer.wait_closed()
        assert idle_response == b""
        assert await _wait_for(lambda: len(payloads) >= 3, timeout=3)
        idle_commands = payloads[2]["commands"]
        missing = _line(idle_commands, "input[missing]")
        assert missing and "request_timeout" in missing
        assert _line(idle_commands, "response[missing]", "no_x224_request_no_banner") is not None
        assert _line(idle_commands, "response[simulated]") is None
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    assert not _port_open(sensor.bound_port or port)
    stopped = {e["sensor"]: e for e in telemetry.snapshot()}["rdp"]
    assert stopped["listener_up"] is False
    assert stopped["listener_reason"] == "stopped"


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["http", "telnet", "rdp", "smb_raw", "ftp"])
async def test_listener_clean_stop_and_restart(protocol, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "SMB_SENSOR_ENGINE", "raw")
    monkeypatch.setattr(settings, "FTP_PASV_MIN_PORT", 30440)
    monkeypatch.setattr(settings, "FTP_PASV_MAX_PORT", 30450)

    def make():
        if protocol == "http":
            return http_sensor.HTTPSensor(host="127.0.0.1", port=0, profile_name="web-api"), "http"
        if protocol == "telnet":
            return telnet_sensor.TelnetSensor(host="127.0.0.1", port=0, profile_name="office-appliance"), "telnet"
        if protocol == "rdp":
            return rdp_sensor.RDPSensor(host="127.0.0.1", port=0, profile_name="smb-ad"), "rdp"
        if protocol == "smb_raw":
            return smb_sensor.SMBSensor(host="127.0.0.1", port=0, profile_name="smb-ad"), "smb"
        return ftp_sensor.FTPSensor(host="127.0.0.1", port=0, profile_name="office-appliance"), "ftp"

    for _round in range(2):
        sensor, name = make()
        task = asyncio.create_task(sensor.start())
        idle_writer = None
        idle_socket = None
        try:
            assert await _wait_for(lambda: bool(sensor.bound_port), timeout=5)
            assert await _wait_for(
                lambda: {e["sensor"]: e for e in telemetry.snapshot()}
                .get(name, {})
                .get("listener_up")
                is True
            )
            assert _port_open(sensor.bound_port)
            if protocol == "ftp":
                idle_socket = socket.create_connection(
                    ("127.0.0.1", sensor.bound_port), timeout=1
                )
            else:
                _reader, idle_writer = await asyncio.open_connection(
                    "127.0.0.1", sensor.bound_port
                )
            await asyncio.sleep(0.05)
            task.cancel()
            await asyncio.wait_for(
                asyncio.gather(task, return_exceptions=True), timeout=4
            )
        finally:
            task.cancel()
            if idle_writer is not None:
                idle_writer.close()
                try:
                    await idle_writer.wait_closed()
                except Exception:
                    pass
            if idle_socket is not None:
                idle_socket.close()
            await asyncio.gather(task, return_exceptions=True)
        assert not _port_open(sensor.bound_port or 0)
        stopped = {e["sensor"]: e for e in telemetry.snapshot()}[name]
        assert stopped["listener_up"] is False
        assert stopped["listener_reason"] == "stopped"


@pytest.mark.asyncio
async def test_ingested_provenance_reaches_timeline_without_secrets(
    db_session, monkeypatch
):
    sid = f"deception-{uuid.uuid4().hex[:10]}"

    async def no_alert(payload):
        return None

    monkeypatch.setattr(attack_service.telegram_service, "send_alert", no_alert)
    context = evidence.context_line(
        protocol="ssh",
        profile="web-api",
        peer_ip="203.0.113.50",
        peer_port=44444,
        sensor_port=2222,
        session_id=sid,
    )
    commands = [
        context,
        evidence.input_observed(
            protocol="ssh",
            command="curl -H 'Cookie: sessionid=cookie-secret' https://alice:ghp_secret@example.com/x",
        ),
        evidence.output_simulated("ssh", "uid=0(root) gid=0(root)"),
        evidence.input_missing("client_break", protocol="ssh"),
    ]
    payload = SensorEventIn(
        sensor_type="ssh",
        attacker_ip="203.0.113.50",
        attacker_port=44444,
        sensor_port=2222,
        session_id=sid,
        username="root",
        password="plain-password-secret",
        commands=commands,
    )
    try:
        event = await ingest_sensor_event(db_session, payload)
        timeline = await get_session_timeline(db_session, sid)
        stored = [
            item["data"]["command"]
            for item in timeline["items"]
            if item["kind"] == "command"
        ]
        assert stored[0].startswith("context[observed]")
        assert any(
            line.startswith("input[observed]") and "Cookie: ***" in line
            for line in stored
        )
        assert any(line.startswith("output[simulated]") for line in stored)
        assert any(line.startswith("input[missing]") for line in stored)
        serialized = json.dumps(timeline)
        for secret in ("cookie-secret", "ghp_secret", "plain-password-secret"):
            assert secret not in serialized
        assert timeline["provenance"]["observed"]
        assert timeline["provenance"]["inferred"]
        assert timeline["provenance"]["not_observed"]
    finally:
        events = (
            await db_session.execute(
                select(AttackEvent).where(AttackEvent.session_id == sid)
            )
        ).scalars().all()
        for event in events:
            for model in (AttackCommand, CredentialAttempt):
                await db_session.execute(
                    delete(model).where(model.event_id == event.id)
                )
            await db_session.execute(
                delete(Outbox).where(Outbox.event_id.like(f"%{sid}%"))
            )
            await db_session.execute(
                delete(AttackEvent).where(AttackEvent.id == event.id)
            )
        await db_session.commit()


@pytest.mark.asyncio
async def test_unsupported_profile_payload_is_visible_through_telemetry_api(
    client, db_session, viewer_auth_headers, monkeypatch
):
    from app.models.models import SensorTelemetry

    key = "deception-internal-key-" + "q" * 32
    monkeypatch.setattr(settings, "INTERNAL_API_KEY", key)
    node_id = f"deception-unsupported-{uuid.uuid4().hex[:6]}"
    payload = _unsupported_profile_payload(
        "no-such-profile", "unknown profile: no-such-profile"
    )
    payload["node_id"] = node_id
    try:
        res = await client.post(
            "/api/v1/sensors/telemetry",
            json=payload,
            headers={"X-Internal-API-Key": key},
        )
        assert res.status_code == 200
        listing = await client.get(
            "/api/v1/ops/sensors/telemetry", headers=viewer_auth_headers
        )
        assert listing.status_code == 200
        node = next(n for n in listing.json()["nodes"] if n["node_id"] == node_id)
        by_name = {item["sensor"]: item for item in node["sensors"]}
        assert node["profile"] == "no-such-profile"
        assert node["enabled"] == []
        assert by_name["unknown"]["status"] == "disabled"
        assert "unsupported profile: unknown profile: no-such-profile" in by_name["unknown"]["reason"]
        assert {by_name[name]["reason"] for name in (
            "ssh", "http", "ftp", "telnet", "smb", "rdp", "smtp", "mysql", "redis"
        )} == {
            "not in profile"
        }
    finally:
        await db_session.execute(
            delete(SensorTelemetry).where(SensorTelemetry.node_id == node_id)
        )
        await db_session.commit()
@pytest.mark.asyncio
async def test_http_rdweb_credentials_are_captured_and_redacted(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    monkeypatch.setattr(http_sensor, "_post_ingest", fake_ingest)
    sensor = http_sensor.HTTPSensor(host="127.0.0.1", port=0)
    server = await asyncio.start_server(sensor.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        body = b"DomainUserName=CORP%5Cerin&UserPass=rd-secret"
        head = (
            "POST /RDWeb/Pages/en-US/login.aspx?ReturnUrl=%2FRDWeb%2F HTTP/1.1\r\n"
            "Host: portal.acme.local\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        )
        writer.write(head.encode() + body)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(8192), timeout=3)
        writer.close()
        await writer.wait_closed()
        assert data.startswith(b"HTTP/1.1 200")
        assert await _wait_for(lambda: len(payloads) >= 1)
    finally:
        server.close()
        await server.wait_closed()

    payload = payloads[0]
    commands = payload["commands"]
    assert payload["username"] == "CORP\\erin"
    assert payload["password"] == "rd-secret"
    assert payload["credential_success"] is False
    body_line = _line(commands, "input[observed]", "body_sample=")
    assert body_line and "UserPass=***" in body_line
    assert "rd-secret" not in json.dumps(commands)
@pytest.mark.asyncio
async def test_http_basic_credentials_are_captured_and_header_redacted(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    monkeypatch.setattr(http_sensor, "_post_ingest", fake_ingest)
    sensor = http_sensor.HTTPSensor(host="127.0.0.1", port=0)
    server = await asyncio.start_server(sensor.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    token = base64.b64encode(b"basic-user:basic-secret").decode()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        request = (
            "GET /admin HTTP/1.1\r\n"
            "Host: portal.acme.local\r\n"
            f"Authorization: Basic {token}\r\n\r\n"
        )
        writer.write(request.encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(8192), timeout=3)
        writer.close()
        await writer.wait_closed()
        assert data.startswith(b"HTTP/1.1 200")
        assert await _wait_for(lambda: len(payloads) >= 1)
    finally:
        server.close()
        await server.wait_closed()

    payload = payloads[0]
    commands = payload["commands"]
    assert payload["username"] == "basic-user"
    assert payload["password"] == "basic-secret"
    assert payload["credential_success"] is False
    header_line = _line(commands, "input[observed]", "Authorization: Basic ***")
    assert header_line
    serialized = json.dumps(commands)
    assert token not in serialized
    assert "basic-secret" not in serialized


@pytest.mark.asyncio
async def test_http_json_credentials_are_captured_and_redacted(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        return True

    monkeypatch.setattr(http_sensor, "_post_ingest", fake_ingest)
    sensor = http_sensor.HTTPSensor(host="127.0.0.1", port=0)
    server = await asyncio.start_server(sensor.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    body = b'{"username":"json-user","password":"json-secret"}'
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        request = (
            "POST /api/v1/auth/login HTTP/1.1\r\n"
            "Host: api.acme.local\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        )
        writer.write(request.encode() + body)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(8192), timeout=3)
        writer.close()
        await writer.wait_closed()
        assert data.startswith(b"HTTP/1.1 404")
        assert await _wait_for(lambda: len(payloads) >= 1)
    finally:
        server.close()
        await server.wait_closed()

    payload = payloads[0]
    commands = payload["commands"]
    assert payload["username"] == "json-user"
    assert payload["password"] == "json-secret"
    assert payload["credential_success"] is False
    body_line = _line(commands, "input[observed]", "body_sample=")
    assert body_line and "***" in body_line
    assert "json-secret" not in json.dumps(commands)
