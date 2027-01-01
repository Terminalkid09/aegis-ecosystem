import asyncio
import base64

import pytest

from honeypot import identity, telemetry
from honeypot.sensors import smtp_sensor
from honeypot.sensors.smtp_sensor import SMTPSensor


def _mail_host() -> str:
    return str(identity.current()["smtp"]["hostname"])


def _domain() -> str:
    return str(identity.current()["domain"])


async def _start_sensor(monkeypatch, events):
    async def fake_ingest(payload):
        events.append(payload)
        telemetry.record_ingest("smtp", True, 0.001)
        return True

    monkeypatch.setattr(smtp_sensor, "_post_ingest", fake_ingest)
    sensor = SMTPSensor(host="127.0.0.1", port=0)
    task = asyncio.create_task(sensor.start())
    for _ in range(50):
        if sensor.bound_port:
            break
        await asyncio.sleep(0.05)
    assert sensor.bound_port
    return sensor, task


async def _read_reply(reader):
    lines = []
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout=5)
        assert line
        lines.append(line)
        if len(line) >= 4 and line[3:4] == b" ":
            return b"".join(lines)


async def _wait_events(events):
    for _ in range(80):
        if events:
            break
        await asyncio.sleep(0.05)
    assert events


@pytest.mark.asyncio
async def test_real_smtp_sensor_captures_login_envelope_and_data(monkeypatch):
    telemetry.reset()
    events = []
    sensor, task = await _start_sensor(monkeypatch, events)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
        assert f"220 {_mail_host()}".encode() in await _read_reply(reader)

        writer.write(b"EHLO scanner.local\r\n")
        await writer.drain()
        ehlo = await _read_reply(reader)
        assert b"AUTH PLAIN LOGIN" in ehlo and b"250 SMTPUTF8" in ehlo

        writer.write(b"AUTH LOGIN\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"334 ")
        writer.write(base64.b64encode(b"alice") + b"\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"334 ")
        writer.write(base64.b64encode(b"S3cret!") + b"\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"235 ")

        writer.write(b"MAIL FROM:<alice@example.test>\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"250 ")
        writer.write(f"RCPT TO:<finance@{_domain()}>\r\n".encode())
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"250 ")
        writer.write(b"DATA\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"354 ")
        writer.write(
            b"From: alice@example.test\r\n"
            + f"To: finance@{_domain()}\r\n".encode()
            + b"Subject: Invoice\r\n\r\n"
            + b"Please review the attached payment.\r\n.\r\n"
        )
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"250 ")

        writer.write(b"STARTTLS\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"454 ")
        writer.write(b"FROBNICATE x\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"502 ")
        writer.write(b"QUIT\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"221 ")
        writer.close()
        await writer.wait_closed()

        await _wait_events(events)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    event = events[0]
    assert event["sensor_type"] == "smtp"
    assert event["username"] == "alice"
    assert event["password"] == "S3cret!"
    joined = "\n".join(event["commands"])
    assert "context[observed]" in joined
    assert "auth[simulated]" in joined
    assert "response[simulated]" in joined
    assert "MAIL FROM" in joined
    assert "RCPT TO" in joined
    assert "data_complete" in joined
    assert "queued" in joined
    assert "starttls_unavailable" in joined
    assert "unknown_command" in joined
    assert "S3cret" not in joined
    assert base64.b64encode(b"S3cret!").decode() not in joined
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["smtp"]["connections"] >= 1
    assert snap["smtp"]["listener_up"] is False
    assert snap["smtp"]["listener_reason"] == "stopped"


@pytest.mark.asyncio
async def test_real_smtp_sensor_auth_plain_and_idle_close(monkeypatch):
    telemetry.reset()
    events = []
    sensor, task = await _start_sensor(monkeypatch, events)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
        assert (await _read_reply(reader)).startswith(b"220 ")
        token = base64.b64encode(b"\x00bob\x00Hunter2!").decode()
        writer.write(f"AUTH PLAIN {token}\r\n".encode())
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"235 ")
        writer.write(b"QUIT\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"221 ")
        writer.close()
        await writer.wait_closed()
        await _wait_events(events)

        second_reader, second_writer = await asyncio.open_connection(
            "127.0.0.1", sensor.bound_port
        )
        assert (await _read_reply(second_reader)).startswith(b"220 ")
        second_writer.close()
        await second_writer.wait_closed()
        for _ in range(80):
            if len(events) >= 2:
                break
            await asyncio.sleep(0.05)
        assert len(events) >= 2
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    auth_event = events[0]
    assert auth_event["username"] == "bob"
    assert auth_event["password"] == "Hunter2!"
    joined = "\n".join(auth_event["commands"])
    assert "smtp-plain" in joined
    assert "Hunter2" not in joined
    assert token not in joined
    idle_event = events[1]
    assert any("no_commands_or_auth_observed" in line for line in idle_event["commands"])


@pytest.mark.asyncio
async def test_real_smtp_sensor_data_lines_do_not_consume_command_budget(monkeypatch):
    telemetry.reset()
    events = []
    sensor, task = await _start_sensor(monkeypatch, events)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
        assert (await _read_reply(reader)).startswith(b"220 ")
        writer.write(b"MAIL FROM:<alice@example.test>\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"250 ")
        writer.write(f"RCPT TO:<finance@{_domain()}>\r\n".encode())
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"250 ")
        writer.write(b"DATA\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"354 ")
        body = b"Subject: Long message\r\n\r\n" + (b"x" * 20 + b"\r\n") * 130
        writer.write(body + b".\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"250 ")
        writer.write(b"QUIT\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"221 ")
        writer.close()
        await writer.wait_closed()
        await _wait_events(events)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    joined = "\n".join(events[0]["commands"])
    assert "data_complete" in joined
    assert "data_limit_exceeded" not in joined
    assert "queued" in joined


@pytest.mark.asyncio
async def test_real_smtp_sensor_rejects_oversize_data_and_long_line(monkeypatch):
    telemetry.reset()
    events = []
    sensor, task = await _start_sensor(monkeypatch, events)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
        assert (await _read_reply(reader)).startswith(b"220 ")
        writer.write(b"MAIL FROM:<alice@example.test>\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"250 ")
        writer.write(f"RCPT TO:<finance@{_domain()}>\r\n".encode())
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"250 ")
        writer.write(b"DATA\r\n")
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"354 ")
        writer.write((b"x" * 2000 + b"\r\n") * 17)
        await writer.drain()
        assert (await _read_reply(reader)).startswith(b"552 ")
        writer.close()
        await writer.wait_closed()
        await _wait_events(events)

        second_reader, second_writer = await asyncio.open_connection(
            "127.0.0.1", sensor.bound_port
        )
        assert (await _read_reply(second_reader)).startswith(b"220 ")
        second_writer.write(b"MAIL FROM:<alice@example.test>\r\n")
        await second_writer.drain()
        assert (await _read_reply(second_reader)).startswith(b"250 ")
        second_writer.write(f"RCPT TO:<finance@{_domain()}>\r\n".encode())
        await second_writer.drain()
        assert (await _read_reply(second_reader)).startswith(b"250 ")
        second_writer.write(b"DATA\r\n")
        await second_writer.drain()
        assert (await _read_reply(second_reader)).startswith(b"354 ")
        second_writer.write(b"y" * 3000 + b"\r\n")
        await second_writer.drain()
        assert (await _read_reply(second_reader)).startswith(b"500 ")
        second_writer.close()
        await second_writer.wait_closed()
        for _ in range(80):
            if len(events) >= 2:
                break
            await asyncio.sleep(0.05)
        assert len(events) >= 2
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    oversize = "\n".join(events[0]["commands"])
    assert "data_limit_exceeded" in oversize
    assert "552" in oversize or "data_limit" in oversize
    long_line = "\n".join(events[1]["commands"])
    assert "line_limit_exceeded" in long_line
