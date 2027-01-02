import asyncio

import pytest

from honeypot import identity, telemetry
from honeypot.sensors import mysql_sensor
from honeypot.sensors.mysql_sensor import MySQLSensor


async def _start_sensor(monkeypatch, events):
    async def fake_ingest(payload):
        events.append(payload)
        telemetry.record_ingest("mysql", True, 0.001)
        return True

    monkeypatch.setattr(mysql_sensor, "_post_ingest", fake_ingest)
    sensor = MySQLSensor(host="127.0.0.1", port=0)
    task = asyncio.create_task(sensor.start())
    for _ in range(50):
        if sensor.bound_port:
            break
        await asyncio.sleep(0.05)
    assert sensor.bound_port
    return sensor, task


async def _read_packet(reader):
    header = await asyncio.wait_for(reader.readexactly(4), timeout=5)
    length = int.from_bytes(header[:3], "little")
    payload = await asyncio.wait_for(reader.readexactly(length), timeout=5)
    return header[3], payload


async def _send_packet(writer, seq, payload):
    writer.write(len(payload).to_bytes(3, "little") + bytes([seq]) + payload)
    await writer.drain()


async def _read_result(reader):
    seq, first = await _read_packet(reader)
    assert first[:1] != b"\xff", first
    columns = first[0]
    assert 1 <= columns < 251
    for _ in range(columns):
        await _read_packet(reader)
    eof = await _read_packet(reader)
    assert eof[1][:1] == b"\xfe"
    rows = []
    while True:
        _, payload = await _read_packet(reader)
        if payload[:1] == b"\xfe" and len(payload) < 9:
            break
        rows.append(payload)
    return rows


def _handshake_response(username=b"appuser", database=b"corpdb"):
    caps = (
        mysql_sensor.CLIENT_PROTOCOL_41
        | mysql_sensor.CLIENT_SECURE_CONNECTION
        | mysql_sensor.CLIENT_PLUGIN_AUTH
        | mysql_sensor.CLIENT_CONNECT_WITH_DB
    )
    scramble = b"0123456789abcdefghij"
    payload = (
        caps.to_bytes(4, "little")
        + (16777216).to_bytes(4, "little")
        + b"\x2d"
        + b"\x00" * 23
        + username
        + b"\x00"
        + bytes([len(scramble)])
        + scramble
        + database
        + b"\x00"
        + b"mysql_native_password"
        + b"\x00"
    )
    return payload, scramble


@pytest.mark.asyncio
async def test_real_mysql_sensor_handshake_queries_and_errors(monkeypatch):
    telemetry.reset()
    events = []
    sensor, task = await _start_sensor(monkeypatch, events)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
        seq, handshake = await _read_packet(reader)
        assert seq == 0 and handshake[:1] == b"\x0a"
        estate = identity.current()
        version = estate["mysql"]["version"]
        database = estate["mysql"]["placeholder_db"]
        assert version.encode() in handshake
        assert b"mysql_native_password" in handshake

        response, scramble = _handshake_response(database=database.encode())
        await _send_packet(writer, 1, response)
        seq, ok = await _read_packet(reader)
        assert seq == 2 and ok[:1] == b"\x00"

        await _send_packet(writer, 0, b"\x03SELECT VERSION()")
        _, col = await _read_packet(reader)
        assert col == b"\x01"
        _, column = await _read_packet(reader)
        assert b"VERSION()" in column
        await _read_packet(reader)  # column EOF
        _, row = await _read_packet(reader)
        assert version.encode() in row
        await _read_packet(reader)  # row EOF

        await _send_packet(writer, 0, b"\x03SHOW DATABASES")
        rows = await _read_result(reader)
        assert len(rows) == 5
        assert any(database.encode() in row for row in rows)

        await _send_packet(writer, 0, b"\x03SELECT database()")
        rows = await _read_result(reader)
        assert len(rows) == 1 and database.encode() in rows[0]

        await _send_packet(writer, 0, b"\x03USE mysql")
        seq, ok = await _read_packet(reader)
        assert seq == 1 and ok[:1] == b"\x00"

        await _send_packet(writer, 0, b"\x03SELECT * FROM mysql.user")
        seq, err = await _read_packet(reader)
        assert seq == 1 and err[:1] == b"\xff"
        assert int.from_bytes(err[1:3], "little") == 1142

        await _send_packet(writer, 0, b"\x03SELECT password='TopSecret!' FROM users")
        seq, err = await _read_packet(reader)
        assert err[:1] == b"\xff" and int.from_bytes(err[1:3], "little") == 1146

        await _send_packet(writer, 0, b"\x02no_such_db")
        seq, err = await _read_packet(reader)
        assert err[:1] == b"\xff" and int.from_bytes(err[1:3], "little") == 1049

        await _send_packet(writer, 0, b"\x0e")
        seq, ok = await _read_packet(reader)
        assert ok[:1] == b"\x00"

        await _send_packet(writer, 0, b"\x01")
        writer.close()
        await writer.wait_closed()
        for _ in range(80):
            if events:
                break
            await asyncio.sleep(0.05)
        assert events
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    event = events[0]
    assert event["sensor_type"] == "mysql"
    assert event["username"] == "appuser"
    assert "password" not in event
    joined = "\n".join(event["commands"])
    assert "login_attempt" in joined
    assert "auth[simulated]" in joined
    assert "SELECT VERSION()" in joined
    assert "SHOW DATABASES" in joined
    assert "result_set" in joined
    assert "response=\"error\"" in joined
    assert "code=1142" in joined
    assert "COM_PING" in joined
    assert "TopSecret" not in joined
    assert scramble.decode("latin-1") not in joined
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["mysql"]["connections"] >= 1
    assert snap["mysql"]["listener_up"] is False


@pytest.mark.asyncio
async def test_real_mysql_sensor_records_missing_handshake_and_bad_packet(monkeypatch):
    telemetry.reset()
    events = []
    sensor, task = await _start_sensor(monkeypatch, events)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
        await _read_packet(reader)
        writer.close()
        await writer.wait_closed()
        for _ in range(80):
            if len(events) >= 1:
                break
            await asyncio.sleep(0.05)

        reader2, writer2 = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
        await _read_packet(reader2)
        await _send_packet(writer2, 1, b"\x00" * 4)
        seq, err = await _read_packet(reader2)
        assert err[:1] == b"\xff" and int.from_bytes(err[1:3], "little") == 1043
        writer2.close()
        await writer2.wait_closed()
        for _ in range(80):
            if len(events) >= 2:
                break
            await asyncio.sleep(0.05)
        assert len(events) >= 2
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    assert any("handshake_response_missing" in line for line in events[0]["commands"])
    assert any("truncated_handshake_response" in line for line in events[1]["commands"])
