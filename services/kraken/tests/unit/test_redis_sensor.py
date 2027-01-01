import asyncio

import pytest

from honeypot import telemetry
from honeypot.sensors import redis_sensor
from honeypot.sensors.redis_sensor import RedisSensor


def _encode(*parts: str) -> bytes:
    out = [f"*{len(parts)}\r\n".encode()]
    for part in parts:
        data = part.encode("utf-8")
        out.append(f"${len(data)}\r\n".encode() + data + b"\r\n")
    return b"".join(out)


async def _read_resp(reader):
    line = await asyncio.wait_for(reader.readline(), timeout=5)
    assert line
    kind, body = line[:1], line[1:].strip()
    if kind == b"+":
        return body.decode()
    if kind == b"-":
        return ("error", body.decode())
    if kind == b":":
        return int(body)
    if kind == b"$":
        length = int(body)
        if length < 0:
            return None
        data = await asyncio.wait_for(reader.readexactly(length + 2), timeout=5)
        return data[:-2].decode()
    if kind == b"*":
        count = int(body)
        if count < 0:
            return None
        return [await _read_resp(reader) for _ in range(count)]
    raise AssertionError(f"unexpected RESP {line!r}")


async def _start_sensor(monkeypatch, events):
    async def fake_ingest(payload):
        events.append(payload)
        telemetry.record_ingest("redis", True, 0.001)
        return True

    monkeypatch.setattr(redis_sensor, "_post_ingest", fake_ingest)
    sensor = RedisSensor(host="127.0.0.1", port=0)
    task = asyncio.create_task(sensor.start())
    for _ in range(50):
        if sensor.bound_port:
            break
        await asyncio.sleep(0.05)
    assert sensor.bound_port
    return sensor, task


@pytest.mark.asyncio
async def test_real_redis_sensor_auth_keyspace_and_safe_disabled_commands(monkeypatch):
    telemetry.reset()
    events = []
    sensor, task = await _start_sensor(monkeypatch, events)
    secret = "R3dis-Secret!"
    new_secret = "NewSecret!"
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
        writer.write(_encode("PING"))
        await writer.drain()
        assert (await _read_resp(reader))[0] == "error"

        writer.write(_encode("AUTH", "default", secret))
        await writer.drain()
        assert await _read_resp(reader) == "OK"
        writer.write(_encode("PING"))
        await writer.drain()
        assert await _read_resp(reader) == "PONG"

        writer.write(_encode("SET", "session:token", "abc", "EX", "60"))
        await writer.drain()
        assert await _read_resp(reader) == "OK"
        writer.write(_encode("GET", "session:token"))
        await writer.drain()
        assert await _read_resp(reader) == "abc"
        writer.write(_encode("GET", "missing:key"))
        await writer.drain()
        assert await _read_resp(reader) is None

        writer.write(_encode("KEYS", "*"))
        await writer.drain()
        keys = await _read_resp(reader)
        assert "session:token" in keys and "config:version" in keys

        writer.write(_encode("SCAN", "0", "MATCH", "config:*"))
        await writer.drain()
        cursor, scan_keys = await _read_resp(reader)
        assert cursor == "0" and "config:app_name" in scan_keys

        writer.write(_encode("CONFIG", "GET", "*"))
        await writer.drain()
        config = await _read_resp(reader)
        pairs = dict(zip(config[::2], config[1::2]))
        assert pairs["dir"] == "/var/lib/redis"
        assert pairs["requirepass"] and secret not in pairs["requirepass"]

        writer.write(_encode("CONFIG", "SET", "requirepass", new_secret))
        await writer.drain()
        assert await _read_resp(reader) == "OK"

        writer.write(_encode("SLAVEOF", "evil.example", "6379"))
        await writer.drain()
        assert await _read_resp(reader) == "OK"

        writer.write(_encode("EVAL", "return 1", "0"))
        await writer.drain()
        response = await _read_resp(reader)
        assert response[0] == "error" and "unknown command" in response[1]

        writer.write(_encode("QUIT"))
        await writer.drain()
        assert await _read_resp(reader) == "OK"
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
    assert event["sensor_type"] == "redis"
    assert event["username"] == "default"
    assert event["password"] == secret
    joined = "\n".join(event["commands"])
    assert "context[observed]" in joined
    assert "auth[simulated]" in joined
    assert "command=\"PING\"" in joined
    assert "command=\"SET\"" in joined
    assert "command=\"GET\"" in joined
    assert "command=\"KEYS\"" in joined
    assert "config_set" in joined
    assert "replicaof_simulated" in joined
    assert "outbound=\"none\"" in joined
    assert "disabled_command" in joined
    assert secret not in joined
    assert new_secret not in joined
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["redis"]["connections"] >= 1
    assert snap["redis"]["listener_up"] is False


@pytest.mark.asyncio
async def test_real_redis_sensor_inline_commands_and_empty_session(monkeypatch):
    telemetry.reset()
    events = []
    sensor, task = await _start_sensor(monkeypatch, events)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
        writer.write(b"AUTH InlinePass\r\nPING\r\nQUIT\r\n")
        await writer.drain()
        assert await _read_resp(reader) == "OK"
        assert await _read_resp(reader) == "PONG"
        assert await _read_resp(reader) == "OK"
        writer.close()
        await writer.wait_closed()
        for _ in range(80):
            if len(events) >= 1:
                break
            await asyncio.sleep(0.05)

        reader2, writer2 = await asyncio.open_connection("127.0.0.1", sensor.bound_port)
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

    first = events[0]
    assert first["username"] == "default"
    assert first["password"] == "InlinePass"
    joined = "\n".join(first["commands"])
    assert "InlinePass" not in joined
    second = events[1]
    assert any("no_commands_or_auth_observed" in line for line in second["commands"])
