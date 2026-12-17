"""K3 — source address is the real socket peer on Linux.

This test intentionally uses a Linux-only source address (127.0.0.2) on the
loopback interface.  On Docker Desktop (Windows/macOS) published ports go
through a userland proxy and the peer becomes the bridge gateway; that
limitation is documented in services/kraken/README.md where operators read it.
"""
import asyncio
import socket
import sys

import pytest

from app.schemas.schemas import SensorEventIn
from honeypot.sensors.http_sensor import HTTPSensor


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def _wait_port(port, timeout=2.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            await asyncio.sleep(0.05)
    return False


@pytest.mark.asyncio
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux source-IP proof")
async def test_http_sensor_payload_carries_real_peer_address(monkeypatch):
    captured = []

    async def fake_post(payload):
        captured.append(payload)

    monkeypatch.setattr("honeypot.sensors.http_sensor._post_ingest", fake_post)
    port = _free_port()
    sensor = HTTPSensor(host="127.0.0.1", port=port)
    task = asyncio.create_task(sensor.start())
    try:
        assert await _wait_port(port)
        # Bind the client to a distinct loopback address so the assertion
        # cannot pass merely because the server address is 127.0.0.1.
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, local_addr=("127.0.0.2", 0)
        )
        writer.write(
            b"GET /login HTTP/1.1\r\n"
            b"Host: portal.acme.local\r\n"
            b"X-Forwarded-For: 203.0.113.9\r\n"
            b"Connection: close\r\n\r\n"
        )
        await writer.drain()
        await asyncio.wait_for(reader.read(8192), timeout=2.0)
        writer.close()
        await writer.wait_closed()

        # The readiness probe above also opens a connection from 127.0.0.1;
        # wait specifically for the payload produced by the 127.0.0.2 client.
        deadline = asyncio.get_running_loop().time() + 2.0
        payload = None
        while asyncio.get_running_loop().time() < deadline:
            payload = next(
                (p for p in captured if p.get("attacker_ip") == "127.0.0.2"), None
            )
            if payload is not None:
                break
            await asyncio.sleep(0.02)
        assert payload is not None, "HTTP sensor did not emit the 127.0.0.2 payload"
        # Real peer from the accepted socket, not X-Forwarded-For and not a
        # Docker gateway address.
        assert payload["attacker_ip"] == "127.0.0.2"
        assert payload["attacker_ip"] != "203.0.113.9"
        assert not payload["attacker_ip"].startswith("172.")
        assert payload["sensor_port"] == port
        assert SensorEventIn(**payload).attacker_ip == "127.0.0.2"
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
