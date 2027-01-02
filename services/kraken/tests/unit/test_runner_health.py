import asyncio
from types import SimpleNamespace

import pytest

from honeypot import telemetry
from honeypot.runner import _health_handler, _supervise_listener


class _Reader:
    def __init__(self, data: bytes = b"GET /health HTTP/1.1\r\n\r\n"):
        self.data = data

    async def read(self, _size: int) -> bytes:
        return self.data


class _Writer:
    def __init__(self):
        self.data = b""
        self.closed = False

    def write(self, data: bytes) -> None:
        self.data += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


@pytest.mark.asyncio
async def test_health_handler_returns_200_and_closes():
    writer = _Writer()

    await _health_handler(_Reader(), writer)

    assert b"HTTP/1.1 200 OK" in writer.data
    assert writer.closed is True


@pytest.mark.asyncio
async def test_health_handler_ignores_empty_probe():
    writer = _Writer()

    await _health_handler(_Reader(b""), writer)

    assert b"200 OK" in writer.data
    assert writer.closed is True


@pytest.mark.asyncio
async def test_supervise_listener_restarts_after_failure(monkeypatch):
    attempts = []

    class _FlakySensor:
        profile_name = None

        async def start(self):
            attempts.append(self.profile_name)
            if len(attempts) == 1:
                raise OSError("temporary bind failure")
            telemetry.listener_started("http")
            await asyncio.sleep(0.02)

    profile = SimpleNamespace(name="web-api", services={"http": object()})
    monkeypatch.setattr(
        "honeypot.runner.build_sensor",
        lambda profile, name, host: _FlakySensor(),
    )
    stop_event = asyncio.Event()
    task = asyncio.create_task(
        _supervise_listener(
            "http",
            profile,
            "127.0.0.1",
            stop_event=stop_event,
            restart_delay=0.01,
            max_restart_delay=0.02,
        )
    )
    deadline = asyncio.get_running_loop().time() + 1.0
    while len(attempts) < 2 and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.01)
    assert attempts[:2] == ["web-api", "web-api"]
    stop_event.set()
    await asyncio.wait_for(task, timeout=1.0)
