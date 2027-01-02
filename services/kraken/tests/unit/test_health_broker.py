"""AUD-29-01: a dead sandbox broker must never make Kraken look healthy."""
from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock

import pytest

from app.core.config import settings
from app.services.docker_manager import SandboxBrokerError, docker_manager


@pytest.mark.asyncio
async def test_list_active_raises_when_broker_is_unreachable(monkeypatch):
    monkeypatch.setattr(settings, "SANDBOX_BROKER_URL", "http://127.0.0.1:9")
    started = time.monotonic()
    with pytest.raises(SandboxBrokerError) as excinfo:
        await docker_manager.list_active(timeout=0.5)
    elapsed = time.monotonic() - started
    assert "unreachable" in str(excinfo.value) or "timed out" in str(excinfo.value)
    assert elapsed < 2.0


@pytest.mark.asyncio
async def test_list_active_timeout_is_bounded(monkeypatch):
    async def silent_handler(reader, writer):
        try:
            await reader.read(4096)
            await reader.read()  # wait for the client to close on timeout
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(silent_handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(settings, "SANDBOX_BROKER_URL", f"http://127.0.0.1:{port}")
    started = time.monotonic()
    try:
        with pytest.raises(SandboxBrokerError) as excinfo:
            await docker_manager.list_active(timeout=0.2)
        elapsed = time.monotonic() - started
        assert "timed out" in str(excinfo.value)
        assert elapsed < 1.5
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_detailed_health_reports_degraded_503_with_dead_broker(
    client, monkeypatch
):
    monkeypatch.setattr(settings, "SANDBOX_BROKER_URL", "http://127.0.0.1:9")
    started = time.monotonic()
    response = await client.get("/api/v1/health/detailed")
    elapsed = time.monotonic() - started
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    docker = body["checks"]["docker"]
    assert docker["status"] != "ok"
    assert docker["status"] == "degraded"
    assert docker["detail"]
    assert docker["timeout_s"] == 3.0
    assert "latency_ms" in docker
    assert docker["latency_ms"] < 3500
    assert "active_sandboxes" not in docker
    assert elapsed < 4.0


@pytest.mark.asyncio
async def test_detailed_health_ok_when_broker_returns_sandboxes(
    client, monkeypatch
):
    monkeypatch.setattr(
        docker_manager, "list_active", AsyncMock(return_value=[{"id": "sb-1"}])
    )
    response = await client.get("/api/v1/health/detailed")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "healthy"
    assert body["checks"]["docker"]["status"] == "ok"
    assert body["checks"]["docker"]["active_sandboxes"] == 1


@pytest.mark.asyncio
async def test_liveness_does_not_depend_on_broker(client, monkeypatch):
    monkeypatch.setattr(settings, "SANDBOX_BROKER_URL", "http://127.0.0.1:9")
    response = await client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_list_active_rejects_invalid_broker_payload(monkeypatch):
    from app.services import docker_manager as dm_module

    class FakeResponse:
        status_code = 200

        def json(self):
            return {"unexpected": "shape"}

    class FakeClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, method, path, **kwargs):
            return FakeResponse()

    monkeypatch.setattr(dm_module.httpx, "AsyncClient", FakeClient)
    with pytest.raises(SandboxBrokerError, match="invalid sandbox list"):
        await docker_manager.list_active(timeout=0.5)
