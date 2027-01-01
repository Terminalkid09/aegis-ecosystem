import asyncio
import time

from httpx import AsyncClient


async def test_readiness_with_slow_ollama_stays_bounded_and_ready(client: AsyncClient, monkeypatch):
    from app.core import health as health_mod
    from app.core.config import settings

    async def hold_connection(reader, writer):
        try:
            await asyncio.sleep(10)
        finally:
            writer.close()

    server = await asyncio.start_server(hold_connection, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(settings, "OLLAMA_URL", f"http://127.0.0.1:{port}/api/generate")
    monkeypatch.setattr(health_mod.health_checker, "optional_timeout_s", 0.2)
    try:
        started = time.perf_counter()
        response = await client.get("/health/ready")
        elapsed = time.perf_counter() - started
    finally:
        server.close()
        await server.wait_closed()

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "ready"
    assert body["checks"]["ollama"]["status"] == "unhealthy"
    assert elapsed < 2.0


class TestHealth:
    async def test_liveness(self, client: AsyncClient):
        # Audit F4: liveness = solo prova di vita (niente checks/DB/rete).
        response = await client.get("/health/live")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "alive"
        assert "checks" not in data

    async def test_readiness(self, client: AsyncClient):
        response = await client.get("/health/ready")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] in ["ready", "not_ready"]
        assert "checks" in data

    async def test_startup(self, client: AsyncClient):
        response = await client.get("/health/startup")
        assert response.status_code == 200

    async def test_circuit_breakers(self, client: AsyncClient):
        response = await client.get("/health/circuit-breakers")
        assert response.status_code == 200
        data = response.json()
        assert "ollama" in data
        assert "redis" in data
        assert "postgres" in data
        for breaker in data.values():
            assert "state" in breaker
            assert "fail_count" in breaker