"""Regression tests: Redis outages fail closed and never break logout."""
import pytest

from app.db import redis as redis_mod


class _FailingRedis:
    async def exists(self, key):
        raise ConnectionError("redis down")

    async def set(self, *args, **kwargs):
        raise ConnectionError("redis down")


@pytest.mark.asyncio
async def test_redis_outage_fails_closed_and_does_not_break_logout(monkeypatch):
    monkeypatch.setattr(redis_mod, "redis_client", _FailingRedis())
    assert await redis_mod.is_token_blacklisted("jti-1") is True
    # Logout must still be able to clear cookies when Redis is unreachable.
    await redis_mod.blacklist_token("jti-1", 60)


@pytest.mark.asyncio
async def test_authenticated_request_returns_401_not_500_when_redis_is_down(
    client, viewer_auth_headers, monkeypatch
):
    monkeypatch.setattr(redis_mod, "redis_client", _FailingRedis())
    response = await client.get("/api/v1/ops/summary", headers=viewer_auth_headers)
    assert response.status_code == 401, response.text
