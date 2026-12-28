"""Contratto header di rate limit (Retry-After e X-RateLimit-*).

Il caso reale: `/api/v1/auth/me` veniva chiamato a ogni reload e la suite
frontend, tutta sullo stesso IP, esauriva il limite di 30/minuto. Il 429
veniva mostrato come sessione persa perche' privo di header e trattato dal
client come un logout. Qui si fissa il contratto lato Brain: headers su 200
e 429, `Retry-After` in secondi interi solo sul 429, corpo JSON stabile.
"""
import time

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded

from app.core.rate_limit import add_rate_limit_headers, rate_limit_exceeded_handler


def _app(limit: str = "2/minute") -> FastAPI:
    lim = Limiter(key_func=lambda: "contract-client", storage_uri="memory://")
    app = FastAPI()
    app.state.limiter = lim
    app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)

    @app.middleware("http")
    async def rate_headers(request: Request, call_next):
        response = await call_next(request)
        return add_rate_limit_headers(request, response)

    @app.get("/limited")
    @lim.limit(limit)
    async def limited(request: Request):
        return {"ok": True}

    return app


def test_headers_present_on_success_and_429():
    client = TestClient(_app())
    now = time.time()

    first = client.get("/limited")
    assert first.status_code == 200
    assert first.headers["X-RateLimit-Limit"] == "2"
    assert first.headers["X-RateLimit-Remaining"] == "1"
    assert int(first.headers["X-RateLimit-Reset"]) >= int(now)
    assert "Retry-After" not in first.headers

    second = client.get("/limited")
    assert second.status_code == 200
    assert second.headers["X-RateLimit-Remaining"] == "0"

    third = client.get("/limited")
    assert third.status_code == 429
    assert "Rate limit exceeded" in third.json()["error"]
    assert third.json()["detail"] == third.json()["error"]
    assert third.headers["X-RateLimit-Limit"] == "2"
    assert third.headers["X-RateLimit-Remaining"] == "0"
    assert int(third.headers["X-RateLimit-Reset"]) >= int(now)
    retry_after = int(third.headers["Retry-After"])
    assert 1 <= retry_after <= 60


def test_headers_are_omitted_without_a_view_rate_limit():
    app = FastAPI()

    @app.get("/plain")
    async def plain(request: Request):
        return {"ok": True}

    response = TestClient(app).get("/plain")
    assert response.status_code == 200
    assert "X-RateLimit-Limit" not in response.headers
    assert "Retry-After" not in response.headers
