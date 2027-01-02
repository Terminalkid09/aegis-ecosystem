"""Readiness latency: optional checks are parallel and bounded in time."""
import asyncio
import time

import pytest

from app.core import health as health_mod
from app.core.health import HealthCheckResult, HealthChecker, HealthStatus


async def test_optional_check_timeout_is_bounded():
    checker = HealthChecker(optional_timeout_s=0.05)
    checker._checks.clear()

    async def hanging_optional():
        await asyncio.sleep(5)
        return HealthCheckResult("ollama", HealthStatus.HEALTHY, 0, {})

    checker.register("ollama", hanging_optional)
    started = time.perf_counter()
    results = await checker.run_all()
    elapsed = time.perf_counter() - started

    result = results["ollama"]
    assert result.status == HealthStatus.UNHEALTHY
    assert "timed out" in (result.error or "")
    assert result.details["timeout_s"] == 0.05
    assert elapsed < 1.0


async def test_health_checks_run_in_parallel():
    checker = HealthChecker(optional_timeout_s=0.5)
    checker._checks.clear()
    both_started = asyncio.Event()
    seen = set()

    async def rendezvous(name):
        seen.add(name)
        if len(seen) >= 2:
            both_started.set()
        try:
            await asyncio.wait_for(both_started.wait(), timeout=0.5)
        except asyncio.TimeoutError:
            return HealthCheckResult(name, HealthStatus.DEGRADED, 0, {}, "sequential")
        return HealthCheckResult(name, HealthStatus.HEALTHY, 0, {})

    checker.register("alpha", lambda: rendezvous("alpha"))
    checker.register("beta", lambda: rendezvous("beta"))
    results = await checker.run_all()

    assert results["alpha"].status == HealthStatus.HEALTHY
    assert results["beta"].status == HealthStatus.HEALTHY


async def test_optional_timeout_keeps_readiness_ready(monkeypatch):
    checker = HealthChecker(optional_timeout_s=0.05)
    checker._checks.clear()

    async def core_ok():
        return HealthCheckResult("database", HealthStatus.HEALTHY, 0, {})

    async def hanging_optional():
        await asyncio.sleep(5)

    checker.register("database", core_ok)
    checker.register("ollama", hanging_optional)
    monkeypatch.setattr(health_mod, "health_checker", checker)

    body = await health_mod.readiness_check()
    assert body["status"] == "ready"
    assert body["checks"]["ollama"]["status"] == "unhealthy"
    assert body["checks"]["database"]["status"] == "healthy"


@pytest.mark.asyncio
async def test_optional_offline_does_not_make_core_unready():
    checker = HealthChecker()
    results = {
        "database": HealthCheckResult("database", HealthStatus.HEALTHY, 0, {}),
        "redis": HealthCheckResult("redis", HealthStatus.HEALTHY, 0, {}),
        "ollama": HealthCheckResult("ollama", HealthStatus.UNHEALTHY, 0, {}, "offline"),
    }
    assert checker.get_overall_status(results) == HealthStatus.DEGRADED
