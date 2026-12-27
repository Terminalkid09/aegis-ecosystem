"""Unit regressions for agent last-event tracking and C5 capability bounds."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from app.services import agent_activity as aa


class _EvalRedis:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    async def eval(self, *args):
        if self.fail:
            raise ConnectionError("redis down")
        self.calls.append(args)
        return 1


@pytest.mark.parametrize("mode", ["ebpf", "fallback", "etw", "none"])
def test_sensor_mode_closed_set_is_preserved(mode):
    caps = aa.normalize_capabilities({"sensor_mode": mode, "honeytoken": "audit-4663"})
    assert caps == {"sensor_mode": mode, "honeytoken": "audit-4663"}


def test_sensor_mode_is_normalised_and_invalid_is_dropped():
    assert aa.normalize_capabilities({"sensor_mode": "ETW"})["sensor_mode"] == "etw"
    caps = aa.normalize_capabilities({"sensor_mode": "healthy", "other": 1})
    assert caps == {"other": 1}
    assert "sensor_mode" not in caps


def test_top_level_heartbeat_sensor_mode_fills_missing_capability():
    assert aa.normalize_capabilities({}, sensor_mode="ebpf") == {"sensor_mode": "ebpf"}
    assert aa.normalize_capabilities({}, sensor_mode="made-up") == {}
    assert aa.normalize_capabilities(
        {"sensor_mode": "healthy"}, sensor_mode="fallback"
    ) == {"sensor_mode": "fallback"}


def test_capabilities_are_bounded_and_type_checked():
    oversized = aa.normalize_capabilities({"blob": "x" * 20000})
    assert oversized == {"truncated": True, "note": "oversize>8192B"}
    assert aa.normalize_capabilities(["a", "b"]) == ["a", "b"]
    assert aa.normalize_capabilities("not-a-map") is None
    assert aa.normalize_capabilities(None) is None


def test_capabilities_exact_boundary_is_inclusive():
    base_len = len(json.dumps({"x": ""}).encode("utf-8"))
    exact = {"x": "a" * (8192 - base_len)}
    assert len(json.dumps(exact).encode("utf-8")) == 8192
    assert aa.normalize_capabilities(exact) == exact
    over = {"x": "a" * (8193 - base_len)}
    assert aa.normalize_capabilities(over) == {
        "truncated": True, "note": "oversize>8192B"
    }


def test_legacy_capability_map_is_preserved_without_sensor_mode():
    legacy = {
        "honeytoken": "audit-4663",
        "ebpf": True,
        "etw": False,
        "file_integrity": True,
        "network": True,
        "os": "windows",
    }
    assert aa.normalize_capabilities(legacy) == legacy
    assert aa.normalize_capabilities(legacy, sensor_mode="") == legacy
    assert aa.normalize_capabilities(legacy, sensor_mode="bogus") == legacy


def test_redis_client_uses_bounded_timeouts(monkeypatch):
    captured = {}

    class _DummyClient:
        pass

    def fake_from_url(url, **kwargs):
        captured["url"] = url
        captured["kwargs"] = kwargs
        return _DummyClient()

    monkeypatch.setattr(aa, "_client", None)
    monkeypatch.setattr(aa, "get_redis_url", lambda: "redis://example:6379/0")
    monkeypatch.setattr(aa.redis, "from_url", fake_from_url)
    client = aa._get_redis_client()
    assert isinstance(client, _DummyClient)
    assert captured["url"] == "redis://example:6379/0"
    assert captured["kwargs"] == {
        "decode_responses": True,
        "socket_connect_timeout": 2.0,
        "socket_timeout": 2.0,
    }


@pytest.mark.asyncio
async def test_record_last_event_uses_atomic_compare_and_set(monkeypatch):
    fake = _EvalRedis()
    monkeypatch.setattr(aa, "_get_redis_client", lambda: fake)
    ts = datetime(2026, 12, 27, 10, 30, tzinfo=timezone.utc)
    assert await aa.record_agent_last_event("agent-1", "PROCESS_CREATED", ts) is True
    assert len(fake.calls) == 1
    _script, numkeys, key, at, etype = fake.calls[0]
    assert numkeys == 1 and key == "aegis:agent_last_event:agent-1"
    assert at == "2026-12-27T10:30:00.000000+00:00"
    assert etype == "PROCESS_CREATED"


@pytest.mark.asyncio
async def test_record_last_event_is_best_effort_and_rejects_missing_fields(monkeypatch):
    fake = _EvalRedis(fail=True)
    monkeypatch.setattr(aa, "_get_redis_client", lambda: fake)
    ts = datetime(2026, 12, 27, 10, 30, tzinfo=timezone.utc)
    assert await aa.record_agent_last_event("agent-1", "PROCESS_CREATED", ts) is False
    assert await aa.record_agent_last_event("agent-1", "", ts) is False
    assert await aa.record_agent_last_event("agent-1", "PROCESS_CREATED", None) is False
