"""Activation status must not report available when Docker is unreachable."""
import pytest

from app.services import activation


def _payload(states):
    return {
        "available": True,
        "mode": "off",
        "services": [
            {"name": "sensors", "container": "aegis-kraken-sensors", "state": states[0]},
            {"name": "rdp", "container": "aegis-kraken-rdp", "state": states[1]},
            {"name": "broker", "container": "aegis-kraken-broker", "state": states[2]},
        ],
        "resource_cost": {"lab": {"memory_mb": 1}},
    }


@pytest.mark.asyncio
async def test_all_unknown_states_are_reported_unavailable(monkeypatch):
    async def fake_call(method, path, json=None):
        assert (method, path) == ("GET", "/status")
        return _payload(["unknown", "unknown", "unknown"])

    monkeypatch.setattr(activation, "_call", fake_call)
    status = await activation.get_activation_status()
    assert status["available"] is False
    assert status["mode"] == "unknown"
    assert status["error"] == "Activation controller cannot reach the Docker daemon."
    assert [item["state"] for item in status["services"]] == ["unknown"] * 3
    assert status["resource_cost"] == {"lab": {"memory_mb": 1}}


@pytest.mark.asyncio
async def test_known_states_are_not_rewritten(monkeypatch):
    async def fake_call(method, path, json=None):
        return _payload(["running", "stopped", "missing"])

    monkeypatch.setattr(activation, "_call", fake_call)
    status = await activation.get_activation_status()
    assert status["available"] is True
    assert status["mode"] == "off"
    assert "error" not in status


@pytest.mark.asyncio
async def test_partial_unknown_states_keep_per_service_truth(monkeypatch):
    async def fake_call(method, path, json=None):
        return _payload(["running", "unknown", "missing"])

    monkeypatch.setattr(activation, "_call", fake_call)
    status = await activation.get_activation_status()
    assert status["available"] is True
    assert [item["state"] for item in status["services"]] == ["running", "unknown", "missing"]


@pytest.mark.asyncio
async def test_unreachable_controller_stays_unavailable(monkeypatch):
    async def fake_call(method, path, json=None):
        raise activation.ActivationUnavailable("Kraken activation controller is unavailable.")

    monkeypatch.setattr(activation, "_call", fake_call)
    status = await activation.get_activation_status()
    assert status["available"] is False
    assert status["mode"] == "unknown"
    assert status["services"] == []
    assert status["error"] == "Kraken activation controller is unavailable."
