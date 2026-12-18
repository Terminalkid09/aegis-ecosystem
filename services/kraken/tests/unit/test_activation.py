"""Unit tests for the internal Kraken activation controller."""
from __future__ import annotations

import docker.errors
import pytest
from fastapi.testclient import TestClient

from activation import main as activation


class FakeContainer:
    def __init__(self, status="stopped", memory=0, nano_cpus=0):
        self.status = status
        self.attrs = {"HostConfig": {"Memory": memory, "NanoCpus": nano_cpus}}
        self.started = 0
        self.stopped = 0

    def start(self):
        self.started += 1
        self.status = "running"

    def stop(self, timeout=10):
        self.stopped += 1
        self.status = "stopped"


class FakeContainers:
    def __init__(self, containers):
        self._containers = containers

    def get(self, name):
        c = self._containers.get(name)
        if c is None:
            raise docker.errors.NotFound("missing")
        return c


class FakeClient:
    def __init__(self, containers):
        self.containers = FakeContainers(containers)


@pytest.fixture
def client(monkeypatch):
    containers = {
        "aegis-kraken-sensors": FakeContainer("running", 512 * 1024 * 1024, 500_000_000),
        "aegis-kraken-rdp": FakeContainer("running", 1024 * 1024 * 1024, 1_000_000_000),
        "aegis-kraken-broker": FakeContainer("running", 512 * 1024 * 1024, 500_000_000),
    }
    fake = FakeClient(containers)
    monkeypatch.setattr(activation, "INTERNAL_API_KEY", "test-internal-key")
    monkeypatch.setattr(activation, "get_client", lambda: fake)
    return TestClient(activation.app), containers


def test_health_does_not_require_auth(client):
    http, _ = client
    res = http.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}


def test_status_and_activate_require_internal_key(client):
    http, _ = client
    assert http.get("/status").status_code == 401
    assert http.get("/status", headers={"X-Internal-API-Key": "wrong"}).status_code == 401
    assert http.post("/activate", json={"mode": "off"}).status_code == 401


def test_status_reports_lab_mode_and_resource_cost(client):
    http, _ = client
    res = http.get("/status", headers={"X-Internal-API-Key": "test-internal-key"})
    assert res.status_code == 200
    body = res.json()
    assert body["mode"] == "lab"
    assert body["available"] is True
    assert body["resource_cost"]["sensors"] == {
        "memory_mb": 1536,
        "cpus": 1.5,
        "components": ["sensors", "rdp"],
    }
    assert body["resource_cost"]["lab"]["memory_mb"] == 2048
    assert body["resource_cost"]["lab"]["cpus"] == 2.0
    assert body["resource_cost"]["lab"]["max_sandboxes"] == 20


def test_stop_disables_sensors_rdp_and_broker(client):
    http, containers = client
    res = http.post(
        "/activate",
        json={"mode": "off"},
        headers={"X-Internal-API-Key": "test-internal-key"},
    )
    assert res.status_code == 200
    assert res.json()["mode"] == "off"
    assert containers["aegis-kraken-sensors"].status == "stopped"
    assert containers["aegis-kraken-rdp"].status == "stopped"
    assert containers["aegis-kraken-broker"].status == "stopped"
    assert containers["aegis-kraken-sensors"].stopped == 1
    assert containers["aegis-kraken-broker"].stopped == 1


def test_start_sensors_starts_only_sensors_and_rdp(client):
    http, containers = client
    http.post(
        "/activate",
        json={"mode": "off"},
        headers={"X-Internal-API-Key": "test-internal-key"},
    )
    res = http.post(
        "/activate",
        json={"mode": "sensors"},
        headers={"X-Internal-API-Key": "test-internal-key"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["mode"] == "sensors"
    assert containers["aegis-kraken-sensors"].status == "running"
    assert containers["aegis-kraken-rdp"].status == "running"
    assert containers["aegis-kraken-broker"].status == "stopped"


def test_start_lab_starts_sensors_and_broker(client):
    http, containers = client
    http.post(
        "/activate",
        json={"mode": "off"},
        headers={"X-Internal-API-Key": "test-internal-key"},
    )
    res = http.post(
        "/activate",
        json={"mode": "lab"},
        headers={"X-Internal-API-Key": "test-internal-key"},
    )
    assert res.status_code == 200
    assert res.json()["mode"] == "lab"
    assert containers["aegis-kraken-broker"].status == "running"
    assert containers["aegis-kraken-sensors"].status == "running"


def test_start_rejects_missing_containers(monkeypatch):
    containers = {
        "aegis-kraken-sensors": FakeContainer("stopped"),
        "aegis-kraken-rdp": FakeContainer("stopped"),
    }
    fake = FakeClient(containers)
    monkeypatch.setattr(activation, "INTERNAL_API_KEY", "test-internal-key")
    monkeypatch.setattr(activation, "get_client", lambda: fake)
    http = TestClient(activation.app)
    res = http.post(
        "/activate",
        json={"mode": "lab"},
        headers={"X-Internal-API-Key": "test-internal-key"},
    )
    assert res.status_code == 409
    assert "broker" in res.json()["detail"]


def test_invalid_mode_is_rejected(client):
    http, _ = client
    res = http.post(
        "/activate",
        json={"mode": "everything"},
        headers={"X-Internal-API-Key": "test-internal-key"},
    )
    assert res.status_code == 422
