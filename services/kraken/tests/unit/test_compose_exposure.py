"""Exposure hardening regressions for the standalone Kraken dev compose."""
from pathlib import Path

import yaml

COMPOSE = Path(__file__).resolve().parents[2] / "docker-compose.yml"


def test_kraken_sensors_default_to_loopback():
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    ports = data["services"]["kraken_sensors"]["ports"]
    assert ports
    for mapping in ports:
        text = str(mapping)
        assert text.startswith("${KRAKEN_SENSOR_PUBLISH_IP:-127.0.0.1}:"), text


def test_kraken_nginx_defaults_to_loopback():
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    ports = data["services"]["kraken_nginx"]["ports"]
    assert len(ports) == 2
    for mapping in ports:
        text = str(mapping)
        assert text.startswith("${KRAKEN_UI_PUBLISH_IP:-127.0.0.1}:"), text


def test_broker_has_socket_group_and_hardening():
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    broker = data["services"]["kraken_sandbox_broker"]
    assert broker["group_add"] == ["${DOCKER_GID:-0}"]
    assert broker["security_opt"] == ["no-new-privileges:true"]
    assert broker["cap_drop"] == ["ALL"]
    for key in ("mem_limit", "cpus", "pids_limit"):
        assert broker.get(key), key
