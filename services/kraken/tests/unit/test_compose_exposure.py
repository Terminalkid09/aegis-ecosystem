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


OBJECT_STORE_ENV = (
    "OBJECT_STORE_BACKEND=${OBJECT_STORE_BACKEND:-local}",
    "OBJECT_STORE_S3_BUCKET=${OBJECT_STORE_S3_BUCKET:-}",
    "OBJECT_STORE_S3_PREFIX=${OBJECT_STORE_S3_PREFIX:-kraken-samples}",
    "OBJECT_STORE_S3_ENDPOINT=${OBJECT_STORE_S3_ENDPOINT:-}",
    "OBJECT_STORE_S3_ACCESS_KEY=${OBJECT_STORE_S3_ACCESS_KEY:-}",
    "OBJECT_STORE_S3_SECRET_KEY=${OBJECT_STORE_S3_SECRET_KEY:-}",
    "OBJECT_STORE_S3_REGION=${OBJECT_STORE_S3_REGION:-}",
    "OBJECT_STORE_S3_USE_SSL=${OBJECT_STORE_S3_USE_SSL:-true}",
)


def test_kraken_app_mounts_design_tokens_for_container_startup():
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    app = data["services"]["kraken_app"]
    assert "DESIGN_TOKENS_PATH=/app/design-tokens.json" in app["environment"]
    assert "../../frontend/src/lib/design-tokens.json:/app/design-tokens.json:ro" in app["volumes"]


def test_backup_service_receives_object_store_env_without_literal_secrets():
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    backup_env = [str(item) for item in data["services"]["kraken_backup"]["environment"]]
    for entry in OBJECT_STORE_ENV:
        assert entry in backup_env, entry
    for entry in backup_env:
        if entry.startswith(("OBJECT_STORE_S3_SECRET_KEY=", "OBJECT_STORE_S3_ACCESS_KEY=")):
            assert entry.endswith(":-}"), entry
    # The backup service must see the same object-store mapping as the API.
    api_envs = [
        [str(item) for item in service.get("environment", [])]
        for service in data["services"].values()
        if isinstance(service.get("environment"), list)
    ]
    matching = [env for env in api_envs if all(entry in env for entry in OBJECT_STORE_ENV)]
    assert len(matching) == 2, matching
