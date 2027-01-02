"""Exposure/isolation regressions for Kraken compose files (AUD-29-02/15)."""
from pathlib import Path

import yaml

SERVICE_DIR = Path(__file__).resolve().parents[2]
COMPOSE = SERVICE_DIR / "docker-compose.yml"
ROOT = SERVICE_DIR.parents[1]
ROOT_COMPOSE = ROOT / "docker-compose.yml"
HONEYPOT_OVERLAY = ROOT / "docker-compose.kraken-honeypot.yml"


def _yaml(path: Path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _service_networks(service) -> set[str]:
    networks = service.get("networks") or []
    return set(networks.keys()) if isinstance(networks, dict) else set(networks)


def _has_docker_host(service) -> bool:
    env = service.get("environment") or {}
    if isinstance(env, dict):
        return "DOCKER_HOST" in env
    return any(str(item).startswith("DOCKER_HOST=") for item in env)


def _mounts_docker_socket(service) -> bool:
    return any("docker.sock" in str(item) for item in service.get("volumes") or [])


def test_kraken_sensors_are_internal_without_published_ports():
    data = _yaml(COMPOSE)
    sensors = data["services"]["kraken_sensors"]
    assert sensors.get("ports") in (None, [])
    assert sensors["networks"] == ["kraken_honeypot"]
    assert data["networks"]["kraken_honeypot"]["internal"] is True
    assert "kraken_honeypot" in data["services"]["kraken_app"]["networks"]


def test_kraken_sensors_drop_capabilities_and_have_limits():
    data = _yaml(COMPOSE)
    sensors = data["services"]["kraken_sensors"]
    assert sensors["cap_drop"] == ["ALL"]
    assert sensors["security_opt"] == ["no-new-privileges:true"]
    for key in ("mem_limit", "cpus", "pids_limit"):
        assert sensors.get(key), key


def test_kraken_sensors_healthcheck_probes_runner_locally():
    data = _yaml(COMPOSE)
    sensors = data["services"]["kraken_sensors"]
    test_cmd = " ".join(str(part) for part in sensors["healthcheck"]["test"])
    assert "http://127.0.0.1:8000/health" in test_cmd
    assert "kraken_app" not in test_cmd
    assert "SENSOR_HEALTH_PORT=8000" in sensors["environment"]


def test_kraken_nginx_defaults_to_loopback():
    data = _yaml(COMPOSE)
    ports = data["services"]["kraken_nginx"]["ports"]
    assert len(ports) == 2
    for mapping in ports:
        text = str(mapping)
        assert text.startswith("${KRAKEN_UI_PUBLISH_IP:-127.0.0.1}:"), text


def test_broker_uses_socket_proxy_not_direct_socket():
    data = _yaml(COMPOSE)
    broker = data["services"]["kraken_sandbox_broker"]
    assert "group_add" not in broker
    assert broker["security_opt"] == ["no-new-privileges:true"]
    assert broker["cap_drop"] == ["ALL"]
    assert "DOCKER_HOST=tcp://kraken_socket_proxy:2375" in broker["environment"]
    assert not any("docker.sock" in str(v) for v in broker.get("volumes", []))
    for key in ("mem_limit", "cpus", "pids_limit"):
        assert broker.get(key), key
    assert set(broker["networks"]) == {"kraken_internal", "kraken_docker_proxy"}
    proxy = data["services"]["kraken_socket_proxy"]
    assert proxy["cap_drop"] == ["ALL"]
    assert proxy["read_only"] is True
    assert proxy["security_opt"] == ["no-new-privileges:true"]
    assert proxy["networks"] == ["kraken_docker_proxy"]
    assert "/var/run/docker.sock:/var/run/docker.sock" in proxy["volumes"]
    assert data["networks"]["kraken_docker_proxy"]["internal"] is True


def test_root_honeypot_and_proxy_hardening():
    data = _yaml(ROOT_COMPOSE)
    services = data["services"]
    networks = data["networks"]
    assert networks["kraken_internal"]["internal"] is True
    assert networks["kraken_honeypot"]["internal"] is True
    assert networks["kraken_docker_proxy"]["internal"] is True
    for name in ("aegis-kraken-sensors", "aegis-kraken-rdp"):
        service = services[name]
        assert service["networks"] == ["kraken_honeypot"]
    rdp = services["aegis-kraken-rdp"]
    assert rdp["cap_drop"] == ["ALL"]
    assert set(rdp["cap_add"]) == {
        "CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "SETGID", "SETUID",
    }
    assert "no-new-privileges:true" in rdp["security_opt"]
    assert "kraken_honeypot" in services["aegis-kraken"]["networks"]
    for name in ("aegis-kraken-control", "aegis-kraken-broker"):
        service = services[name]
        assert not any("docker.sock" in str(v) for v in service.get("volumes", []))
        assert service["environment"]["DOCKER_HOST"] == "tcp://aegis-kraken-socket-proxy:2375"
        assert "kraken_docker_proxy" in service["networks"]
    proxy = services["aegis-kraken-socket-proxy"]
    assert proxy["cap_drop"] == ["ALL"]
    assert proxy["read_only"] is True
    assert proxy["security_opt"] == ["no-new-privileges:true"]
    assert proxy["networks"] == ["kraken_docker_proxy"]
    assert "/var/run/docker.sock:/var/run/docker.sock" in proxy["volumes"]
    for name in ("aegis-kraken-control", "aegis-kraken-broker"):
        deps = services[name]["depends_on"]
        assert "aegis-kraken-socket-proxy" in deps


def test_root_socket_proxy_network_membership_is_exclusive():
    data = _yaml(ROOT_COMPOSE)
    services = data["services"]
    members = {
        name for name, service in services.items()
        if "kraken_docker_proxy" in _service_networks(service)
    }
    assert members == {
        "aegis-kraken-socket-proxy",
        "aegis-kraken-control",
        "aegis-kraken-broker",
    }
    assert {
        name for name, service in services.items() if _mounts_docker_socket(service)
    } == {"aegis-kraken-socket-proxy"}
    assert {
        name for name, service in services.items() if _has_docker_host(service)
    } == {"aegis-kraken-control", "aegis-kraken-broker"}
    proxy = services["aegis-kraken-socket-proxy"]
    assert proxy.get("ports") in (None, [])
    assert "ports" not in proxy and "expose" not in proxy
    assert "group_add" in proxy
    for name in ("aegis-kraken", "aegis-kraken-sensors", "aegis-kraken-rdp"):
        assert "kraken_docker_proxy" not in _service_networks(services[name])
        assert not _mounts_docker_socket(services[name])
        assert not _has_docker_host(services[name])
    for name, service in services.items():
        if name != "aegis-kraken-socket-proxy":
            assert not _mounts_docker_socket(service), name
            assert "group_add" not in service, name


def test_standalone_socket_proxy_network_membership_is_exclusive():
    data = _yaml(COMPOSE)
    services = data["services"]
    assert data["networks"]["kraken_docker_proxy"]["internal"] is True
    members = {
        name for name, service in services.items()
        if "kraken_docker_proxy" in _service_networks(service)
    }
    assert members == {"kraken_socket_proxy", "kraken_sandbox_broker"}
    assert {
        name for name, service in services.items() if _mounts_docker_socket(service)
    } == {"kraken_socket_proxy"}
    assert {
        name for name, service in services.items() if _has_docker_host(service)
    } == {"kraken_sandbox_broker"}
    proxy = services["kraken_socket_proxy"]
    assert proxy.get("ports") in (None, [])
    assert "ports" not in proxy and "expose" not in proxy
    for name in ("kraken_app", "kraken_sensors", "kraken_nginx"):
        if name in services:
            assert "kraken_docker_proxy" not in _service_networks(services[name])
            assert not _mounts_docker_socket(services[name])
            assert not _has_docker_host(services[name])
    for name, service in services.items():
        if name != "kraken_socket_proxy":
            assert not _mounts_docker_socket(service), name
            assert "group_add" not in service, name


def test_honeypot_overlay_publishes_no_ports():
    overlay = _yaml(HONEYPOT_OVERLAY)
    for name in ("aegis-kraken-sensors", "aegis-kraken-rdp"):
        assert not (overlay["services"].get(name) or {}).get("ports")
    base = _yaml(ROOT_COMPOSE)
    for name in ("aegis-kraken-sensors", "aegis-kraken-rdp"):
        assert not base["services"][name].get("ports")


def test_rdp_image_drops_sudo_and_netcat():
    dockerfile = (SERVICE_DIR / "rdp" / "Dockerfile").read_text(encoding="utf-8")
    instructions = "\n".join(
        line for line in dockerfile.splitlines() if not line.lstrip().startswith("#")
    )
    assert "netcat" not in instructions
    assert "sudo" not in instructions
    assert "apt-get install -y --no-install-recommends" in instructions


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
    data = _yaml(COMPOSE)
    app = data["services"]["kraken_app"]
    assert "DESIGN_TOKENS_PATH=/app/design-tokens.json" in app["environment"]
    assert "../../frontend/src/lib/design-tokens.json:/app/design-tokens.json:ro" in app["volumes"]


def test_backup_service_receives_object_store_env_without_literal_secrets():
    data = _yaml(COMPOSE)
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


def test_backup_status_volume_is_mounted_read_only_into_api():
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    services = data["services"]
    api_env = [str(item) for item in services["kraken_app"]["environment"]]
    backup_env = [str(item) for item in services["kraken_backup"]["environment"]]
    assert "BACKUP_STATUS_FILE=${BACKUP_STATUS_FILE:-/backups/kraken_backup_status.json}" in api_env
    assert "BACKUP_RPO_SECONDS=${BACKUP_RPO_SECONDS:-86400}" in api_env
    assert "backup_data:/backups:ro" in services["kraken_app"]["volumes"]
    assert "BACKUP_STATUS_FILE=${BACKUP_STATUS_FILE:-/backups/kraken_backup_status.json}" in backup_env
    assert "BACKUP_STATUS_FILE_MODE=0640" in backup_env
    assert "BACKUP_STATUS_GROUP_GID=${AEGIS_KRAKEN_UID:-1000}" in backup_env
    assert "./secrets/backup_passphrase:/run/secrets/backup_passphrase:ro" in services["kraken_backup"]["volumes"]
    assert "backup_data" in data["volumes"]
