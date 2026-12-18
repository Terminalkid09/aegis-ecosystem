"""SK-01 regression: the dev compose must not publish decoy ports on all interfaces."""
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
