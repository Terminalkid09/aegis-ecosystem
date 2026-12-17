import random
import re

from prometheus_client import generate_latest

from app.core import metrics


def _country_labels():
    text = generate_latest(metrics.registry).decode("utf-8")
    return set(
        re.findall(
            r'kraken_attacks_total\{[^}]*country="([^"]*)"',
            text,
        )
    )


def test_country_label_is_a_closed_set_with_unknown_fallback():
    rng = random.Random(20261216)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-0123456789_"
    for _ in range(300):
        random_value = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
        metrics.record_attack(sensor_type="ssh", country=random_value, is_known_threat=False)
    for valid in ("us", "DE", " jp ", "BR"):
        metrics.record_attack(sensor_type="http", country=valid, is_known_threat=False)
    metrics.record_attack(sensor_type="ssh", country="ZZZ", is_known_threat=False)
    metrics.record_attack(sensor_type="ssh", country="Private Network", is_known_threat=False)

    assert metrics.normalize_country("us") == "US"
    assert metrics.normalize_country("DE") == "DE"
    assert metrics.normalize_country("ZZZ") == "unknown"
    assert metrics.normalize_country("") == "unknown"
    assert metrics.normalize_country(None) == "unknown"
    allowed = metrics.ALLOWED_COUNTRIES | {metrics.UNKNOWN_LABEL}
    observed = _country_labels()
    assert observed, "expected metric series to be exported"
    # Fails loudly if any value escapes the closed set.
    assert observed <= allowed, sorted(observed - allowed)
    assert len(observed) <= len(metrics.ALLOWED_COUNTRIES) + 1
    assert "unknown" in observed


def test_sensor_type_label_is_bounded_by_closed_set():
    rng = random.Random(42)
    for index in range(200):
        metrics.record_attack(
            sensor_type=f"random-sensor-{rng.randint(0, 10**9)}-{index}",
            country="US",
            is_known_threat=False,
        )
    metrics.record_attack("SSH", "US", is_known_threat=False)
    assert metrics.normalize_sensor_type("SSH") == "ssh"
    assert metrics.normalize_sensor_type("evil") == "unknown"
    assert metrics.normalize_sensor_type("http") == "http"
    text = generate_latest(metrics.registry).decode("utf-8")
    sensor_values = set(
        re.findall(r'kraken_attacks_total\{[^}]*sensor_type="([^"]*)"', text)
    )
    assert sensor_values <= metrics.ALLOWED_SENSOR_TYPES | {metrics.UNKNOWN_LABEL}


def test_malware_metric_has_no_sha256_label_and_no_hash_values():
    before = sum(
        sample.value
        for metric in metrics.malware_captured_total.collect()
        for sample in metric.samples
        if sample.name == "kraken_malware_captured_total"
    )
    rng = random.Random(7)
    hashes = ["".join(rng.choice("0123456789abcdef") for _ in range(64)) for _ in range(50)]
    for digest in hashes:
        metrics.record_malware_captured(digest)
    after = sum(
        sample.value
        for metric in metrics.malware_captured_total.collect()
        for sample in metric.samples
        if sample.name == "kraken_malware_captured_total"
    )
    assert after - before == len(hashes)
    for metric in metrics.malware_captured_total.collect():
        for sample in metric.samples:
            if sample.name == "kraken_malware_captured_total":
                assert sample.labels == {}
    exposition = generate_latest(metrics.registry).decode("utf-8")
    assert "sha256" not in exposition
    assert all(digest not in exposition for digest in hashes)
