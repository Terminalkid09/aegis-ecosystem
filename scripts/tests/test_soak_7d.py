"""Focused unit tests for the soak parser/evaluator; no Brain or Docker needed."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.soak_7d import (
    continuity_gaps,
    evaluate,
    parse_duration,
    parse_lost,
    parse_mem_bytes,
)


def test_parse_duration() -> None:
    assert parse_duration("7d") == 7 * 86400
    assert parse_duration("12h") == 12 * 3600
    assert parse_duration("5m") == 300
    for bad in ("7", "d", "0d", "-1d", "7 days"):
        try:
            parse_duration(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid duration {bad!r}")


def test_parse_memory_and_lost() -> None:
    assert parse_mem_bytes("123.5MiB / 1GiB") == int(123.5 * 1024 * 1024)
    assert parse_mem_bytes("512KiB / 1GiB") == 512 * 1024
    assert parse_mem_bytes("n/a") is None
    assert parse_lost(
        'aegis_events_lost_total{reason="consumer"} 2\n'
        "aegis_events_lost_total 3\n"
    ) == 5


def test_soak_rejects_a_sleep_gap() -> None:
    assert continuity_gaps([0.0, 300.0, 600.0], 300.0) == []
    gaps = continuity_gaps([0.0, 300.0, 39600.0], 300.0)
    assert gaps == [39300.0]
    # A suspend after the last sample must close against the finish wall time.
    assert continuity_gaps([0.0, 300.0, 600.0], 300.0, end_time=39600.0) == [39000.0]
    assert continuity_gaps([0.0, 300.0, 600.0], 300.0, end_time=900.0) == []
    good = {
        "enroll_fail": 0, "reports": 100, "accepted": 100, "heartbeat": 100,
        "errors": 0, "lost_delta": 0, "health_failures": 0,
        "rss_growth_mb": {"aegis-brain": 4.0},
        "continuity_gaps_s": gaps,
    }
    assert any("not continuous" in item for item in evaluate(good, 128))
    overrun = {
        "enroll_fail": 0, "reports": 100, "accepted": 100, "heartbeat": 100,
        "errors": 0, "lost_delta": 0, "health_failures": 0,
        "rss_growth_mb": {"aegis-brain": 4.0},
        "continuity_gaps_s": [],
        "requested_duration_s": 21600, "sample_interval_s": 300,
        "elapsed_s": 56386.7,
    }
    assert any("host suspend" in item for item in evaluate(overrun, 128))
    early = {**overrun, "elapsed_s": 100.0}
    assert any("ended early" in item for item in evaluate(early, 128))


def test_evaluate_is_fail_closed() -> None:
    good = {
        "enroll_fail": 0, "reports": 100, "accepted": 100, "heartbeat": 100,
        "errors": 0, "lost_delta": 0,
        "health_failures": 0, "rss_growth_mb": {"aegis-brain": 4.0},
    }
    assert evaluate(good, 128) == []
    bad = {**good, "lost_delta": 1}
    assert any("lost" in item for item in evaluate(bad, 128))
    idle = {**good, "reports": 0, "accepted": 0, "heartbeat": 0}
    assert any("no new telemetry" in item for item in evaluate(idle, 128))
    assert any("no heartbeat" in item for item in evaluate(idle, 128))
    leak = {**good, "rss_growth_mb": {"aegis-brain": 129.0}}
    assert any("grew" in item for item in evaluate(leak, 128))
