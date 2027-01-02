"""C6 scenario file validation and runner for Kraken labs.

``scenario_version: 1`` is a closed schema.  The runner starts exactly the
sensors declared in the scenario (and only if the profile also declares them),
waits ``duration_s``, compares observed event counts with ``expect[]`` and
returns a non-zero exit code on any miss.  There is no scripting layer.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping

import yaml

from app.core.config import settings
from app.services.profiles import (
    PROFILE_NAME_RE,
    SERVICE_NAMES,
    Profile,
    ProfileError,
    apply_profile_settings,
    load_profile,
)

SCENARIO_VERSION = 1
DURATION_MIN_S = 1
DURATION_MAX_S = 300
EXPECT_MIN_COUNT_MAX = 1_000_000
EXPECT_KEYS = ("kind", "min_count")
FAULT_KEYS = ("sensor", "kind", "at_s")
FAULT_KINDS = ("stop",)


class ScenarioError(ValueError):
    """Invalid scenario file."""


@dataclass(frozen=True)
class Expectation:
    kind: str
    min_count: int


@dataclass(frozen=True)
class Fault:
    sensor: str
    kind: str
    at_s: float


@dataclass(frozen=True)
class Scenario:
    name: str
    scenario_version: int
    profile: str
    duration_s: int
    sensors: tuple[str, ...]
    faults: tuple[Fault, ...]
    expect: tuple[Expectation, ...]


@dataclass
class ScenarioResult:
    scenario: Scenario
    expected: dict[str, int]
    observed: dict[str, int]
    missing: dict[str, dict[str, int]]
    errors: dict[str, str] = field(default_factory=dict)
    exit_code: int = 0


def _closed_keys(
    mapping: Any,
    *,
    where: str,
    required: tuple[str, ...],
    optional: tuple[str, ...] = (),
) -> None:
    if not isinstance(mapping, Mapping):
        raise ScenarioError(f"{where}: expected a mapping")
    allowed = set(required) | set(optional)
    unknown = set(mapping) - allowed
    if unknown:
        raise ScenarioError(f"{where}: unknown key(s): {', '.join(sorted(unknown))}")
    missing = set(required) - set(mapping)
    if missing:
        raise ScenarioError(f"{where}: missing key(s): {', '.join(sorted(missing))}")


def _require_int(
    value: Any, *, where: str, minimum: int, maximum: int
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ScenarioError(f"{where}: expected an integer")
    if not minimum <= value <= maximum:
        raise ScenarioError(f"{where}: must be between {minimum} and {maximum}")
    return value


def validate_scenario_data(
    data: Any,
    *,
    profile_dir: Path | None = None,
    where: str = "scenario",
) -> Scenario:
    _closed_keys(
        data,
        where=where,
        required=(
            "name",
            "scenario_version",
            "profile",
            "duration_s",
            "sensors",
            "faults",
            "expect",
        ),
    )
    assert isinstance(data, Mapping)
    name = data["name"]
    if not isinstance(name, str) or not name.strip() or len(name) > 64:
        raise ScenarioError(f"{where}.name: expected a non-empty string (<=64)")

    version = data["scenario_version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != SCENARIO_VERSION:
        raise ScenarioError(
            f"{where}.scenario_version: only {SCENARIO_VERSION} is supported"
        )

    profile_name = data["profile"]
    if not isinstance(profile_name, str) or not PROFILE_NAME_RE.fullmatch(profile_name):
        raise ScenarioError(f"{where}.profile: invalid profile name")
    try:
        profile: Profile = load_profile(profile_name, profile_dir=profile_dir)
    except ProfileError as exc:
        raise ScenarioError(f"{where}.profile: {exc}") from exc

    duration_s = _require_int(
        data["duration_s"],
        where=f"{where}.duration_s",
        minimum=DURATION_MIN_S,
        maximum=DURATION_MAX_S,
    )

    raw_sensors = data["sensors"]
    if not isinstance(raw_sensors, list) or not raw_sensors:
        raise ScenarioError(f"{where}.sensors: expected a non-empty list")
    sensors: list[str] = []
    for index, item in enumerate(raw_sensors):
        item_where = f"{where}.sensors[{index}]"
        if not isinstance(item, str) or item not in SERVICE_NAMES:
            raise ScenarioError(
                f"{item_where}: must be one of {', '.join(SERVICE_NAMES)}"
            )
        if item not in profile.services:
            raise ScenarioError(
                f"{item_where}: service {item!r} is not declared by profile {profile_name!r}"
            )
        if item in sensors:
            raise ScenarioError(f"{item_where}: duplicate sensor {item!r}")
        sensors.append(item)

    raw_faults = data["faults"]
    if not isinstance(raw_faults, list):
        raise ScenarioError(f"{where}.faults: expected a list")
    faults: list[Fault] = []
    for index, entry in enumerate(raw_faults):
        item_where = f"{where}.faults[{index}]"
        _closed_keys(entry, where=item_where, required=FAULT_KEYS)
        assert isinstance(entry, Mapping)
        sensor = entry["sensor"]
        if not isinstance(sensor, str) or sensor not in sensors:
            raise ScenarioError(
                f"{item_where}.sensor: must be one of the scenario sensors {sensors}"
            )
        kind = entry["kind"]
        if kind not in FAULT_KINDS:
            raise ScenarioError(
                f"{item_where}.kind: must be one of {', '.join(FAULT_KINDS)}"
            )
        at_s = entry["at_s"]
        if isinstance(at_s, bool) or not isinstance(at_s, (int, float)):
            raise ScenarioError(f"{item_where}.at_s: expected a number")
        if not 0 <= float(at_s) < duration_s:
            raise ScenarioError(
                f"{item_where}.at_s: must be >= 0 and < duration_s ({duration_s})"
            )
        faults.append(Fault(sensor=sensor, kind=str(kind), at_s=float(at_s)))

    raw_expect = data["expect"]
    if not isinstance(raw_expect, list) or not raw_expect:
        raise ScenarioError(
            f"{where}.expect: at least one assertion is required "
            "(a scenario without an assertion is a demo, not a lab)"
        )
    expect: list[Expectation] = []
    seen_kinds: set[str] = set()
    for index, entry in enumerate(raw_expect):
        item_where = f"{where}.expect[{index}]"
        _closed_keys(entry, where=item_where, required=EXPECT_KEYS)
        assert isinstance(entry, Mapping)
        kind = entry["kind"]
        if not isinstance(kind, str) or kind not in SERVICE_NAMES:
            raise ScenarioError(
                f"{item_where}.kind: must be one of {', '.join(SERVICE_NAMES)}"
            )
        if kind not in sensors:
            raise ScenarioError(
                f"{item_where}.kind: {kind!r} is not declared in scenario sensors"
            )
        if kind in seen_kinds:
            raise ScenarioError(f"{item_where}.kind: duplicate assertion for {kind!r}")
        seen_kinds.add(kind)
        min_count = _require_int(
            entry["min_count"],
            where=f"{item_where}.min_count",
            minimum=0,
            maximum=EXPECT_MIN_COUNT_MAX,
        )
        expect.append(Expectation(kind=kind, min_count=min_count))

    return Scenario(
        name=name,
        scenario_version=version,
        profile=profile_name,
        duration_s=duration_s,
        sensors=tuple(sensors),
        faults=tuple(faults),
        expect=tuple(expect),
    )


def load_scenario(path: str | Path, *, profile_dir: Path | None = None) -> Scenario:
    scenario_path = Path(path)
    try:
        data = yaml.safe_load(scenario_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ScenarioError(f"{scenario_path}: cannot load scenario: {exc}") from exc
    return validate_scenario_data(
        data, profile_dir=profile_dir, where=f"scenario {scenario_path.name}"
    )


def _sensor_classes() -> dict[str, type]:
    # Imported lazily so profile/schema validation does not require every
    # protocol library in a tooling-only process.
    from honeypot.sensors.ftp_sensor import FTPSensor
    from honeypot.sensors.http_sensor import HTTPSensor
    from honeypot.sensors.rdp_sensor import RDPSensor
    from honeypot.sensors.smb_sensor import SMBSensor
    from honeypot.sensors.mysql_sensor import MySQLSensor
    from honeypot.sensors.redis_sensor import RedisSensor
    from honeypot.sensors.smtp_sensor import SMTPSensor
    from honeypot.sensors.ssh_sensor import SSHSensor
    from honeypot.sensors.telnet_sensor import TelnetSensor

    return {
        "ssh": SSHSensor,
        "http": HTTPSensor,
        "ftp": FTPSensor,
        "telnet": TelnetSensor,
        "smb": SMBSensor,
        "rdp": RDPSensor,
        "smtp": SMTPSensor,
        "mysql": MySQLSensor,
        "redis": RedisSensor,
    }


def build_sensor(profile: Profile, sensor_name: str, *, host: str = "0.0.0.0"):
    """Create the sensor declared by the profile; refuse undeclared services."""
    if sensor_name not in SERVICE_NAMES:
        raise ProfileError(f"unknown service: {sensor_name}")
    if sensor_name not in profile.services:
        raise ProfileError(
            f"service '{sensor_name}' is not declared by profile '{profile.name}'"
        )
    service = profile.services[sensor_name]
    sensor_cls = _sensor_classes()[sensor_name]
    return sensor_cls(host=host, port=service.port)


async def _count_events_from_db(started_at: datetime) -> dict[str, int]:
    from sqlalchemy import func, select

    from app.db.session import AsyncSessionLocal
    from app.models.models import AttackEvent

    async with AsyncSessionLocal() as db:
        rows = (
            await db.execute(
                select(AttackEvent.sensor_type, func.count(AttackEvent.id))
                .where(AttackEvent.timestamp_start >= started_at)
                .group_by(AttackEvent.sensor_type)
            )
        ).all()
    return {str(kind): int(count) for kind, count in rows if kind}


async def run_scenario(
    path: str | Path,
    *,
    profile_dir: Path | None = None,
    bind_host: str | None = None,
    observed_counts: Callable[[], Awaitable[Mapping[str, int]]] | None = None,
) -> ScenarioResult:
    """Run a scenario file and compare observed counts with its expectations."""
    scenario = load_scenario(path, profile_dir=profile_dir)
    profile = load_profile(scenario.profile, profile_dir=profile_dir)
    apply_profile_settings(profile)
    host = bind_host or settings.SENSOR_BIND_HOST
    sensors = {
        name: build_sensor(profile, name, host=host) for name in scenario.sensors
    }
    tasks = {
        name: asyncio.create_task(sensor.start(), name=f"scenario-{name}")
        for name, sensor in sensors.items()
    }
    started_at = datetime.now(timezone.utc)
    start_mono = time.monotonic()
    faults = sorted(scenario.faults, key=lambda item: item.at_s)
    fault_index = 0
    errors: dict[str, str] = {}
    try:
        while True:
            elapsed = time.monotonic() - start_mono
            if elapsed >= scenario.duration_s:
                break
            while fault_index < len(faults) and faults[fault_index].at_s <= elapsed:
                fault = faults[fault_index]
                tasks[fault.sensor].cancel()
                fault_index += 1
            for name, task in tasks.items():
                if task.done() and not task.cancelled():
                    exc = task.exception()
                    if exc is not None:
                        errors[name] = f"{type(exc).__name__}: {exc}"
            remaining = scenario.duration_s - (time.monotonic() - start_mono)
            if remaining <= 0:
                break
            delay = remaining
            if fault_index < len(faults):
                until_fault = faults[fault_index].at_s - (
                    time.monotonic() - start_mono
                )
                delay = min(delay, max(0.001, until_fault))
            await asyncio.sleep(delay)
    finally:
        for task in tasks.values():
            if not task.done():
                task.cancel()
        results = await asyncio.gather(*tasks.values(), return_exceptions=True)
        for name, result in zip(tasks, results):
            if isinstance(result, BaseException) and not isinstance(
                result, asyncio.CancelledError
            ):
                errors[name] = f"{type(result).__name__}: {result}"

    if observed_counts is None:
        counts = await _count_events_from_db(started_at)
    else:
        counts = await observed_counts()

    expected = {item.kind: item.min_count for item in scenario.expect}
    kinds = sorted(set(expected) | set(counts))
    observed = {kind: int(counts.get(kind, 0)) for kind in kinds}
    missing = {
        kind: {"expected": minimum, "observed": observed.get(kind, 0)}
        for kind, minimum in expected.items()
        if observed.get(kind, 0) < minimum
    }
    exit_code = 0 if not missing and not errors else 1
    return ScenarioResult(
        scenario=scenario,
        expected=expected,
        observed=observed,
        missing=missing,
        errors=errors,
        exit_code=exit_code,
    )


def format_result(result: ScenarioResult) -> str:
    lines = [
        f"Scenario {result.scenario.name} "
        f"({'PASS' if result.exit_code == 0 else 'FAIL'})"
    ]
    for kind in sorted(set(result.expected) | set(result.observed)):
        expected = result.expected.get(kind, 0)
        observed = result.observed.get(kind, 0)
        mark = "ok" if observed >= expected else "MISS"
        lines.append(f"  {kind}: expected>={expected} observed={observed} {mark}")
    for kind, values in sorted(result.missing.items()):
        lines.append(
            f"  diff {kind}: expected {values['expected']} observed {values['observed']}"
        )
    for sensor, error in sorted(result.errors.items()):
        lines.append(f"  sensor error {sensor}: {error}")
    return "\n".join(lines)


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a Kraken scenario file (C6 v1)")
    parser.add_argument("scenario", help="path to scenario YAML")
    parser.add_argument("--profiles-dir", default=None)
    parser.add_argument("--bind-host", default=None)
    args = parser.parse_args(argv)
    profile_dir = Path(args.profiles_dir) if args.profiles_dir else None
    try:
        result = asyncio.run(
            run_scenario(
                args.scenario,
                profile_dir=profile_dir,
                bind_host=args.bind_host,
            )
        )
    except ScenarioError as exc:
        print(f"scenario error: {exc}", file=sys.stderr)
        return 2
    print(format_result(result))
    return result.exit_code


if __name__ == "__main__":
    sys.exit(_cli())
