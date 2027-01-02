import asyncio
import socket

import pytest
import yaml
from sqlalchemy import func, select

from app.core.config import settings
from app.models.models import AttackEvent
from app.services import scenario as scenario_mod
from app.services.profiles import PROFILES_DIR, ProfileError, load_profile
from app.services.scenario import (
    ScenarioError,
    ScenarioResult,
    build_sensor,
    format_result,
    load_scenario,
    run_scenario,
)


def _write_yaml(directory, filename, data):
    path = directory / filename
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _scenario_data(**overrides):
    data = {
        "name": "unit-scenario",
        "scenario_version": 1,
        "profile": "web-api",
        "duration_s": 1,
        "sensors": ["http"],
        "faults": [],
        "expect": [{"kind": "http", "min_count": 1}],
    }
    data.update(overrides)
    return data


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _write_temp_web_profile(directory, http_port=None, ssh_port=None):
    profile = {
        "name": "web-api",
        "description": "test web profile",
        "services": [
            {"name": "ssh", "port": ssh_port or _free_port()},
            {"name": "http", "port": http_port or _free_port()},
        ],
    }
    _write_yaml(directory, "web-api.yaml", profile)
    return profile


def _port_open(port, host="127.0.0.1"):
    try:
        with socket.create_connection((host, port), timeout=0.2):
            return True
    except OSError:
        return False


async def _wait_port(port, timeout=2.0, host="127.0.0.1"):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if _port_open(port, host):
            return True
        await asyncio.sleep(0.05)
    return False


# ── K1 — closed schema ───────────────────────────────────────────────────────


def test_valid_scenario_file_loads():
    scenario = load_scenario("scenarios/web-api-smoke.yaml")
    assert scenario.name == "web-api-smoke"
    assert scenario.scenario_version == 1
    assert scenario.profile == "web-api"
    assert scenario.duration_s == 1
    assert scenario.sensors == ("http",)
    assert scenario.expect[0].kind == "http"
    assert scenario.expect[0].min_count == 1


def test_unknown_top_level_key_is_rejected(tmp_path):
    path = _write_yaml(tmp_path, "bad.yaml", _scenario_data(typo="ignored"))
    with pytest.raises(ScenarioError, match="unknown key.*typo"):
        load_scenario(path)


def test_missing_assertion_is_rejected(tmp_path):
    empty = _write_yaml(tmp_path, "empty.yaml", _scenario_data(expect=[]))
    with pytest.raises(ScenarioError, match="at least one assertion"):
        load_scenario(empty)
    missing = _scenario_data()
    del missing["expect"]
    missing_path = _write_yaml(tmp_path, "missing.yaml", missing)
    with pytest.raises(ScenarioError, match="missing key.*expect"):
        load_scenario(missing_path)


def test_unknown_nested_keys_are_rejected(tmp_path):
    path = _write_yaml(
        tmp_path,
        "nested.yaml",
        _scenario_data(expect=[{"kind": "http", "min_count": 1, "typo": True}]),
    )
    with pytest.raises(ScenarioError, match="unknown key.*typo"):
        load_scenario(path)


def test_duration_is_bounded(tmp_path):
    for bad in (0, 301, True, "10"):
        path = _write_yaml(tmp_path, f"dur-{bad}.yaml", _scenario_data(duration_s=bad))
        with pytest.raises(ScenarioError, match="duration_s"):
            load_scenario(path)


def test_sensor_must_be_declared_by_profile(tmp_path):
    path = _write_yaml(
        tmp_path,
        "smb-on-web.yaml",
        _scenario_data(sensors=["smb"], expect=[{"kind": "smb", "min_count": 1}]),
    )
    with pytest.raises(ScenarioError, match="not declared by profile"):
        load_scenario(path)


def test_profile_must_exist_and_version_must_be_1(tmp_path):
    unknown = _write_yaml(
        tmp_path, "unknown-profile.yaml", _scenario_data(profile="does-not-exist")
    )
    with pytest.raises(ScenarioError, match="profile"):
        load_scenario(unknown)
    old = _write_yaml(
        tmp_path, "old.yaml", _scenario_data(scenario_version=2)
    )
    with pytest.raises(ScenarioError, match="scenario_version"):
        load_scenario(old)


def test_fault_schema_is_closed_and_bounded(tmp_path):
    bad_sensor = _write_yaml(
        tmp_path,
        "fault-sensor.yaml",
        _scenario_data(
            faults=[{"sensor": "ssh", "kind": "stop", "at_s": 0.2}]
        ),
    )
    with pytest.raises(ScenarioError, match="faults\\[0\\].sensor"):
        load_scenario(bad_sensor)
    bad_at = _write_yaml(
        tmp_path,
        "fault-at.yaml",
        _scenario_data(faults=[{"sensor": "http", "kind": "stop", "at_s": 1.0}]),
    )
    with pytest.raises(ScenarioError, match="at_s"):
        load_scenario(bad_at)
    bad_key = _write_yaml(
        tmp_path,
        "fault-key.yaml",
        _scenario_data(
            faults=[{"sensor": "http", "kind": "stop", "at_s": 0.1, "x": 1}]
        ),
    )
    with pytest.raises(ScenarioError, match="unknown key.*x"):
        load_scenario(bad_key)


def test_cli_returns_nonzero_and_prints_diff_on_miss(monkeypatch, capsys):
    async def fake_run(*args, **kwargs):
        return ScenarioResult(
            scenario=load_scenario("scenarios/web-api-smoke.yaml"),
            expected={"http": 1},
            observed={"http": 0},
            missing={"http": {"expected": 1, "observed": 0}},
            exit_code=1,
        )

    monkeypatch.setattr(scenario_mod, "run_scenario", fake_run)
    assert scenario_mod._cli(["scenarios/web-api-smoke.yaml"]) == 1
    output = capsys.readouterr().out
    assert "FAIL" in output
    assert "expected>=1 observed=0 MISS" in output


# ── K2 — profiles are the only source ────────────────────────────────────────


def test_three_profiles_ship_and_are_closed():
    expected = {"smb-ad", "web-api", "office-appliance"}
    files = {p.stem for p in PROFILES_DIR.glob("*.yaml")}
    assert expected <= files
    profiles = {name: load_profile(name) for name in expected}
    assert profiles["web-api"].services.keys() == {"ssh", "http"}
    smb_ad = profiles["smb-ad"].services
    assert smb_ad["smb"].port == 4445
    assert smb_ad["rdp"].port == 33890
    assert smb_ad["smb"].settings["share_name"] == "auto"
    assert smb_ad["smb"].settings["server_name"] == "auto"
    office = profiles["office-appliance"].services
    assert office["ftp"].settings["pasv_min_port"] == 30000
    assert "smb" not in office and "rdp" not in office


def test_enterprise_decoy_profile_builds_all_supported_sensors():
    from app.services.profiles import SERVICE_NAMES

    profile = load_profile("enterprise-decoy")
    assert set(profile.services) == set(SERVICE_NAMES)
    assert {"smtp", "mysql", "redis"} <= set(profile.services)
    assert all(service.port > 1024 for service in profile.services.values())
    for name in SERVICE_NAMES:
        sensor = build_sensor(profile, name, host="127.0.0.1")
        assert sensor.port == profile.services[name].port
        assert sensor.profile_name is None or sensor.profile_name == profile.name


def test_profile_loader_rejects_unknown_keys_and_missing_settings(tmp_path):
    bad = _write_yaml(
        tmp_path,
        "bad.yaml",
        {"name": "bad", "description": "x", "services": [], "extra": 1},
    )
    with pytest.raises(ProfileError, match="unknown key.*extra"):
        load_profile(bad)
    smb_missing = _write_yaml(
        tmp_path,
        "smb-missing.yaml",
        {
            "name": "smb-missing",
            "description": "x",
            "services": [
                {"name": "smb", "port": 4445, "settings": {"engine": "impacket"}}
            ],
        },
    )
    with pytest.raises(ProfileError, match="missing key"):
        load_profile(smb_missing)


def test_undeclared_service_is_refused_by_sensor_factory():
    profile = load_profile("web-api")
    with pytest.raises(ProfileError, match="not declared by profile 'web-api'"):
        build_sensor(profile, "smb")


def test_runner_rejects_unknown_profile_env(monkeypatch):
    from honeypot import runner

    reported = []

    async def fake_report(profile_name, reason):
        reported.append((profile_name, reason))
        return True

    monkeypatch.setattr(runner, "_report_profile_failure", fake_report)
    monkeypatch.setenv("SENSOR_PROFILE", "no-such-profile")
    with pytest.raises(SystemExit) as exc:
        asyncio.run(runner.main())
    assert exc.value.code == 2
    assert reported and reported[0][0] == "no-such-profile"
    assert "unknown profile" in reported[0][1]


@pytest.mark.asyncio
async def test_profile_omitting_service_leaves_port_closed(tmp_path):
    profile = _write_temp_web_profile(tmp_path)
    http_port = next(s["port"] for s in profile["services"] if s["name"] == "http")
    ssh_port = next(s["port"] for s in profile["services"] if s["name"] == "ssh")
    scenario_path = _write_yaml(
        tmp_path,
        "profile-ports.yaml",
        _scenario_data(
            profile="web-api",
            sensors=["http", "ssh"],
            expect=[{"kind": "http", "min_count": 0}],
        ),
    )

    async def no_events():
        return {}

    task = asyncio.create_task(
        run_scenario(
            scenario_path,
            profile_dir=tmp_path,
            bind_host="127.0.0.1",
            observed_counts=no_events,
        )
    )
    try:
        assert await _wait_port(http_port)
        assert await _wait_port(ssh_port)
        for omitted_port in (2121, 2323, 4445, 33890):
            assert not _port_open(omitted_port), f"omitted port {omitted_port} is open"
    finally:
        result = await task
    assert result.exit_code == 0
    assert not _port_open(http_port)


@pytest.mark.asyncio
async def test_runner_miss_exits_nonzero_with_diff(tmp_path):
    _write_temp_web_profile(tmp_path)
    scenario_path = _write_yaml(
        tmp_path, "miss.yaml", _scenario_data(duration_s=1)
    )

    async def no_events():
        return {}

    result = await run_scenario(
        scenario_path,
        profile_dir=tmp_path,
        bind_host="127.0.0.1",
        observed_counts=no_events,
    )
    assert result.exit_code == 1
    assert result.missing == {"http": {"expected": 1, "observed": 0}}
    text = format_result(result)
    assert "MISS" in text
    assert "expected>=1 observed=0" in text


# ── K1 — end-to-end scenario in CI (short duration) ──────────────────────────


@pytest.mark.asyncio
async def test_web_api_smoke_scenario_end_to_end(
    tmp_path, client, db_session, monkeypatch
):
    # Run the shipped scenario file against a copy of the web-api profile with
    # ephemeral loopback ports so the test never collides with a lab service.
    profile = {
        "name": "web-api",
        "description": "test web profile",
        "services": [
            {"name": "ssh", "port": _free_port()},
            {"name": "http", "port": _free_port()},
        ],
    }
    _write_yaml(tmp_path, "web-api.yaml", profile)
    http_port = next(s["port"] for s in profile["services"] if s["name"] == "http")

    async def fake_ingest(payload):
        response = await client.post(
            "/api/v1/events/ingest",
            headers={"X-Internal-API-Key": settings.INTERNAL_API_KEY},
            json=payload,
        )
        assert response.status_code == 201, response.text

    monkeypatch.setattr("honeypot.sensors.http_sensor._post_ingest", fake_ingest)

    async def http_count():
        count = await db_session.scalar(
            select(func.count(AttackEvent.id)).where(AttackEvent.sensor_type == "http")
        )
        return int(count or 0)

    before = await http_count()

    async def observed():
        return {"http": (await http_count()) - before}

    task = asyncio.create_task(
        run_scenario(
            "scenarios/web-api-smoke.yaml",
            profile_dir=tmp_path,
            bind_host="127.0.0.1",
            observed_counts=observed,
        )
    )
    try:
        assert await _wait_port(http_port)
        reader, writer = await asyncio.open_connection("127.0.0.1", http_port)
        writer.write(
            b"GET / HTTP/1.1\r\nHost: portal.acme.local\r\nConnection: close\r\n\r\n"
        )
        await writer.drain()
        await asyncio.wait_for(reader.read(4096), timeout=2.0)
        writer.close()
        await writer.wait_closed()
        result = await task
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    assert result.exit_code == 0, format_result(result)
    assert result.observed["http"] >= 1
