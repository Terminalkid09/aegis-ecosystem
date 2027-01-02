"""K3 sensor telemetry: ingest outcomes, listener state, heartbeat API and visibility."""
import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import delete, select, update

from app.core import metrics as kraken_metrics
from app.core.config import settings
from app.models.models import SensorTelemetry
from honeypot import telemetry
from honeypot.runner import (
    _supervise_listener,
    _telemetry_payload,
    _unsupported_profile_payload,
)
from honeypot.sensors import ftp_sensor, http_sensor, rdp_sensor, ssh_sensor

SENSORS = ("ssh", "http", "ftp", "telnet", "smb", "rdp", "smtp", "mysql", "redis")


class _FakeResp:
    def __init__(self, status_code):
        self.status_code = status_code


class _FakeClient:
    def __init__(self, status_code=201, boom=None, seen=None):
        self.status_code = status_code
        self.boom = boom
        self.seen = seen if seen is not None else []

    async def post(self, url, json=None, headers=None):
        self.seen.append((url, json, headers))
        if self.boom is not None:
            raise self.boom
        return _FakeResp(self.status_code)


@pytest.fixture(autouse=True)
def _reset_telemetry():
    telemetry.reset()
    yield
    telemetry.reset()


@pytest.fixture(autouse=True)
async def _clean_rows(db_session):
    async def _wipe():
        await db_session.execute(delete(SensorTelemetry).where(SensorTelemetry.node_id.like("k3-%")))
        await db_session.commit()

    await _wipe()
    yield
    await _wipe()


def _metric(name, labels=None):
    return kraken_metrics.registry.get_sample_value(name, labels) or 0.0


def _use_client(monkeypatch, client):
    async def _get():
        return client

    monkeypatch.setattr(ssh_sensor, "_get_http_client", _get)
    monkeypatch.setattr(ssh_sensor, "_API_BASE", "http://kraken.test/api/v1")


@pytest.mark.asyncio
async def test_post_ingest_records_success_http_error_and_exception(monkeypatch):
    monkeypatch.setattr(ssh_sensor, "INGEST_RETRY_DELAYS", (0.0, 0.0))
    ok_client = _FakeClient(201)
    _use_client(monkeypatch, ok_client)
    assert await ssh_sensor._post_ingest({"sensor_type": "http", "commands": ["GET /"]}) is True
    assert ok_client.seen[0][0] == "http://kraken.test/api/v1/events/ingest"
    assert ok_client.seen[0][2]["X-Internal-API-Key"] is not None
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["http"]["events_ingested"] == 1
    assert snap["http"]["events_dropped"] == 0
    assert snap["http"]["last_ingest_ok"] is True
    assert snap["http"]["last_error"] is None
    assert snap["http"]["ingest_latency_seconds"] >= 0.0

    _use_client(monkeypatch, _FakeClient(500))
    assert await ssh_sensor._post_ingest({"sensor_type": "http"}) is False
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["http"]["events_ingested"] == 1
    assert snap["http"]["events_dropped"] == 1
    assert snap["http"]["last_error"] == "http_500"
    assert snap["http"]["last_ingest_ok"] is False

    _use_client(monkeypatch, _FakeClient(boom=RuntimeError("down")))
    assert await ssh_sensor._post_ingest({"sensor_type": "ftp"}) is False
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["ftp"]["events_dropped"] == 1
    assert snap["ftp"]["last_error"] == "RuntimeError"

    # Unknown sensor names collapse to the closed "unknown" label.
    _use_client(monkeypatch, _FakeClient(200))
    assert await ssh_sensor._post_ingest({"sensor_type": "bogus"}) is True
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["unknown"]["events_ingested"] == 1


@pytest.mark.asyncio
async def test_post_ingest_retries_transient_but_not_client_errors(monkeypatch):
    monkeypatch.setattr(ssh_sensor, "INGEST_RETRY_DELAYS", (0.0, 0.0))

    class _SequenceClient:
        def __init__(self, statuses):
            self.statuses = list(statuses)
            self.calls = 0

        async def post(self, url, json=None, headers=None):
            self.calls += 1
            return _FakeResp(self.statuses.pop(0))

    retry_ok = _SequenceClient([503, 429, 201])
    _use_client(monkeypatch, retry_ok)
    assert await ssh_sensor._post_ingest({"sensor_type": "ssh"}) is True
    assert retry_ok.calls == 3
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["ssh"]["events_ingested"] == 1
    assert snap["ssh"]["events_dropped"] == 0
    assert snap["ssh"]["last_error"] is None

    bad_request = _SequenceClient([422, 201])
    _use_client(monkeypatch, bad_request)
    assert await ssh_sensor._post_ingest({"sensor_type": "rdp"}) is False
    assert bad_request.calls == 1
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["rdp"]["events_dropped"] == 1
    assert snap["rdp"]["last_error"] == "http_422"


def test_schedule_ingest_keeps_strong_task_reference(monkeypatch):
    import asyncio

    async def _run():
        release = asyncio.Event()

        async def fake_ingest(payload):
            await release.wait()
            return True

        monkeypatch.setattr(ssh_sensor, "_post_ingest", fake_ingest)
        task = ssh_sensor._schedule_ingest({"sensor_type": "ssh"})
        assert task in ssh_sensor._background_tasks
        release.set()
        await task
        await asyncio.sleep(0)
        assert task not in ssh_sensor._background_tasks

    asyncio.run(_run())


def test_schedule_ingest_caps_backlog_and_records_drop(monkeypatch):
    async def _run():
        release = asyncio.Event()
        started = asyncio.Event()

        async def fake_ingest(payload):
            started.set()
            await release.wait()
            return True

        monkeypatch.setattr(ssh_sensor, "_post_ingest", fake_ingest)
        monkeypatch.setattr(ssh_sensor, "MAX_BACKGROUND_TASKS", 1)
        first = ssh_sensor._schedule_ingest({"sensor_type": "ssh"})
        assert first is not None
        await started.wait()
        dropped = ssh_sensor._schedule_ingest({"sensor_type": "ssh"})
        assert dropped is None
        assert len(ssh_sensor._background_tasks) == 1
        snap = {e["sensor"]: e for e in telemetry.snapshot()}
        assert snap["ssh"]["events_dropped"] == 1
        assert snap["ssh"]["last_error"] == "ingest_backlog_full"
        release.set()
        await first
        await asyncio.sleep(0)
        assert not ssh_sensor._background_tasks

    asyncio.run(_run())


def test_listener_state_transitions_are_reported():
    telemetry.register_sensor("ssh")
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["ssh"]["listener_up"] is False
    telemetry.listener_started("ssh")
    assert {e["sensor"]: e for e in telemetry.snapshot()}["ssh"]["listener_up"] is True
    telemetry.listener_failed("ssh", "OSError: address already in use")
    entry = {e["sensor"]: e for e in telemetry.snapshot()}["ssh"]
    assert entry["listener_up"] is False
    assert "address already in use" in entry["listener_reason"]
    assert len(entry["listener_reason"]) <= 200
    telemetry.record_connection("ssh")
    telemetry.record_connection("ssh")
    entry = {e["sensor"]: e for e in telemetry.snapshot()}["ssh"]
    assert entry["connections"] == 2
    assert entry["last_event_at"] is not None
    telemetry.listener_started("ssh")
    telemetry.listener_stopped("ssh")
    entry = {e["sensor"]: e for e in telemetry.snapshot()}["ssh"]
    assert entry["listener_up"] is False
    assert entry["listener_reason"] == "stopped"
    # A queue drop is visible without faking an ingest timestamp.
    assert entry["last_ingest_at"] is None
    telemetry.record_drop("ssh", "queue_full")
    entry = {e["sensor"]: e for e in telemetry.snapshot()}["ssh"]
    assert entry["events_dropped"] == 1
    assert entry["last_error"] == "queue_full"
    assert entry["last_ingest_at"] is None
    assert entry["last_ingest_ok"] is False


@pytest.mark.asyncio
async def test_real_http_sensor_records_connection_and_ingest(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        telemetry.record_ingest("http", True, 0.001)
        return True

    monkeypatch.setattr(http_sensor, "_post_ingest", fake_ingest)
    sensor = http_sensor.HTTPSensor(host="127.0.0.1", port=0)
    server = await asyncio.start_server(sensor.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET /login HTTP/1.1\r\nHost: portal.acme.local\r\n\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(4096), timeout=5)
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()
    for _ in range(50):
        if payloads:
            break
        await asyncio.sleep(0.02)
    assert data.startswith(b"HTTP/1.1 200")
    assert payloads and payloads[0]["sensor_type"] == "http"
    assert payloads[0]["attacker_ip"] == "127.0.0.1"
    assert payloads[0]["attacker_port"] >= 1
    assert len(payloads[0]["session_id"]) >= 8
    entry = {e["sensor"]: e for e in telemetry.snapshot()}["http"]
    assert entry["connections"] == 1
    assert entry["events_ingested"] == 1
    assert entry["events_dropped"] == 0


@pytest.mark.asyncio
async def test_real_rdp_sensor_records_connection(monkeypatch):
    payloads = []

    async def fake_ingest(payload):
        payloads.append(payload)
        telemetry.record_ingest("rdp", True, 0.001)
        return True

    monkeypatch.setattr(rdp_sensor, "_post_ingest", fake_ingest)
    sensor = rdp_sensor.RDPSensor(host="127.0.0.1", port=0)
    server = await asyncio.start_server(sensor.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(bytes.fromhex("0300000b06e00000000000"))
        await writer.drain()
        data = await asyncio.wait_for(reader.read(4096), timeout=5)
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()
    for _ in range(50):
        if payloads:
            break
        await asyncio.sleep(0.05)
    assert data.startswith(b"\x03\x00")
    assert payloads and payloads[0]["sensor_type"] == "rdp"
    commands = payloads[0]["commands"]
    assert commands[0].startswith("context[observed]")
    assert 'protocol="rdp"' in commands[0]
    assert any(line.startswith("input[observed]") for line in commands)
    assert any(
        line.startswith("response[simulated]")
        and "RDP negotiation (banner only; no authentication relay)" in line
        and 'banner_only=true' in line
        and 'auth_relay=false' in line
        for line in commands
    )
    entry = {e["sensor"]: e for e in telemetry.snapshot()}["rdp"]
    assert entry["connections"] == 1
    assert entry["events_ingested"] == 1


@pytest.mark.asyncio
async def test_real_ftp_sensor_counts_connection_from_worker_thread(monkeypatch):
    async def fake_ingest(payload):
        return True

    monkeypatch.setattr(ftp_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(settings, "FTP_PASV_MIN_PORT", 30300)
    monkeypatch.setattr(settings, "FTP_PASV_MAX_PORT", 30310)
    sensor = ftp_sensor.FTPSensor(host="127.0.0.1", port=0)
    task = asyncio.create_task(sensor.start())
    try:
        for _ in range(50):
            if sensor.bound_port:
                break
            await asyncio.sleep(0.05)
        assert sensor.bound_port

        def client():
            ftp = __import__("ftplib").FTP()
            ftp.connect("127.0.0.1", sensor.bound_port, timeout=5)
            ftp.login("a", "b")
            ftp.quit()

        await asyncio.to_thread(client)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    entry = {e["sensor"]: e for e in telemetry.snapshot()}["ftp"]
    assert entry["connections"] >= 1
    assert entry["listener_up"] is False
    assert entry["listener_reason"] == "stopped"


@pytest.mark.asyncio
async def test_supervise_listener_reports_up_and_failure(monkeypatch):
    seen_profiles = []

    class _GoodSensor:
        profile_name = None

        async def start(self):
            seen_profiles.append(self.profile_name)
            telemetry.listener_started("http")
            await asyncio.sleep(0.01)

    class _BadSensor:
        profile_name = None

        async def start(self):
            raise OSError("address already in use")

    profile = SimpleNamespace(name="web-api", services={"http": object(), "rdp": object()})
    monkeypatch.setattr(
        "honeypot.runner.build_sensor",
        lambda profile, name, host: _GoodSensor() if name == "http" else _BadSensor(),
    )
    await _supervise_listener("http", profile, "127.0.0.1")
    await _supervise_listener("rdp", profile, "127.0.0.1")
    snap = {e["sensor"]: e for e in telemetry.snapshot()}
    assert snap["http"]["listener_up"] is True
    assert snap["rdp"]["listener_up"] is False
    assert snap["rdp"]["listener_reason"].startswith("OSError:")
    assert seen_profiles == ["web-api"]

    payload = _telemetry_payload("web-api", ["http", "rdp"])
    assert payload["profile"] == "web-api"
    assert payload["version"] == settings.APP_VERSION
    assert payload["enabled"] == ["http", "rdp"]
    assert {item["sensor"] for item in payload["sensors"]} == {"http", "rdp"}


def test_unsupported_profile_payload_is_schema_valid_and_visible():
    from app.schemas.schemas import SensorTelemetryIn

    payload = _unsupported_profile_payload(
        "no-such-profile", "unknown profile: no-such-profile"
    )
    validated = SensorTelemetryIn(**payload)
    assert validated.profile == "no-such-profile"
    assert validated.enabled == []
    assert len(validated.sensors) == 1
    assert validated.sensors[0].sensor == "unknown"
    assert validated.sensors[0].listener_up is False
    assert validated.sensors[0].listener_reason.startswith("unsupported profile:")


@pytest.mark.asyncio
async def test_telemetry_endpoint_requires_internal_key_and_valid_payload(client):
    monkeypatch_key = "k3-internal-key-" + "x" * 32
    original = settings.INTERNAL_API_KEY
    settings.INTERNAL_API_KEY = monkeypatch_key
    try:
        good = {
            "node_id": "k3-node",
            "profile": "web-api",
            "version": "1.0.0",
            "enabled": ["http", "ssh"],
            "sensors": [
                {
                    "sensor": "http", "listener_up": True, "connections": 1,
                    "events_ingested": 1, "events_dropped": 0, "last_event_at": 1700000000.0,
                },
            ],
        }
        no_key = await client.post("/api/v1/sensors/telemetry", json=good)
        assert no_key.status_code == 401
        bad_key = await client.post(
            "/api/v1/sensors/telemetry", json=good, headers={"X-Internal-API-Key": "wrong"}
        )
        assert bad_key.status_code == 401
        bad_sensor = {**good, "sensors": [{"sensor": "bogus"}]}
        too_long = {**good, "sensors": [{"sensor": "http", "last_error": "x" * 300}]}
        negative = {**good, "sensors": [{"sensor": "http", "connections": -1}]}
        bad_node = {**good, "node_id": "bad/node"}
        headers = {"X-Internal-API-Key": monkeypatch_key}
        for payload in (bad_sensor, too_long, negative, bad_node):
            res = await client.post("/api/v1/sensors/telemetry", json=payload, headers=headers)
            assert res.status_code == 422
        ok = await client.post("/api/v1/sensors/telemetry", json=good, headers=headers)
        assert ok.status_code == 200
        assert ok.json() == {
            "status": "ok", "node_id": "k3-node",
            "sensors": 1,
        }
        assert monkeypatch_key not in ok.text
    finally:
        settings.INTERNAL_API_KEY = original


@pytest.mark.asyncio
async def test_telemetry_upsert_visibility_metrics_and_staleness(
    client, db_session, viewer_auth_headers
):
    key = "k3-internal-key-" + "y" * 32
    original = settings.INTERNAL_API_KEY
    settings.INTERNAL_API_KEY = key
    headers = {"X-Internal-API-Key": key}
    report_before = _metric("kraken_sensor_telemetry_last_report_timestamp_seconds")
    try:
        payload = {
            "node_id": "k3-node",
            "profile": "web-api",
            "version": "1.0.0",
            "enabled": ["http", "ssh"],
            "sensors": [
                {
                    "sensor": "http", "listener_up": True, "connections": 3,
                    "events_ingested": 3, "events_dropped": 0,
                    "ingest_latency_seconds": 0.04, "max_ingest_latency_seconds": 0.25,
                    "last_event_at": 1700000000.0,
                },
                {
                    "sensor": "ssh", "listener_up": False,
                    "listener_reason": "OSError: address already in use",
                    "events_dropped": 2, "last_error": "http_503",
                },
            ],
        }
        res = await client.post("/api/v1/sensors/telemetry", json=payload, headers=headers)
        assert res.status_code == 200
        assert res.json()["sensors"] == 2
        assert _metric("kraken_sensor_listener_up", {"sensor": "http"}) == 1.0
        assert _metric("kraken_sensor_listener_up", {"sensor": "ssh"}) == 0.0
        assert _metric("kraken_sensor_events_ingested", {"sensor": "http"}) == 3.0
        assert _metric("kraken_sensor_events_dropped", {"sensor": "ssh"}) == 2.0
        assert _metric("kraken_sensor_ingest_latency_seconds", {"sensor": "http"}) == pytest.approx(0.25)
        assert _metric("kraken_sensor_last_event_timestamp_seconds", {"sensor": "http"}) == pytest.approx(1700000000.0)
        assert _metric("kraken_sensor_telemetry_last_report_timestamp_seconds") >= report_before

        # Second report replaces the node snapshot: ssh drops out of the report.
        payload2 = {
            "node_id": "k3-node",
            "profile": "web-api",
            "version": "1.0.0",
            "enabled": ["http"],
            "sensors": [{
                "sensor": "http", "listener_up": True, "connections": 5,
                "events_ingested": 4, "events_dropped": 1, "last_error": "http_500",
            }],
        }
        assert (await client.post("/api/v1/sensors/telemetry", json=payload2, headers=headers)).status_code == 200
        rows = (
            await db_session.scalars(
                select(SensorTelemetry).where(SensorTelemetry.node_id == "k3-node")
            )
        ).all()
        assert [row.sensor for row in rows] == ["http"]
        assert rows[0].connections == 5
        assert rows[0].events_dropped == 1

        assert (await client.get("/api/v1/ops/sensors/telemetry")).status_code == 401
        resp = await client.get("/api/v1/ops/sensors/telemetry", headers=viewer_auth_headers)
        assert resp.status_code == 200
        body = resp.json()
        assert body["stale_after_s"] == settings.SENSOR_TELEMETRY_STALE_S
        node = next(n for n in body["nodes"] if n["node_id"] == "k3-node")
        assert node["status"] == "online"
        assert node["profile"] == "web-api"
        assert node["version"] == "1.0.0"
        assert node["enabled"] == ["http"]
        by_name = {item["sensor"]: item for item in node["sensors"]}
        assert by_name["http"]["status"] == "listening"
        assert by_name["http"]["events_dropped"] == 1
        assert by_name["http"]["last_error"] == "http_500"
        # Known sensors not reported by the profile are listed as disabled.
        assert by_name["ssh"]["status"] == "disabled"
        assert by_name["ssh"]["reason"] == "not in profile"
        assert set(by_name) == set(SENSORS)

        # Node that stopped reporting becomes stale; last reason stays visible.
        await db_session.execute(
            update(SensorTelemetry)
            .where(SensorTelemetry.node_id == "k3-node")
            .values(reported_at=datetime.now(timezone.utc) - timedelta(seconds=1000))
        )
        await db_session.commit()
        stale = (await client.get("/api/v1/ops/sensors/telemetry", headers=viewer_auth_headers)).json()
        node = next(n for n in stale["nodes"] if n["node_id"] == "k3-node")
        assert node["status"] == "stale"
        assert node["age_seconds"] >= settings.SENSOR_TELEMETRY_STALE_S
    finally:
        settings.INTERNAL_API_KEY = original


@pytest.mark.asyncio
async def test_enabled_missing_sensor_disabled_listener_and_empty_profile_reset(
    client, viewer_auth_headers, monkeypatch
):
    key = "k3-internal-key-" + "m" * 32
    monkeypatch.setattr(settings, "INTERNAL_API_KEY", key)
    headers = {"X-Internal-API-Key": key}
    report = {
        "node_id": "k3-missing-node",
        "profile": "web-api",
        "version": "1.0.0",
        "enabled": ["http", "ssh"],
        "sensors": [
            {"sensor": "http", "listener_up": True, "connections": 2, "events_ingested": 2},
            {
                "sensor": "smb", "listener_up": True, "connections": 9,
                "events_dropped": 3, "last_error": "queue_full",
            },
            {
                "sensor": "unknown", "listener_up": True, "events_dropped": 1,
                "listener_reason": "unsupported profile: test",
            },
        ],
    }
    res = await client.post("/api/v1/sensors/telemetry", json=report, headers=headers)
    assert res.status_code == 200
    node = next(
        n for n in (
            await client.get("/api/v1/ops/sensors/telemetry", headers=viewer_auth_headers)
        ).json()["nodes"]
        if n["node_id"] == "k3-missing-node"
    )
    by_name = {item["sensor"]: item for item in node["sensors"]}
    # Enabled but absent from the report: down with an explicit reason.
    assert by_name["ssh"]["status"] == "down"
    assert by_name["ssh"]["listener_up"] is False
    assert by_name["ssh"]["reason"] == "enabled in profile but not reported by runner"
    assert _metric("kraken_sensor_listener_up", {"sensor": "ssh"}) == 0.0
    # Reported listener_up for a non-enabled sensor must not look up/listening.
    assert by_name["smb"]["status"] == "disabled"
    assert by_name["smb"]["listener_up"] is False
    assert by_name["smb"]["reason"] == "not in profile"
    assert by_name["smb"]["events_dropped"] == 3
    assert by_name["smb"]["last_error"] == "queue_full"
    assert _metric("kraken_sensor_listener_up", {"sensor": "smb"}) == 0.0
    assert by_name["unknown"]["status"] == "disabled"
    assert by_name["unknown"]["listener_up"] is False
    assert by_name["unknown"]["reason"] == "unsupported profile: test"
    assert by_name["http"]["status"] == "listening"
    assert node["enabled"] == ["http", "ssh"]

    # Empty/disabled report resets activity counters and removes stale extras.
    empty = {
        "node_id": "k3-missing-node",
        "profile": "empty",
        "version": "1.0.0",
        "enabled": [],
        "sensors": [],
    }
    assert (await client.post("/api/v1/sensors/telemetry", json=empty, headers=headers)).status_code == 200
    node = next(
        n for n in (
            await client.get("/api/v1/ops/sensors/telemetry", headers=viewer_auth_headers)
        ).json()["nodes"]
        if n["node_id"] == "k3-missing-node"
    )
    assert node["profile"] == "empty"
    assert node["enabled"] == []
    assert {item["sensor"] for item in node["sensors"]} == set(SENSORS)
    assert {item["status"] for item in node["sensors"]} == {"disabled"}
    assert {item["reason"] for item in node["sensors"]} == {"not in profile"}
    assert {item["connections"] for item in node["sensors"]} == {0}
    assert {item["events_dropped"] for item in node["sensors"]} == {0}
    assert {item["last_error"] for item in node["sensors"]} == {None}
    assert _metric("kraken_sensor_listener_up", {"sensor": "http"}) == 0.0


@pytest.mark.asyncio
async def test_unreported_sensor_counters_are_null_not_zero(
    client, viewer_auth_headers, db_session
):
    db_session.add(SensorTelemetry(
        node_id="k3-partial-node", sensor="http", enabled=True, listener_up=True,
        connections=2, events_ingested=1, events_dropped=0,
        ingest_latency_seconds=0.01, max_ingest_latency_seconds=0.02,
    ))
    await db_session.commit()
    resp = await client.get("/api/v1/ops/sensors/telemetry", headers=viewer_auth_headers)
    assert resp.status_code == 200
    node = next(n for n in resp.json()["nodes"] if n["node_id"] == "k3-partial-node")
    by_name = {item["sensor"]: item for item in node["sensors"]}
    assert by_name["http"]["status"] == "listening"
    assert by_name["http"]["connections"] == 2
    for name in ("ssh", "ftp", "telnet", "smb", "rdp"):
        item = by_name[name]
        assert item["status"] == "disabled"
        assert item["reason"] == "not in profile"
        assert item["connections"] is None
        assert item["events_ingested"] is None
        assert item["events_dropped"] is None
        assert item["ingest_latency_seconds"] is None
        assert item["max_ingest_latency_seconds"] is None


def test_migration_0009_upgrade_and_downgrade_are_reversible(monkeypatch):
    """Run the real Alembic chain on a temporary SQLite database."""
    import os
    import sqlite3
    import sys
    import tempfile

    service_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    removed = [p for p in list(sys.path) if os.path.abspath(p or ".") == service_root]
    for p in removed:
        sys.path.remove(p)
    try:
        from alembic.config import Config
        from alembic import command
    finally:
        sys.path.extend(removed)

    tmp = tempfile.mktemp(suffix=".db")
    url = "sqlite+aiosqlite:///" + tmp.replace("\\", "/")
    monkeypatch.setattr(settings, "DATABASE_URL", url)
    cfg = Config(os.path.join(service_root, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(service_root, "alembic"))
    cfg.set_main_option("sqlalchemy.url", url)
    try:
        command.upgrade(cfg, "head")
        con = sqlite3.connect(tmp)
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "sensor_telemetry" in tables
        indexes = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        assert {"ix_sensor_telemetry_node_id", "ix_sensor_telemetry_sensor"} <= indexes
        con.execute(
            "INSERT INTO sensor_telemetry (node_id, sensor) VALUES ('n1', 'http')"
        )
        con.commit()
        try:
            con.execute(
                "INSERT INTO sensor_telemetry (node_id, sensor) VALUES ('n1', 'http')"
            )
            raise AssertionError("duplicate (node_id, sensor) must be rejected")
        except sqlite3.IntegrityError:
            pass
        con.close()

        command.downgrade(cfg, "0008")
        con = sqlite3.connect(tmp)
        assert not [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='sensor_telemetry'"
        )]
        con.close()

        command.upgrade(cfg, "head")
        con = sqlite3.connect(tmp)
        assert "sensor_telemetry" in {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        con.close()
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
