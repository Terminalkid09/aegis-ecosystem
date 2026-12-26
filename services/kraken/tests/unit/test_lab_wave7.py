"""Wave 7 Kraken lab tests: schema v2, native runtime, isolation and API."""
from __future__ import annotations

import ast
import asyncio
import json
import socket
from pathlib import Path

import pytest

from app.services import lab_runtime as lab_runtime_module
from app.services.lab_runtime import LabError, LabRuntime
from app.services.lab_topology import (
    TopologyError,
    list_templates,
    load_template,
    validate_topology_data,
)


EXPECTED_ISOLATION = {
    "bind": "127.77.0.x loopback aliases only",
    "routing": False,
    "outbound": False,
    "guest_isolation": False,
    "process_isolation": False,
    "network_namespace_isolation": False,
    "filesystem_isolation": False,
    "shared_host_loopback": True,
    "host_process_access": False,
    "cpu_ram_storage_limits": False,
    "lab_default": "off",
    "reset": (
        "stop closes listeners and cancels handlers; evidence is persisted as "
        "LabRun; no guest snapshot or reset exists"
    ),
}


def _free_port(host: str = "127.77.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _free_shared_port(hosts=("127.77.0.1", "127.77.0.2")) -> int:
    for port in range(20170, 20900):
        sockets = []
        try:
            for host in hosts:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.bind((host, port))
                sockets.append(sock)
            return port
        except OSError:
            continue
        finally:
            for sock in sockets:
                sock.close()
    raise RuntimeError("no shared free port found")


def _base_topology(ssh_port: int, http_port: int) -> dict:
    return {
        "topology_version": 2,
        "name": "unit-lab",
        "description": "two-host unit lab",
        "networks": [{"name": "lab-net", "subnet": "10.77.10.0/24"}],
        "hosts": [
            {
                "name": "web-01", "network": "lab-net", "ip": "10.77.10.20",
                "os": "ubuntu-22.04", "roles": ["web"],
                "services": [
                    {"name": "ssh", "port": ssh_port, "banner": "CustomSSH_1.0"},
                    {"name": "http", "port": http_port, "banner": "CustomHTTP/1.0"},
                ],
            },
            {
                "name": "bastion-01", "network": "lab-net", "ip": "10.77.10.30",
                "services": [
                    {"name": "ssh", "port": ssh_port, "banner": "BastionSSH"},
                ],
            },
        ],
        "assertions": [
            {"host": "web-01", "service": "ssh", "min_events": 1},
            {"host": "web-01", "service": "http", "min_events": 1},
        ],
    }


def _banner_topology(port_telnet: int, port_ftp: int) -> dict:
    return {
        "topology_version": 2,
        "name": "creds-lab",
        "networks": [{"name": "lab-net", "subnet": "192.168.77.0/24"}],
        "hosts": [{
            "name": "target-01", "network": "lab-net", "ip": "192.168.77.11",
            "services": [
                {"name": "telnet", "port": port_telnet, "banner": "TelnetBanner 1.0",
                 "credentials_policy": "accept_any"},
                {"name": "ftp", "port": port_ftp, "banner": "FtpBanner 2.0",
                 "credentials_policy": "deny"},
            ],
        }],
        "assertions": [
            {"host": "target-01", "service": "telnet", "min_events": 2},
            {"host": "target-01", "service": "ftp", "min_events": 1},
        ],
    }


async def _open(host: str, port: int, timeout: float = 3.0):
    return await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)


async def _read_until(reader: asyncio.StreamReader, marker: bytes, max_bytes: int = 4096) -> bytes:
    data = b""
    while marker not in data and len(data) < max_bytes:
        chunk = await asyncio.wait_for(reader.read(1024), timeout=3.0)
        if not chunk:
            break
        data += chunk
    return data


async def _close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass


# ── K1 schema v2 ─────────────────────────────────────────────────────────────
def test_templates_load_and_expose_custom_ports_and_assertions():
    names = {item["name"] for item in list_templates()}
    assert {"enterprise-dmz", "redteam-range"} <= names
    dmz = load_template("enterprise-dmz")
    assert len(dmz.networks) == 2
    assert len(dmz.hosts) == 3
    assert dmz.listener_count == 5
    assert dmz.service("web-01", "ssh").port == 2017
    assert dmz.service("files-01", "telnet").credentials_policy == "deny"
    assert len(dmz.assertions) == 2
    redteam = load_template("redteam-range")
    assert redteam.service("target-a", "ssh").port == 2017
    assert redteam.service("target-b", "ssh").port == 2017
    assert redteam.service("target-b", "telnet").port == 2019
    assert [a.min_events for a in redteam.assertions] == [1, 1]


def test_redteam_assault_template_has_action_checkpoints():
    assault = load_template("redteam-assault")
    assert len(assault.networks) == 2
    assert len(assault.hosts) == 4
    assert assault.listener_count == 11
    assert assault.service("portal-01", "ssh").port == 2022
    assert assault.service("jump-01", "ssh").credentials_policy == "deny"
    by_service = {(a.host, a.service): a for a in assault.assertions}
    assert by_service[("portal-01", "http")].actions == ("http_request",)
    assert by_service[("legacy-01", "telnet")].actions == ("login_attempt",)


def test_schema_rejects_unknown_keys_and_bad_versions():
    base = _base_topology(2017, 8080)
    with pytest.raises(TopologyError, match="unknown key"):
        validate_topology_data({**base, "script": "print(1)"})
    with pytest.raises(TopologyError, match="topology_version"):
        validate_topology_data({**base, "topology_version": 1})
    bad_host = json.loads(json.dumps(base))
    bad_host["hosts"][0]["shell"] = True
    with pytest.raises(TopologyError, match="unknown key"):
        validate_topology_data(bad_host)
    bad_service = json.loads(json.dumps(base))
    bad_service["hosts"][0]["services"][0]["script"] = "x"
    with pytest.raises(TopologyError, match="unknown key"):
        validate_topology_data(bad_service)


def test_schema_rejects_public_loopback_and_overlapping_networks():
    base = _base_topology(2017, 8080)
    public = json.loads(json.dumps(base))
    public["networks"] = [{"name": "lab-net", "subnet": "8.8.8.0/24"}]
    public["hosts"][0]["ip"] = "8.8.8.20"
    public["hosts"][1]["ip"] = "8.8.8.30"
    with pytest.raises(TopologyError, match="RFC1918"):
        validate_topology_data(public)
    loopback = json.loads(json.dumps(base))
    loopback["networks"] = [{"name": "lab-net", "subnet": "127.0.0.0/24"}]
    loopback["hosts"][0]["ip"] = "127.0.0.20"
    loopback["hosts"][1]["ip"] = "127.0.0.30"
    with pytest.raises(TopologyError, match="RFC1918"):
        validate_topology_data(loopback)
    overlap = json.loads(json.dumps(base))
    overlap["networks"].append({"name": "second", "subnet": "10.77.10.128/25"})
    with pytest.raises(TopologyError, match="overlaps"):
        validate_topology_data(overlap)


def test_schema_rejects_bad_hosts_services_ports_banners_assertions():
    base = _base_topology(2017, 8080)
    outside = json.loads(json.dumps(base))
    outside["hosts"][0]["ip"] = "10.77.20.20"
    with pytest.raises(TopologyError, match="outside network"):
        validate_topology_data(outside)
    dup_ip = json.loads(json.dumps(base))
    dup_ip["hosts"][1]["ip"] = "10.77.10.20"
    with pytest.raises(TopologyError, match="duplicate host IP"):
        validate_topology_data(dup_ip)
    low_port = json.loads(json.dumps(base))
    low_port["hosts"][0]["services"][0]["port"] = 22
    with pytest.raises(TopologyError, match="between 1024 and 65535"):
        validate_topology_data(low_port)
    dup_port = json.loads(json.dumps(base))
    dup_port["hosts"][0]["services"][1]["port"] = 2017
    with pytest.raises(TopologyError, match="duplicate port"):
        validate_topology_data(dup_port)
    bad_service = json.loads(json.dumps(base))
    bad_service["hosts"][0]["services"][0]["name"] = "gopher"
    with pytest.raises(TopologyError, match="must be one of"):
        validate_topology_data(bad_service)
    bad_banner = json.loads(json.dumps(base))
    bad_banner["hosts"][0]["services"][0]["banner"] = "bad\r\nbanner"
    with pytest.raises(TopologyError, match="control characters"):
        validate_topology_data(bad_banner)
    bad_policy = json.loads(json.dumps(base))
    bad_policy["hosts"][0]["services"][0]["credentials_policy"] = "maybe"
    with pytest.raises(TopologyError, match="credentials_policy"):
        validate_topology_data(bad_policy)
    bad_assertion = json.loads(json.dumps(base))
    bad_assertion["assertions"] = [{"host": "web-01", "service": "ftp", "min_events": 1}]
    with pytest.raises(TopologyError, match="has no service"):
        validate_topology_data(bad_assertion)
    bad_actions = json.loads(json.dumps(base))
    bad_actions["assertions"] = [{
        "host": "web-01", "service": "http", "min_events": 1,
        "actions": ["not_an_action"],
    }]
    with pytest.raises(TopologyError, match="actions\\[0\\].*must be one of"):
        validate_topology_data(bad_actions)
    duplicate_actions = json.loads(json.dumps(base))
    duplicate_actions["assertions"] = [{
        "host": "web-01", "service": "http", "min_events": 1,
        "actions": ["http_request", "http_request"],
    }]
    with pytest.raises(TopologyError, match="duplicate action"):
        validate_topology_data(duplicate_actions)
    too_many_hosts = json.loads(json.dumps(base))
    too_many_hosts["hosts"] = []
    for index in range(9):
        too_many_hosts["hosts"].append({
            "name": f"host-{index}", "network": "lab-net", "ip": f"10.77.10.{20 + index}",
            "services": [{"name": "ssh", "port": 2017}],
        })
    with pytest.raises(TopologyError, match="at most 8 hosts"):
        validate_topology_data(too_many_hosts)


# ── K2/K3 runtime + isolation ────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_runtime_starts_multiple_hosts_on_loopback_with_same_port_and_captures():
    shared = _free_shared_port()
    http_port = _free_port("127.77.0.1")
    topology = validate_topology_data(_base_topology(shared, http_port))
    runtime = LabRuntime()
    try:
        status = await runtime.start(topology)
        assert status["running"] is True
        assert status["isolation"] == EXPECTED_ISOLATION
        assert runtime.status()["isolation"] == EXPECTED_ISOLATION
        assert len(status["listeners"]) == 3
        assert {l["bind_host"] for l in status["listeners"]} == {"127.77.0.1", "127.77.0.2"}
        assert all(l["bind_host"].startswith("127.77.0.") for l in status["listeners"])
        web_listener = next(l for l in status["listeners"] if l["host"] == "web-01" and l["service"] == "ssh")
        bastion_listener = next(l for l in status["listeners"] if l["host"] == "bastion-01")
        assert web_listener["port"] == shared == bastion_listener["port"]
        assert web_listener["bind_host"] != bastion_listener["bind_host"]

        # SSH custom banner on both hosts sharing the same custom port 2017-style.
        reader, writer = await _open("127.77.0.1", shared)
        assert (await asyncio.wait_for(reader.read(256), timeout=2.0)).startswith(b"SSH-2.0-CustomSSH_1.0")
        await _close(writer)
        reader, writer = await _open("127.77.0.2", shared)
        assert (await asyncio.wait_for(reader.read(256), timeout=2.0)).startswith(b"SSH-2.0-BastionSSH")
        await _close(writer)

        # HTTP custom server banner and host identity.
        reader, writer = await _open("127.77.0.1", http_port)
        writer.write(b"GET /admin HTTP/1.1\r\nHost: web-01.lab\r\n\r\n")
        await writer.drain()
        raw = await _read_until(reader, b"</html>")
        assert b"HTTP/1.1 200 OK" in raw
        assert b"Server: CustomHTTP/1.0" in raw
        assert b"web-01" in raw
        await _close(writer)

        await asyncio.sleep(0.2)
        events = runtime.events()
        actions = {(e["host"], e["service"], e["action"]) for e in events}
        assert ("web-01", "ssh", "service_connect") in actions
        assert ("web-01", "http", "http_request") in actions
        assert ("bastion-01", "ssh", "service_connect") in actions
        http_event = next(e for e in events if e["action"] == "http_request")
        assert http_event["virtual_ip"] == "10.77.10.20"
        assert "GET /admin HTTP/1.1" in http_event["detail"]
        assert http_event["bind_host"] == "127.77.0.1"

        evidence = runtime.evidence()
        assert evidence["warning"].startswith("Native simulation")
        assert evidence["topology"] == "unit-lab"
        assert len(evidence["events"]) == len(events)
        assertions = {f"{a['host']}/{a['service']}": a for a in evidence["assertions"]}
        assert assertions["web-01/ssh"]["passed"] is True
        assert assertions["web-01/http"]["passed"] is True

        stopped = await runtime.stop()
        assert stopped["running"] is False
        assert stopped["status"] == "completed"
        assert all(a["passed"] for a in stopped["assertions"])
        assert runtime.status()["running"] is False
        assert runtime.status()["last_run"]["events"] == len(events)
        with pytest.raises(OSError):
            await _open("127.77.0.1", shared, timeout=0.5)
    finally:
        await runtime.stop()


@pytest.mark.asyncio
async def test_runtime_telnet_ftp_banners_credentials_policy_and_no_password_capture():
    telnet_port = _free_port("127.77.0.1")
    ftp_port = _free_port("127.77.0.1")
    topology = validate_topology_data(_banner_topology(telnet_port, ftp_port))
    runtime = LabRuntime()
    try:
        await runtime.start(topology)

        reader, writer = await _open("127.77.0.1", telnet_port)
        first = await _read_until(reader, b"login:")
        assert b"TelnetBanner 1.0" in first
        writer.write(b"alice\r\n")
        await writer.drain()
        assert b"Password:" in await _read_until(reader, b"Password:")
        writer.write(b"super-secret-password\r\n")
        await writer.drain()
        prompt = await _read_until(reader, b"$ ")
        assert b"Welcome to TelnetBanner 1.0" in prompt
        writer.write(b"whoami\r\n")
        await writer.drain()
        assert b"command not found" in await _read_until(reader, b"$ ")
        await _close(writer)

        reader, writer = await _open("127.77.0.1", ftp_port)
        assert b"220 FtpBanner 2.0" in await _read_until(reader, b"\r\n")
        writer.write(b"USER bob\r\n")
        await writer.drain()
        assert b"331 Password required" in await _read_until(reader, b"\r\n")
        writer.write(b"PASS another-secret\r\n")
        await writer.drain()
        assert b"530 Login incorrect" in await _read_until(reader, b"\r\n")
        await _close(writer)

        await asyncio.sleep(0.2)
        events = runtime.events()
        telnet_login = next(e for e in events if e["action"] == "login_attempt" and e["service"] == "telnet")
        assert telnet_login["username"] == "alice"
        assert telnet_login["detail"] == "authentication accepted"
        assert any(e["action"] == "telnet_command" and e["detail"] == "whoami" for e in events)
        ftp_login = next(e for e in events if e["action"] == "login_attempt" and e["service"] == "ftp")
        assert ftp_login["username"] == "bob"
        assert ftp_login["detail"] == "authentication denied"
        blob = json.dumps(events)
        assert "super-secret-password" not in blob
        assert "another-secret" not in blob
        assert len(events) <= 500

        stopped = await runtime.stop()
        assert all(a["passed"] for a in stopped["assertions"])
    finally:
        await runtime.stop()


@pytest.mark.asyncio
async def test_assertions_filter_specific_actions_and_capture_session_metadata():
    http_port = _free_port("127.77.0.1")
    topology = validate_topology_data({
        "topology_version": 2,
        "name": "actions-lab",
        "networks": [{"name": "lab-net", "subnet": "10.77.13.0/24"}],
        "hosts": [{
            "name": "web-01", "network": "lab-net", "ip": "10.77.13.10",
            "services": [{"name": "http", "port": http_port, "banner": "TestHTTP/1.0"}],
        }],
        "assertions": [{
            "host": "web-01", "service": "http", "min_events": 1,
            "actions": ["http_request"],
        }],
    })
    runtime = LabRuntime()
    try:
        await runtime.start(topology)
        # A bare TCP connection must not satisfy an http_request checkpoint.
        reader, writer = await _open("127.77.0.1", http_port)
        await _close(writer)
        await asyncio.sleep(0.15)
        pending = runtime.status()["assertions"][0]
        assert pending["observed"] == 0
        assert pending["passed"] is False
        assert pending["actions"] == ["http_request"]

        reader, writer = await _open("127.77.0.1", http_port)
        writer.write(b"GET /admin HTTP/1.1\r\nHost: web-01\r\n\r\n")
        await writer.drain()
        assert b"HTTP/1.1 200 OK" in await _read_until(reader, b"</html>")
        await _close(writer)
        await asyncio.sleep(0.15)
        satisfied = runtime.status()["assertions"][0]
        assert satisfied["observed"] == 1
        assert satisfied["passed"] is True

        events = runtime.events()
        assert events
        assert all(e.get("session_id", "").startswith("lab-") for e in events)
        assert all(e.get("peer_port", 0) >= 1 for e in events)
        http_events = [e for e in events if e["action"] == "http_request"]
        assert len(http_events) == 1
        stopped = await runtime.stop()
        assert stopped["assertions"][0]["passed"] is True
    finally:
        await runtime.stop()


@pytest.mark.asyncio
async def test_runtime_default_banners_do_not_leak_lab_identity():
    http_port = _free_port("127.77.0.1")
    ftp_port = _free_port("127.77.0.1")
    topology = validate_topology_data({
        "topology_version": 2,
        "name": "defaults-lab",
        "networks": [{"name": "lab-net", "subnet": "10.77.12.0/24"}],
        "hosts": [{
            "name": "srv-01", "network": "lab-net", "ip": "10.77.12.10",
            "services": [
                {"name": "http", "port": http_port},
                {"name": "ftp", "port": ftp_port},
            ],
        }],
        "assertions": [
            {"host": "srv-01", "service": "http", "min_events": 1},
            {"host": "srv-01", "service": "ftp", "min_events": 1},
        ],
    })
    runtime = LabRuntime()
    try:
        await runtime.start(topology)
        reader, writer = await _open("127.77.0.1", http_port)
        writer.write(b"GET / HTTP/1.1\r\nHost: srv-01\r\n\r\n")
        await writer.drain()
        raw = await _read_until(reader, b"</html>")
        assert b"HTTP/1.1 200 OK" in raw
        assert b"X-Lab-Host" not in raw
        assert b"Kraken" not in raw
        await _close(writer)

        reader, writer = await _open("127.77.0.1", ftp_port)
        banner = await _read_until(reader, b"\r\n")
        assert banner.startswith(b"220 vsFTPd 3.0.5")
        assert b"Kraken" not in banner
        await _close(writer)
    finally:
        await runtime.stop()


@pytest.mark.asyncio
async def test_bind_failure_cleans_up_started_listeners_and_allows_retry():
    shared_port = _free_shared_port()
    http_port = _free_port("127.77.0.1")
    topology = validate_topology_data(_base_topology(shared_port, http_port))
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.77.0.2", shared_port))
    blocker.listen(1)
    runtime = LabRuntime()
    try:
        with pytest.raises(LabError, match="Cannot bind bastion-01/ssh"):
            await runtime.start(topology)
        assert runtime.running is False
        with pytest.raises(OSError):
            await _open("127.77.0.1", shared_port, timeout=0.3)
    finally:
        blocker.close()
        await runtime.stop()

    # After freeing the port the same topology starts cleanly.
    try:
        status = await runtime.start(topology)
        assert status["running"] is True
        with pytest.raises(LabError, match="already running"):
            await runtime.start(topology)
    finally:
        await runtime.stop()
    again = await runtime.stop()
    assert again["running"] is False


def test_runtime_shutdown_is_safe_when_off():
    runtime = LabRuntime()
    asyncio.run(runtime.shutdown())
    assert runtime.status()["running"] is False


# ── K4 API and persistence ───────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_lab_api_requires_auth_admin_and_runs_full_cycle(
    client, auth_headers, admin_auth_headers, db_session,
):
    from sqlalchemy import select
    from app.models.models import LabRun
    from app.services.lab_runtime import lab_runtime
    try:
        assert (await client.get("/api/v1/lab/status")).status_code == 401
        assert (await client.get("/api/v1/lab/templates")).status_code == 401

        templates = await client.get("/api/v1/lab/templates", headers=auth_headers)
        assert templates.status_code == 200
        body = templates.json()
        assert {t["name"] for t in body["templates"]} >= {"enterprise-dmz", "redteam-range"}
        assert body["limits"]["protocols"] == ["ssh", "http", "telnet", "ftp"]
        assert "http_request" in body["limits"]["assertion_actions"]
        assert body["limits"]["max_concurrent_connections"] == lab_runtime_module.MAX_CONCURRENT_CONNECTIONS
        assert body["limits"]["max_connections_per_listener"] == lab_runtime_module.MAX_CONNECTIONS_PER_LISTENER
        assert body["limits"]["max_run_seconds"] == lab_runtime_module.MAX_RUN_SECONDS
        assert body["limits"]["max_events"] == 500
        assert body["isolation"]["bind"] == "127.77.0.x loopback aliases only"
        assert body["isolation"]["outbound"] is False
        assert body["isolation"]["process_isolation"] is False

        detail = await client.get("/api/v1/lab/templates/enterprise-dmz", headers=auth_headers)
        assert detail.status_code == 200
        assert detail.json()["networks"][0]["subnet"] == "10.77.10.0/24"
        assert (await client.get("/api/v1/lab/templates/missing", headers=auth_headers)).status_code == 404

        bad = _base_topology(2017, 8080)
        bad["networks"][0]["subnet"] = "8.8.8.0/24"
        invalid = await client.post("/api/v1/lab/validate", json=bad, headers=auth_headers)
        assert invalid.status_code == 422
        assert "RFC1918" in invalid.json()["detail"]

        shared = _free_shared_port()
        http_port = _free_port("127.77.0.1")
        topology = _base_topology(shared, http_port)
        valid = await client.post("/api/v1/lab/validate", json=topology, headers=auth_headers)
        assert valid.status_code == 200
        assert valid.json()["listener_count"] == 3

        # Unsupported save_topology must fail explicitly, never be ignored.
        unsupported_save = await client.post(
            "/api/v1/lab/start",
            json={"template": "redteam-range", "save_topology": True},
            headers=admin_auth_headers,
        )
        assert unsupported_save.status_code == 422
        assert "save_topology" in unsupported_save.json()["detail"]
        assert (await client.get("/api/v1/lab/status", headers=auth_headers)).json()["running"] is False

        # Non-admin users cannot start or stop the lab.
        denied = await client.post(
            "/api/v1/lab/start", json={"topology": topology}, headers=auth_headers,
        )
        assert denied.status_code == 403
        assert (await client.post("/api/v1/lab/stop", headers=auth_headers)).status_code == 403

        started = await client.post(
            "/api/v1/lab/start", json={"topology": topology}, headers=admin_auth_headers,
        )
        assert started.status_code == 200, started.text
        started_body = started.json()
        assert started_body["running"] is True
        run_id = started_body["run_id"]

        again = await client.post(
            "/api/v1/lab/start", json={"topology": topology}, headers=admin_auth_headers,
        )
        assert again.status_code == 409
        both = await client.post(
            "/api/v1/lab/start",
            json={"template": "enterprise-dmz", "topology": topology},
            headers=admin_auth_headers,
        )
        assert both.status_code == 422
        neither = await client.post("/api/v1/lab/start", json={}, headers=admin_auth_headers)
        assert neither.status_code == 422

        reader, writer = await _open("127.77.0.1", shared)
        assert (await asyncio.wait_for(reader.read(128), timeout=2.0)).startswith(b"SSH-2.0-CustomSSH_1.0")
        await _close(writer)
        reader, writer = await _open("127.77.0.1", http_port)
        writer.write(b"GET /lab HTTP/1.1\r\nHost: web-01\r\n\r\n")
        await writer.drain()
        assert b"200 OK" in await _read_until(reader, b"</html>")
        await _close(writer)
        await asyncio.sleep(0.2)

        status = await client.get("/api/v1/lab/status", headers=auth_headers)
        assert status.status_code == 200
        assert status.json()["running"] is True
        assert status.json()["resource_usage"]["listeners"] == 3

        events = await client.get("/api/v1/lab/events?limit=50", headers=auth_headers)
        assert events.status_code == 200
        assert any(e["action"] == "http_request" for e in events.json()["events"])

        evidence = await client.get("/api/v1/lab/evidence", headers=auth_headers)
        assert evidence.status_code == 200
        assert evidence.json()["run_id"] == run_id
        assert evidence.json()["warning"].startswith("Native simulation")

        stopped = await client.post("/api/v1/lab/stop", headers=admin_auth_headers)
        assert stopped.status_code == 200
        assert stopped.json()["running"] is False
        assert all(a["passed"] for a in stopped.json()["assertions"])
        assert stopped.json()["ingested_sessions"] >= 2

        from app.models.models import AttackCommand, AttackEvent
        lab_events = (await db_session.execute(
            select(AttackEvent).where(AttackEvent.threat_tags == "lab")
        )).scalars().all()
        assert {event.sensor_type for event in lab_events} >= {"ssh", "http"}
        assert all(event.session_id.startswith("lab-") for event in lab_events)
        http_lab = next(event for event in lab_events if event.sensor_type == "http")
        http_commands = (await db_session.execute(
            select(AttackCommand.command).where(AttackCommand.event_id == http_lab.id)
        )).scalars().all()
        assert any("GET /lab" in command for command in http_commands)
        listed = await client.get("/api/v1/events/?limit=200", headers=auth_headers)
        assert listed.status_code == 200
        assert any(e["session_id"].startswith("lab-") and e["threat_tags"] == "lab"
                   for e in listed.json())

        history = await client.get("/api/v1/lab/history", headers=auth_headers)
        assert history.status_code == 200
        assert any(row["run_id"] == run_id and row["status"] == "completed"
                   for row in history.json())
        row = (await db_session.execute(
            select(LabRun).where(LabRun.run_id == run_id)
        )).scalars().first()
        assert row is not None
        assert row.mode == "native"
        assert row.status == "completed"
        assert row.finished_at is not None

        stopped_again = await client.post("/api/v1/lab/stop", headers=admin_auth_headers)
        assert stopped_again.status_code == 200
        assert stopped_again.json()["running"] is False
    finally:
        await lab_runtime.stop()


@pytest.mark.asyncio
async def test_lab_stop_queues_lab_context_outbox_for_aegis(
    client, admin_auth_headers, db_session, monkeypatch,
):
    from sqlalchemy import select
    from app.core.config import settings
    from app.models.models import Outbox
    from app.services.lab_runtime import lab_runtime

    monkeypatch.setattr(settings, "AEGIS_INGEST_ENABLED", True)
    http_port = _free_port("127.77.0.1")
    topology = {
        "topology_version": 2,
        "name": "outbox-lab",
        "networks": [{"name": "lab-net", "subnet": "10.77.14.0/24"}],
        "hosts": [{
            "name": "web-01", "network": "lab-net", "ip": "10.77.14.10",
            "services": [{"name": "http", "port": http_port}],
        }],
        "assertions": [{
            "host": "web-01", "service": "http", "min_events": 1,
            "actions": ["http_request"],
        }],
    }
    try:
        started = await client.post(
            "/api/v1/lab/start", json={"topology": topology}, headers=admin_auth_headers,
        )
        assert started.status_code == 200, started.text
        run_id = started.json()["run_id"]
        reader, writer = await _open("127.77.0.1", http_port)
        writer.write(b"GET /login HTTP/1.1\r\nHost: web-01\r\n\r\n")
        await writer.drain()
        assert b"HTTP/1.1 200 OK" in await _read_until(reader, b"</html>")
        await _close(writer)
        await asyncio.sleep(0.2)

        stopped = await client.post("/api/v1/lab/stop", headers=admin_auth_headers)
        assert stopped.status_code == 200, stopped.text
        assert stopped.json()["ingested_sessions"] == 1

        outbox = (await db_session.execute(select(Outbox))).scalars().all()
        matching = [
            row for row in outbox
            if any(
                (wire.get("raw") or {}).get("run_id") == run_id
                for wire in (row.payload or {}).get("events", [])
            )
        ]
        assert len(matching) == 1
        wire_events = matching[0].payload["events"]
        assert all(event["raw"]["context"] == "lab" for event in wire_events)
        assert all(event["raw"]["scenario_id"] == "outbox-lab" for event in wire_events)
        assert all(event["raw"]["run_id"] == run_id for event in wire_events)
        assert any("GET /login" in (event.get("process", {}).get("command_line") or "")
                   for event in wire_events)
    finally:
        await lab_runtime.stop()


# ── Containment limits: TTL, connection caps, loopback-only, reconciliation ──
def _http_topology(
    port: int, *, name: str = "single-http-lab",
    subnet: str = "10.77.15.0/24", ip: str = "10.77.15.10",
) -> dict:
    return {
        "topology_version": 2,
        "name": name,
        "networks": [{"name": "lab-net", "subnet": subnet}],
        "hosts": [{
            "name": "web-01", "network": "lab-net", "ip": ip,
            "services": [{"name": "http", "port": port, "banner": "LabHTTP/1.0"}],
        }],
        "assertions": [{
            "host": "web-01", "service": "http", "min_events": 1,
            "actions": ["http_request"],
        }],
    }


def _two_http_topology(port_a: int, port_b: int, *, name: str = "pair-http-lab") -> dict:
    return {
        "topology_version": 2,
        "name": name,
        "networks": [{"name": "lab-net", "subnet": "10.77.17.0/24"}],
        "hosts": [
            {
                "name": "web-a", "network": "lab-net", "ip": "10.77.17.10",
                "services": [{"name": "http", "port": port_a, "banner": "A/1.0"}],
            },
            {
                "name": "web-b", "network": "lab-net", "ip": "10.77.17.11",
                "services": [{"name": "http", "port": port_b, "banner": "B/1.0"}],
            },
        ],
        "assertions": [],
    }


def _free_port_on_hosts(*hosts: str) -> int:
    for port in range(21000, 22000):
        sockets = []
        try:
            for host in hosts:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.bind((host, port))
                sockets.append(sock)
            return port
        except OSError:
            continue
        finally:
            for sock in sockets:
                sock.close()
    raise RuntimeError("no shared free port found")


async def _assert_server_closed(reader: asyncio.StreamReader) -> None:
    try:
        data = await asyncio.wait_for(reader.read(16), timeout=2.0)
    except (ConnectionResetError, OSError):
        return
    assert data == b""


@pytest.mark.asyncio
async def test_runtime_ttl_auto_stops_run_and_releases_listener(monkeypatch):
    monkeypatch.setattr(lab_runtime_module, "MAX_RUN_SECONDS", 0.35)
    port = _free_port("127.77.0.1")
    topology = validate_topology_data(_http_topology(port))
    runtime = LabRuntime()
    try:
        started = await runtime.start(topology)
        assert started["resource_usage"]["max_run_seconds"] == 0.35
        assert started["resource_usage"]["deadline"] is not None
        reader, writer = await _open("127.77.0.1", port)
        writer.write(b"GET /ttl HTTP/1.1\r\nHost: web-01\r\n\r\n")
        await writer.drain()
        assert b"200 OK" in await _read_until(reader, b"</html>")
        await _close(writer)

        loop = asyncio.get_running_loop()
        deadline = loop.time() + 4.0
        while runtime.running and loop.time() < deadline:
            await asyncio.sleep(0.05)
        assert runtime.running is False
        status = runtime.status()
        assert status["last_run"]["status"] == "expired"
        assert status["resource_usage"]["connections_active"] == 0
        assert status["resource_usage"]["deadline"] is None
        assert runtime._ttl_task is None
        with pytest.raises(OSError):
            await _open("127.77.0.1", port, timeout=0.5)
        stopped = await runtime.stop()
        assert stopped["was_running"] is False
        assert stopped["last_run"]["status"] == "expired"
    finally:
        await runtime.stop()


@pytest.mark.asyncio
async def test_runtime_rejects_global_excess_connections_and_recovers(monkeypatch):
    monkeypatch.setattr(lab_runtime_module, "MAX_CONCURRENT_CONNECTIONS", 1)
    monkeypatch.setattr(lab_runtime_module, "MAX_CONNECTIONS_PER_LISTENER", 5)
    port_a = _free_port("127.77.0.1")
    port_b = _free_port("127.77.0.2")
    topology = validate_topology_data(_two_http_topology(port_a, port_b))
    runtime = LabRuntime()
    held = []
    try:
        started = await runtime.start(topology)
        assert started["resource_usage"]["max_concurrent_connections"] == 1
        _r1, w1 = await _open("127.77.0.1", port_a)
        held.append(w1)
        await asyncio.sleep(0.1)
        assert runtime.status()["resource_usage"]["connections_active"] == 1
        r2, w2 = await _open("127.77.0.2", port_b)
        held.append(w2)
        await _assert_server_closed(r2)
        await asyncio.sleep(0.1)
        usage = runtime.status()["resource_usage"]
        assert usage["connections_active"] == 1
        assert usage["connections_rejected"] >= 1
        listener_b = next(l for l in runtime.status()["listeners"] if l["host"] == "web-b")
        assert listener_b["rejected_connections"] >= 1
        assert not any(e["host"] == "web-b" for e in runtime.events())

        await _close(w1)
        held.clear()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 3.0
        while runtime.status()["resource_usage"]["connections_active"] and loop.time() < deadline:
            await asyncio.sleep(0.05)
        assert runtime.status()["resource_usage"]["connections_active"] == 0
        r3, w3 = await _open("127.77.0.2", port_b)
        w3.write(b"GET /after HTTP/1.1\r\nHost: web-b\r\n\r\n")
        await w3.drain()
        assert b"HTTP/1.1 200 OK" in await _read_until(r3, b"</html>")
        await _close(w3)
    finally:
        for writer in held:
            await _close(writer)
        await runtime.stop()


@pytest.mark.asyncio
async def test_runtime_rejects_excess_connections_on_same_listener(monkeypatch):
    monkeypatch.setattr(lab_runtime_module, "MAX_CONCURRENT_CONNECTIONS", 10)
    monkeypatch.setattr(lab_runtime_module, "MAX_CONNECTIONS_PER_LISTENER", 1)
    port_a = _free_port("127.77.0.1")
    port_b = _free_port("127.77.0.2")
    topology = validate_topology_data(_two_http_topology(port_a, port_b))
    runtime = LabRuntime()
    held = []
    try:
        await runtime.start(topology)
        _r1, w1 = await _open("127.77.0.1", port_a)
        held.append(w1)
        await asyncio.sleep(0.1)
        r2, w2 = await _open("127.77.0.1", port_a)
        held.append(w2)
        await _assert_server_closed(r2)
        await asyncio.sleep(0.1)
        usage = runtime.status()["resource_usage"]
        assert usage["connections_active"] == 1
        assert usage["connections_rejected"] >= 1
        listener_a = next(l for l in runtime.status()["listeners"] if l["host"] == "web-a")
        assert listener_a["active_connections"] == 1
        assert listener_a["rejected_connections"] >= 1
        listener_b = next(l for l in runtime.status()["listeners"] if l["host"] == "web-b")
        assert listener_b["rejected_connections"] == 0

        await _close(w1)
        held.clear()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 3.0
        while runtime.status()["resource_usage"]["connections_active"] and loop.time() < deadline:
            await asyncio.sleep(0.05)
        assert runtime.status()["resource_usage"]["connections_active"] == 0
        r3, w3 = await _open("127.77.0.1", port_a)
        w3.write(b"GET /second HTTP/1.1\r\nHost: web-a\r\n\r\n")
        await w3.drain()
        assert b"HTTP/1.1 200 OK" in await _read_until(r3, b"</html>")
        await _close(w3)
    finally:
        for writer in held:
            await _close(writer)
        await runtime.stop()


@pytest.mark.asyncio
async def test_runtime_listeners_bind_loopback_alias_only_and_no_egress_primitives():
    source = Path(lab_runtime_module.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {
        "__future__", "asyncio", "html", "uuid", "collections", "datetime", "typing",
        "loguru", "app",
    }
    forbidden_attrs = {
        "open_connection", "create_connection", "create_datagram_endpoint",
        "connect", "urlopen", "Popen", "open", "eval", "exec", "compile",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in forbidden_attrs
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in forbidden_attrs

    port = _free_port_on_hosts("127.77.0.1", "127.0.0.1")
    topology = validate_topology_data(_http_topology(
        port, name="bind-lab", subnet="10.77.18.0/24", ip="10.77.18.10",
    ))
    runtime = LabRuntime()
    try:
        await runtime.start(topology)
        sockets = [sock for server in runtime._servers for sock in (server.sockets or [])]
        assert len(sockets) == 1
        host, bound_port = sockets[0].getsockname()[:2]
        assert host.startswith("127.77.0.")
        assert bound_port == port
        assert runtime.status()["listeners"][0]["bind_host"] == "127.77.0.1"
        # Same port is not bound on the default loopback alias.
        with pytest.raises(OSError):
            await _open("127.0.0.1", port, timeout=0.5)
    finally:
        await runtime.stop()


@pytest.mark.asyncio
async def test_lab_expired_run_is_reconciled_and_ingested_once(
    client, admin_auth_headers, db_session, monkeypatch,
):
    from sqlalchemy import func, select
    from app.models.models import AttackEvent, LabRun
    from app.services.lab_runtime import lab_runtime

    monkeypatch.setattr(lab_runtime_module, "MAX_RUN_SECONDS", 0.6)
    port = _free_port("127.77.0.1")
    topology = _http_topology(
        port, name="ttl-api-lab", subnet="10.77.16.0/24", ip="10.77.16.10",
    )
    stale = LabRun(
        run_id="stale-native-run", topology_id=None, scenario_id="stale-lab",
        mode="native", status="running", evidence={"hosts": 1},
    )
    db_session.add(stale)
    await db_session.commit()
    try:
        started = await client.post(
            "/api/v1/lab/start", json={"topology": topology}, headers=admin_auth_headers,
        )
        assert started.status_code == 200, started.text
        start_body = started.json()
        run_id = start_body["run_id"]
        assert start_body["resource_usage"]["max_run_seconds"] == 0.6

        db_session.expire_all()
        stale_row = (await db_session.execute(
            select(LabRun).where(LabRun.run_id == "stale-native-run")
        )).scalars().first()
        assert stale_row.status == "aborted"
        assert stale_row.finished_at is not None
        assert stale_row.evidence["reconciled"] is True

        reader, writer = await _open("127.77.0.1", port)
        writer.write(b"GET /ttl-api HTTP/1.1\r\nHost: web-01\r\n\r\n")
        await writer.drain()
        assert b"HTTP/1.1 200 OK" in await _read_until(reader, b"</html>")
        await _close(writer)

        loop = asyncio.get_running_loop()
        deadline = loop.time() + 5.0
        while lab_runtime.running and loop.time() < deadline:
            await asyncio.sleep(0.05)
        assert lab_runtime.running is False
        assert lab_runtime.status()["last_run"]["status"] == "expired"

        db_session.expire_all()
        lab_events_before = (await db_session.execute(
            select(func.count()).select_from(AttackEvent).where(AttackEvent.threat_tags == "lab")
        )).scalar()
        stopped = await client.post("/api/v1/lab/stop", headers=admin_auth_headers)
        assert stopped.status_code == 200, stopped.text
        stop_body = stopped.json()
        assert stop_body["running"] is False
        assert stop_body["ingested_sessions"] == 1

        db_session.expire_all()
        row = (await db_session.execute(
            select(LabRun).where(LabRun.run_id == run_id)
        )).scalars().first()
        assert row.status == "expired"
        assert row.finished_at is not None
        assert row.evidence["reconciled"] is True
        assert row.evidence["ingest"]["persisted"] == 1
        lab_events_after = (await db_session.execute(
            select(func.count()).select_from(AttackEvent).where(AttackEvent.threat_tags == "lab")
        )).scalar()
        assert lab_events_after == lab_events_before + 1

        # A second stop must not duplicate the persisted session.
        again = await client.post("/api/v1/lab/stop", headers=admin_auth_headers)
        assert again.status_code == 200
        assert again.json()["running"] is False
        db_session.expire_all()
        lab_events_second = (await db_session.execute(
            select(func.count()).select_from(AttackEvent).where(AttackEvent.threat_tags == "lab")
        )).scalar()
        assert lab_events_second == lab_events_after
    finally:
        await lab_runtime.stop()


def test_lab_template_names_cannot_escape_templates_directory():
    for name in ("../enterprise-dmz", "..\\enterprise-dmz", "/etc/passwd",
                 "enterprise-dmz/../redteam-range", "", "..", "a b"):
        with pytest.raises(TopologyError, match="invalid template name"):
            load_template(name)
    assert load_template("enterprise-dmz").name == "enterprise-dmz"


@pytest.mark.asyncio
async def test_runtime_http_head_timeout_blocks_trickle_and_incomplete_head(monkeypatch):
    monkeypatch.setattr(lab_runtime_module, "HTTP_HEAD_TIMEOUT", 0.3)
    port = _free_port("127.77.0.1")
    topology = validate_topology_data(_http_topology(port, name="trickle-lab"))
    runtime = LabRuntime()
    try:
        await runtime.start(topology)
        reader, writer = await _open("127.77.0.1", port)
        writer.write(b"G")
        await writer.drain()
        await asyncio.sleep(0.1)
        writer.write(b"E")
        await writer.drain()
        await _assert_server_closed(reader)
        await _close(writer)
        status = runtime.status()
        assert status["resource_usage"]["connections_active"] == 0
        events = runtime.events()
        assert any(e["action"] == "tcp_probe" and e["detail"] == "incomplete HTTP head" for e in events)
        assert not any(e["action"] == "http_request" for e in events)
        assert status["assertions"][0]["observed"] == 0
        assert status["assertions"][0]["passed"] is False
    finally:
        await runtime.stop()


@pytest.mark.asyncio
async def test_runtime_http_escapes_host_os_html():
    port = _free_port("127.77.0.1")
    topology = validate_topology_data({
        "topology_version": 2,
        "name": "escape-lab",
        "networks": [{"name": "lab-net", "subnet": "10.77.19.0/24"}],
        "hosts": [{
            "name": "web-01", "network": "lab-net", "ip": "10.77.19.10",
            "os": "<script>alert(1)</script>",
            "services": [{"name": "http", "port": port}],
        }],
        "assertions": [],
    })
    runtime = LabRuntime()
    try:
        await runtime.start(topology)
        reader, writer = await _open("127.77.0.1", port)
        writer.write(b"GET / HTTP/1.1\r\nHost: web-01\r\n\r\n")
        await writer.drain()
        raw = await _read_until(reader, b"</html>")
        await _close(writer)
        assert b"<script>" not in raw
        assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in raw
    finally:
        await runtime.stop()


@pytest.mark.asyncio
async def test_runtime_stop_cancels_active_connections_and_allows_restart():
    port = _free_port("127.77.0.1")
    topology = validate_topology_data(_http_topology(port, name="stop-lab"))
    runtime = LabRuntime()
    writer = None
    try:
        await runtime.start(topology)
        reader, writer = await _open("127.77.0.1", port)
        writer.write(b"G")
        await writer.drain()
        await asyncio.sleep(0.1)
        assert runtime.status()["resource_usage"]["connections_active"] == 1
        stopped = await runtime.stop()
        assert stopped["was_running"] is True
        await _assert_server_closed(reader)
        await _close(writer)
        writer = None
        assert runtime.status()["resource_usage"]["connections_active"] == 0
        assert runtime._client_tasks == set()
        restarted = await runtime.start(topology)
        assert restarted["running"] is True
    finally:
        if writer is not None:
            await _close(writer)
        await runtime.stop()


@pytest.mark.asyncio
async def test_lab_api_declares_no_guest_isolation_and_managed_vm_reason(
    client, auth_headers,
):
    templates = await client.get("/api/v1/lab/templates", headers=auth_headers)
    assert templates.status_code == 200
    body = templates.json()
    isolation = body["isolation"]
    assert isolation["process_isolation"] is False
    assert isolation["guest_isolation"] is False
    assert isolation["network_namespace_isolation"] is False
    assert isolation["filesystem_isolation"] is False
    assert isolation["shared_host_loopback"] is True
    assert isolation["cpu_ram_storage_limits"] is False
    assert body["limits"]["max_http_head_seconds"] == lab_runtime_module.HTTP_HEAD_TIMEOUT
    assert "snapshot" in isolation["reset"]
    assert isolation == EXPECTED_ISOLATION
    status = await client.get("/api/v1/lab/status", headers=auth_headers)
    assert status.status_code == 200
    assert status.json()["isolation"]["guest_isolation"] is False
    assert "No guest VM/container" in status.json()["warning"]
    assert "Not a substitute for a VM-backed high-interaction sandbox" in status.json()["warning"]


@pytest.mark.asyncio
async def test_lab_start_and_running_status_report_full_non_isolation_boundary(
    client, admin_auth_headers,
):
    from app.services.lab_runtime import lab_runtime

    port = _free_port("127.77.0.1")
    topology = _http_topology(
        port, name="isolation-boundary-lab", subnet="10.77.21.0/24", ip="10.77.21.10",
    )
    try:
        started = await client.post(
            "/api/v1/lab/start", json={"topology": topology}, headers=admin_auth_headers,
        )
        assert started.status_code == 200, started.text
        start_body = started.json()
        assert start_body["running"] is True
        assert start_body["isolation"] == EXPECTED_ISOLATION
        for field in (
            "guest_isolation", "process_isolation", "network_namespace_isolation",
            "filesystem_isolation", "cpu_ram_storage_limits", "outbound", "routing",
        ):
            assert start_body["isolation"][field] is False
        assert start_body["isolation"]["shared_host_loopback"] is True
        assert start_body["warning"].startswith("Native simulation")
        assert "No guest VM/container" in start_body["warning"]
        assert "Not a substitute for a VM-backed high-interaction sandbox" in start_body["warning"]

        running = await client.get("/api/v1/lab/status", headers=admin_auth_headers)
        assert running.status_code == 200
        running_body = running.json()
        assert running_body["running"] is True
        assert running_body["isolation"] == EXPECTED_ISOLATION
        assert running_body["warning"] == start_body["warning"]
        assert running_body["resource_usage"]["listeners"] == 1
    finally:
        await lab_runtime.stop()
