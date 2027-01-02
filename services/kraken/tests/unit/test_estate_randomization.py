"""Per-instance randomized decoy estate, persistence, consistency and UI hooks."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from app.api.v1.endpoints import deception
from app.services import attacker_view, deception_hardware
from honeypot import identity
from honeypot.estate import generate_estate, harden_estate


def _obsidian_estate() -> dict:
    return generate_estate()


def test_generate_estate_is_random_and_self_consistent():
    first = _obsidian_estate()
    second = _obsidian_estate()
    assert first["estate_id"] != second["estate_id"]
    assert first["vm"]["password"] != second["vm"]["password"]
    assert first["redis"]["requirepass"] != second["redis"]["requirepass"]
    assert first["redis"]["masterauth"] != second["redis"]["requirepass"]
    assert first["vm"]["hardware"]["nic_mac"] != second["vm"]["hardware"]["nic_mac"]
    assert first["domain"] != "acme.local"
    assert first["hosts"]["smb"] != "FILESERVER01"
    assert len(first["vm"]["password"]) >= 16

    domain = first["domain"]
    for key in (
        "ssh", "http", "ftp", "telnet", "smtp", "mysql", "redis", "rdp",
        "http_secondary", "dc", "vault",
    ):
        assert first["hosts"][key].endswith(f".{domain}")
    assert first["vm"]["fqdn"] == first["hosts"]["rdp"]
    assert first["vm"]["domain"] == domain
    assert first["netbios_domain"]
    assert first["vm"]["hardware"]["system_product"] in first["vm"]["hardware_summary"]
    assert first["vm"]["hardware"]["cpu_model"] in first["vm"]["hardware_summary"]
    assert first["redis"]["requirepass"] and len(first["redis"]["requirepass"]) >= 16
    assert first["vm"]["password"] and len(first["vm"]["password"]) >= 16
    harden_estate(first)


def test_estate_persists_reloads_and_seed_is_deterministic(tmp_path, monkeypatch):
    original = identity.current()
    original_path = identity.estate_path()
    target = tmp_path / "estate" / "deception_estate.json"
    monkeypatch.setenv("KRAKEN_ESTATE_PATH", str(target))
    try:
        first = identity.reset_estate(seed="unit-test-seed", path=target)
        assert target.is_file()
        stored = json.loads(target.read_text(encoding="utf-8"))
        assert stored["estate_id"] == first["estate_id"]
        if os.name != "nt":
            assert (target.stat().st_mode & 0o777) == 0o600
        identity._ESTATE = None  # force a fresh read from disk
        reloaded = identity.reload(path=target)
        assert reloaded == json.loads(json.dumps(first))
        assert identity.DOMAIN == first["domain"]
        assert identity.HOSTNAMES["ssh"] == first["hosts"]["ssh"]

        again = identity.reset_estate(seed="unit-test-seed", path=target)
        assert again == first
        other = identity.reset_estate(seed="another-seed", path=target)
        assert other["estate_id"] != first["estate_id"]
        assert other["vm"]["password"] != first["vm"]["password"]
    finally:
        identity.apply_estate(original, persist=True, path=original_path)
        identity.reload(path=original_path)


@pytest.mark.asyncio
async def test_sync_from_api_accepts_estate_and_fails_closed_on_forbidden(
    tmp_path, monkeypatch
):
    original = identity.current()
    original_path = identity.estate_path()
    target = tmp_path / "synced-estate.json"
    monkeypatch.setenv("KRAKEN_ESTATE_PATH", str(target))
    synced = generate_estate()

    class FakeResponse:
        def __init__(self, status: int, payload: dict | None = None):
            self.status_code = status
            self._payload = payload or {}

        def json(self):
            return self._payload

    class FakeClient:
        response = FakeResponse(200, synced)

        def __init__(self, **_kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, _url, headers=None):
            assert headers and "X-Internal-API-Key" in headers
            return self.response

    monkeypatch.setattr("httpx.AsyncClient", FakeClient)
    try:
        installed = await identity.sync_from_api(
            "http://api.test/api/v1", {"X-Internal-API-Key": "internal-test"}, retries=1
        )
        assert installed["estate_id"] == synced["estate_id"]
        assert target.is_file()
        assert identity.current()["estate_id"] == synced["estate_id"]

        FakeClient.response = FakeResponse(403)
        with pytest.raises(identity.EstateError, match="HTTP 403"):
            await identity.sync_from_api(
                "http://api.test/api/v1", {"X-Internal-API-Key": "bad"}, retries=1
            )
    finally:
        identity.apply_estate(original, persist=True, path=original_path)
        identity.reload(path=original_path)


def test_attacker_view_and_camouflage_are_built_from_active_estate():
    estate = identity.current()
    os_profile = estate["os"]
    hosts = estate["hosts"]
    views = {view["sensor"]: view for view in attacker_view.sensor_views()}
    assert set(views) == {
        "ssh", "http", "ftp", "telnet", "smb", "rdp", "smtp", "mysql", "redis",
    }
    for sensor, view in views.items():
        assert view["hostname"] == hosts[sensor]
    assert os_profile["ssh"] in " ".join(views["ssh"]["what_attacker_sees"])
    assert os_profile["baseline"] in " ".join(views["ssh"]["what_attacker_sees"])
    assert estate["http"]["server_banner"] in " ".join(views["http"]["what_attacker_sees"])
    assert estate["ftp"]["finance_file"] in " ".join(views["ftp"]["what_attacker_sees"])
    assert hosts["telnet"] in " ".join(views["telnet"]["what_attacker_sees"])
    smb = estate["smb"]
    assert smb["server_name"] in " ".join(views["smb"]["what_attacker_sees"])
    assert smb["share_name"] in views["smb"]["role"]
    assert estate["netbios_domain"] in " ".join(views["smb"]["what_attacker_sees"])
    assert estate["smtp"]["hostname"] in " ".join(views["smtp"]["what_attacker_sees"])
    assert estate["mysql"]["version"] in " ".join(views["mysql"]["what_attacker_sees"])
    assert estate["mysql"]["placeholder_db"] in " ".join(views["mysql"]["what_attacker_sees"])
    assert estate["redis"]["version"] in " ".join(views["redis"]["what_attacker_sees"])

    rows = {row["sensor"]: row for row in deception.sensor_camouflage()}
    assert set(rows) == set(views)
    serialized = json.dumps(rows, ensure_ascii=False)
    assert "acme.local" not in serialized
    assert "FILESERVER01" not in serialized
    for secret in (
        estate["vm"]["password"],
        estate["redis"]["requirepass"],
        estate["redis"]["masterauth"],
    ):
        assert secret not in serialized
    assert estate["mysql"]["version"] in rows["mysql"]["response_model"]
    assert estate["redis"]["version"] in rows["redis"]["response_model"]
    assert smb["server_name"] in rows["smb"]["response_model"]
    assert smb["share_name"] in rows["smb"]["response_model"]
    assert estate["domain"] in rows["http"]["response_model"]
    summary = deception_hardware.hardware_summary()
    assert estate["vm"]["hardware"]["system_product"] in summary
    assert estate["vm"]["hardware"]["cpu_model"] in summary


def test_operator_and_events_ui_wire_new_panels_without_embedding_secrets():
    root = Path(__file__).resolve().parents[2]
    dashboard_html = (root / "app" / "templates" / "dashboard.html").read_text(encoding="utf-8")
    dashboard_js = (root / "app" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
    events_html = (root / "app" / "templates" / "events.html").read_text(encoding="utf-8")
    events_js = (root / "app" / "static" / "js" / "events.js").read_text(encoding="utf-8")
    assert "operator-view-panel" in dashboard_html
    for marker in ("operator-view-body", "operator-view-reload"):
        assert marker in dashboard_html
        assert marker in dashboard_js
    assert "api/v1/ops/deception/operator-view" in dashboard_js
    assert "secrets_included" in dashboard_js
    assert "excluded_fields" in dashboard_js
    assert "credentials-summary-panel" in events_html
    for marker in ("credentials-summary-body", "credentials-summary-reload"):
        assert marker in events_html
        assert marker in events_js
    for marker in ("api/v1/events/credentials/summary", "api/v1/export/sessions/", "export-session-btn"):
        assert marker in events_js
    assert events_js.count("escapeHtml(") > 10
    assert "requirepass" not in dashboard_js + events_js
    assert "masterauth" not in dashboard_js + events_js
