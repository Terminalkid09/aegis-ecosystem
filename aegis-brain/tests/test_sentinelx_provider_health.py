"""SentinelX provider health: configured/unknown/ok/error from cached reports."""
from datetime import datetime, timedelta, timezone
import uuid

import pytest

from app.core.config import settings
from app.database.models import OSINTReport

pytestmark = pytest.mark.asyncio


def _report(source, data, created_at):
    return OSINTReport(
        query=f"health-{uuid.uuid4().hex}",
        source=source,
        data=data,
        cached_until=created_at + timedelta(hours=1),
        created_at=created_at,
    )


async def test_provider_health_reports_missing_and_unknown_without_calls(
    client, db_session, user_auth_headers, monkeypatch,
):
    monkeypatch.setattr(settings, "VIRUSTOTAL_API_KEY", "test-vt-key")
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", "")
    monkeypatch.setattr(settings, "SHODAN_API_KEY", "")
    anonymous = await client.get("/api/v1/sentinelx/rules")
    assert anonymous.status_code == 401

    response = await client.get(
        "/api/v1/sentinelx/rules", headers=user_auth_headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["providers"] == {
        "virustotal": True, "abuseipdb": False, "shodan": False,
    }
    health = body["provider_health"]
    assert set(health) == {"virustotal", "abuseipdb", "shodan", "dns"}

    vt = health["virustotal"]
    assert vt["provider"] == "virustotal"
    assert vt["configured"] is True
    assert vt["requires_key"] is True
    assert vt["status"] == "unknown"
    assert vt["last_checked_at"] is None
    assert vt["last_success_at"] is None
    assert vt["last_error"] is None
    assert vt["timeout_s"] == 10.0

    for name in ("abuseipdb", "shodan"):
        item = health[name]
        assert item["configured"] is False
        assert item["status"] == "missing"
        assert item["last_error"] == "api_key_not_configured"
        assert item["last_success_at"] is None

    dns = health["dns"]
    assert dns["configured"] is True
    assert dns["requires_key"] is False
    assert dns["status"] == "unknown"
    assert dns["timeout_s"] == 2.0
    assert "test-vt-key" not in response.text


async def test_provider_health_uses_latest_check_and_last_success(
    client, db_session, admin_auth_headers, monkeypatch,
):
    for attr in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "SHODAN_API_KEY"):
        monkeypatch.setattr(settings, attr, "configured")
    now = datetime.now(timezone.utc)
    old = now - timedelta(minutes=30)
    middle = now - timedelta(minutes=10)
    recent = now - timedelta(minutes=1)
    db_session.add_all([
        _report("ip", {"sources": {
            "virustotal": {"malicious": 0, "harmless": 10},
            "abuseipdb": {"error": "rate_limited", "status": 429},
            "shodan": {"org": "Example"},
        }}, old),
        _report("domain", {"sources": {
            "dns": {"resolved_ip": "198.51.100.10"},
            "virustotal": {"malicious": 0, "harmless": 5},
        }}, old),
        _report("ip", {"sources": {
            "virustotal": {"error": "provider_error", "status": 503},
            "abuseipdb": {"abuseConfidenceScore": 0},
            "shodan": {"error": "auth_error", "status": 401},
        }}, middle),
        _report("domain", {"sources": {
            "dns": {"error": "resolve_failed"},
            "virustotal": {"error": "provider_error", "status": 503},
        }}, recent),
    ])
    await db_session.commit()

    response = await client.get(
        "/api/v1/sentinelx/rules", headers=admin_auth_headers,
    )
    assert response.status_code == 200, response.text
    health = response.json()["provider_health"]

    vt = health["virustotal"]
    assert vt["configured"] is True
    assert vt["status"] == "provider_error"
    assert vt["last_error"] == "provider_error"
    assert datetime.fromisoformat(vt["last_checked_at"]) == recent
    assert datetime.fromisoformat(vt["last_success_at"]) == old

    abuse = health["abuseipdb"]
    assert abuse["status"] == "ok"
    assert abuse["last_error"] is None
    assert datetime.fromisoformat(abuse["last_checked_at"]) == middle
    assert datetime.fromisoformat(abuse["last_success_at"]) == middle

    shodan = health["shodan"]
    assert shodan["status"] == "auth_error"
    assert shodan["last_error"] == "auth_error"
    assert datetime.fromisoformat(shodan["last_checked_at"]) == middle
    assert datetime.fromisoformat(shodan["last_success_at"]) == old

    dns = health["dns"]
    assert dns["status"] == "resolve_failed"
    assert dns["last_error"] == "resolve_failed"
    assert datetime.fromisoformat(dns["last_checked_at"]) == recent
    assert datetime.fromisoformat(dns["last_success_at"]) == old


async def test_unconfigured_provider_is_missing_even_with_old_success(
    client, db_session, admin_auth_headers, monkeypatch,
):
    for attr in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "SHODAN_API_KEY"):
        monkeypatch.setattr(settings, attr, "")
    old = datetime.now(timezone.utc) - timedelta(minutes=5)
    db_session.add(_report("ip", {"sources": {
        "virustotal": {"malicious": 0, "harmless": 10},
        "abuseipdb": {"abuseConfidenceScore": 0},
        "shodan": {"org": "Example"},
    }}, old))
    await db_session.commit()

    response = await client.get(
        "/api/v1/sentinelx/rules", headers=admin_auth_headers,
    )
    assert response.status_code == 200, response.text
    health = response.json()["provider_health"]
    for name in ("virustotal", "abuseipdb", "shodan"):
        item = health[name]
        assert item["configured"] is False
        assert item["status"] == "missing"
        assert item["last_error"] == "api_key_not_configured"
        assert datetime.fromisoformat(item["last_success_at"]) == old


async def test_provider_health_exposes_explicit_badges_and_lab_only_status(
    client, db_session, user_auth_headers, monkeypatch,
):
    for attr in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "SHODAN_API_KEY"):
        monkeypatch.setattr(settings, attr, "")
    response = await client.get("/api/v1/sentinelx/rules", headers=user_auth_headers)
    assert response.status_code == 200, response.text
    body = response.json()
    health = body["provider_health"]
    for name in ("virustotal", "abuseipdb", "shodan"):
        assert health[name]["badge"] == "blocked"
        assert health[name]["degraded"] is True
        assert health[name]["note"].startswith("BLOCKED:")
    status = body["osint_status"]
    assert status["mode"] == "lab-only"
    assert status["badge"] == "LAB-ONLY"
    assert status["degraded"] is True
    assert set(status["blocked"]) == {"virustotal", "abuseipdb", "shodan"}
    assert "no production claim" in status["note"]


async def test_configured_unused_provider_is_unverified_not_live_ok(
    client, db_session, admin_auth_headers, monkeypatch,
):
    for attr in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "SHODAN_API_KEY"):
        monkeypatch.setattr(settings, attr, "configured")
    response = await client.get("/api/v1/sentinelx/rules", headers=admin_auth_headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["provider_health"]["virustotal"]["badge"] == "unverified"
    assert body["provider_health"]["virustotal"]["note"].startswith("UNVERIFIED:")
    assert body["osint_status"]["badge"] == "DEGRADED"
    assert "virustotal" in body["osint_status"]["unverified"]
