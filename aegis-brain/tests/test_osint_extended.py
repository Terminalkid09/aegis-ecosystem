"""Local-first extended OSINT: feeds, CVE, URLScan/OTX and DNSBL."""
from __future__ import annotations

import json
import socket

import pytest

from app.core.config import settings
from app.services import osint_extended, osint_service, sentinelx


def _write_feeds(tmp_path):
    (tmp_path / "feodo_c2.csv").write_text(
        "first_seen,dst_ip,dst_port,c2_status,malware\n"
        "2026-12-01,203.0.113.9,443,online,QakBot\n",
        encoding="utf-8",
    )
    (tmp_path / "spamhaus_local.txt").write_text("198.51.100.77\n", encoding="utf-8")
    (tmp_path / "feodo_domains.json").write_text(
        json.dumps([{"domain": "malicious.example", "malware": "QakBot"}]),
        encoding="utf-8",
    )
    (tmp_path / "circl_passive.json").write_text(
        json.dumps([{"ip": "192.0.2.44", "domain": "context.example", "malicious": False}]),
        encoding="utf-8",
    )
    (tmp_path / "nvd_cve.json").write_text(
        json.dumps([{
            "id": "CVE-2026-12345",
            "descriptions": [{"lang": "en", "value": "Test CVE from local NVD feed"}],
            "severity": "HIGH",
        }]),
        encoding="utf-8",
    )
    return tmp_path


def test_local_feeds_parse_and_match(monkeypatch, tmp_path):
    _write_feeds(tmp_path)
    monkeypatch.setattr(settings, "OSINT_LOCAL_FEED_DIR", str(tmp_path))
    data = osint_extended.load_local_feeds()
    assert data["status"] == "ok"
    assert set(data["ips"]) == {"203.0.113.9", "198.51.100.77", "192.0.2.44"}
    assert "malicious.example" in data["domains"]
    assert "context.example" in data["domains"]

    ip_match = osint_extended.local_feed_match_ip("203.0.113.9")
    assert ip_match["matched"] is True
    assert ip_match["records"][0]["kind"] == "feodo"
    assert ip_match["records"][0]["malicious"] is True

    context_match = osint_extended.local_feed_match_ip("192.0.2.44")
    assert context_match["matched"] is True
    assert context_match["records"][0]["malicious"] is False

    domain_match = osint_extended.local_feed_match_domain("MALICIOUS.EXAMPLE")
    assert domain_match["matched"] is True
    assert domain_match["records"][0]["malicious"] is True

    cve = osint_extended.lookup_local_cve("cve-2026-12345")
    assert cve["found"] is True
    assert cve["feed"]["severity"] == "HIGH"
    assert osint_extended.lookup_local_cve("bad")["error"] == "invalid_cve_id"
    assert osint_extended.lookup_local_cve("CVE-2026-99999")["found"] is False


def test_local_feed_errors_are_explicit_and_do_not_crash(monkeypatch, tmp_path):
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(settings, "OSINT_LOCAL_FEED_DIR", str(tmp_path))
    data = osint_extended.load_local_feeds()
    assert data["status"] == "error"
    assert data["errors"][0]["name"] == "broken.json"
    assert data["errors"][0]["error"] == "JSONDecodeError"


@pytest.mark.asyncio
async def test_fetch_ip_includes_local_feed_only_on_match(monkeypatch, tmp_path):
    _write_feeds(tmp_path)
    monkeypatch.setattr(settings, "OSINT_LOCAL_FEED_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "OSINT_SPAMHAUS_DNSBL_ENABLED", False)
    for attr in ("SHODAN_API_KEY", "ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY",
                 "URLSCAN_API_KEY", "OTX_API_KEY"):
        monkeypatch.setattr(settings, attr, "")

    async def no_key(db, name):
        return ""

    monkeypatch.setattr(osint_service, "_provider_key", no_key)

    matched = await osint_service.fetch_ip_info("203.0.113.9")
    assert matched["provider_status"] == {
        "shodan": "api_key_not_configured",
        "abuseipdb": "api_key_not_configured",
        "virustotal": "api_key_not_configured",
        "local_feeds": "ok",
    }
    assert matched["sources"]["local_feeds"]["matched"] is True
    assert matched["extended_sources"]["local_feeds"]["matched"] is True
    assert matched["extended_sources"]["urlscan"]["status"] == "api_key_not_configured"

    verdict = sentinelx.evaluate_ip_report("203.0.113.9", matched)
    assert verdict["label"] == "malicious"
    assert verdict["source"] == "local_feeds"
    assert verdict["coverage"]["extended"]["malicious_signal"] is True
    assert verdict["provenance"]["providers"]["local_feeds"] == "ok"
    assert verdict["evidence"]["local_feeds"]["malicious"] is True
    assert "extended/local OSINT source" in verdict["rationale"]

    # No match: legacy keys stay exact and no local_feeds source is injected.
    clean = await osint_service.fetch_ip_info("203.0.113.200")
    assert clean["provider_status"] == {
        "shodan": "api_key_not_configured",
        "abuseipdb": "api_key_not_configured",
        "virustotal": "api_key_not_configured",
    }
    assert clean["extended_sources"]["local_feeds"]["matched"] is False
    v_clean = sentinelx.evaluate_ip_report("203.0.113.200", clean)
    assert v_clean["label"] == "unknown"


@pytest.mark.asyncio
async def test_fetch_domain_uses_local_feed_and_keeps_legacy_when_clean(monkeypatch, tmp_path):
    _write_feeds(tmp_path)
    monkeypatch.setattr(settings, "OSINT_LOCAL_FEED_DIR", str(tmp_path))
    for attr in ("VIRUSTOTAL_API_KEY", "URLSCAN_API_KEY", "OTX_API_KEY"):
        monkeypatch.setattr(settings, attr, "")

    def dns_failure(host):
        raise OSError("offline")

    monkeypatch.setattr(socket, "gethostbyname", dns_failure)

    async def no_key(db, name):
        return ""

    monkeypatch.setattr(osint_service, "_provider_key", no_key)
    data = await osint_service.fetch_domain_info("malicious.example")
    assert data["provider_status"] == {
        "dns": "resolve_failed",
        "virustotal": "api_key_not_configured",
        "local_feeds": "ok",
    }
    verdict = sentinelx.evaluate_domain_report("malicious.example", data)
    assert verdict["label"] == "malicious"
    assert verdict["source"] == "local_feeds"
    assert verdict["provenance"]["providers"]["local_feeds"] == "ok"

    clean = await osint_service.fetch_domain_info("clean.example")
    assert clean["provider_status"] == {
        "dns": "resolve_failed",
        "virustotal": "api_key_not_configured",
    }
    assert sentinelx.evaluate_domain_report("clean.example", clean)["label"] == "unknown"


def test_spamhaus_dnsbl_classification_and_evaluation(monkeypatch):
    listed = osint_extended.spamhaus_dnsbl_query(
        "8.8.8.8", resolver=lambda q: ("dnsbl.spamhaus.org", [], ["127.0.0.4"])
    )
    assert listed["listed"] is True
    assert listed["codes"] == ["127.0.0.4"]
    clean = osint_extended.spamhaus_dnsbl_query(
        "8.8.8.8", resolver=lambda q: (_ for _ in ()).throw(socket.gaierror("nxdomain"))
    )
    assert clean["listed"] is False
    private = osint_extended.spamhaus_dnsbl_query("10.0.0.1", resolver=lambda q: "127.0.0.2")
    assert private["listed"] is False and private["skipped"] == "non_global_ip"

    data = {
        "fetched_at": sentinelx.datetime.now(sentinelx.timezone.utc).isoformat(),
        "sources": {
            "virustotal": {"error": "api_key_not_configured"},
            "abuseipdb": {"error": "api_key_not_configured"},
            "shodan": {"error": "api_key_not_configured"},
            "spamhaus_dnsbl": {"listed": True, "codes": ["127.0.0.4"]},
        },
    }
    verdict = sentinelx.evaluate_ip_report("8.8.8.8", data)
    assert verdict["label"] == "malicious"
    assert verdict["source"] == "spamhaus_dnsbl"
    assert verdict["provenance"]["providers"]["spamhaus_dnsbl"] == "ok"


@pytest.mark.asyncio
async def test_urlscan_and_otx_adapters_validate_and_fail_closed():
    class FakeResp:
        def __init__(self, status, body):
            self.status_code = status
            self._body = body

        def json(self):
            return self._body

    class FakeClient:
        def __init__(self, response):
            self.response = response

        async def get(self, *args, **kwargs):
            return self.response

    urlscan = await osint_extended.urlscan_lookup(
        FakeClient(FakeResp(200, {"results": [
            {"verdicts": {"overall": {"malicious": True}}},
            {"verdicts": {"overall": {"malicious": False, "score": 10}}},
        ]})),
        "203.0.113.9", "ip", "key",
    )
    assert urlscan == {"total": 2, "malicious": 1, "suspicious": 0, "scope": "ip"}
    otx = await osint_extended.otx_lookup(
        FakeClient(FakeResp(200, {"pulse_info": {"count": 6}, "reputation": 42})),
        "203.0.113.9", "ip", "key",
    )
    assert otx["pulses"] == 6
    assert otx["reputation"] == 42

    rate = await osint_extended.urlscan_lookup(
        FakeClient(FakeResp(429, {})), "203.0.113.9", "ip", "key",
    )
    assert rate == {"error": "rate_limited", "status": 429}
    malformed = await osint_extended.otx_lookup(
        FakeClient(FakeResp(200, {"pulse_info": {"count": "many"}})),
        "203.0.113.9", "ip", "key",
    )
    assert malformed == {"error": "malformed_response"}
    missing = await osint_extended.urlscan_lookup(
        FakeClient(FakeResp(200, {})), "203.0.113.9", "ip", "",
    )
    assert missing == {"error": "api_key_not_configured"}

    data = {
        "fetched_at": sentinelx.datetime.now(sentinelx.timezone.utc).isoformat(),
        "sources": {
            "virustotal": {"error": "rate_limited", "status": 429},
            "abuseipdb": {"error": "api_key_not_configured"},
            "shodan": {"error": "api_key_not_configured"},
            "urlscan": urlscan,
            "otx": otx,
        },
    }
    verdict = sentinelx.evaluate_ip_report("8.8.8.8", data)
    assert verdict["label"] == "malicious"
    assert verdict["source"] == "urlscan"
    assert verdict["provenance"]["providers"]["urlscan"] == "ok"
    assert verdict["provenance"]["providers"]["otx"] == "ok"
    assert verdict["coverage"]["extended"]["malicious_signal"] is True
    assert verdict["degraded"] is True
