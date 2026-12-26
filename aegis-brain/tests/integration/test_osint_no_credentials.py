"""OSINT no-credential path: explicit provider errors, no fabricated verdict."""
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.database.models import OSINTReport
from app.services.sentinelx import evaluate_ip_report

pytestmark = pytest.mark.asyncio


async def test_osint_ip_without_provider_keys_is_explicitly_unknown(
    client, db_session, admin_auth_headers, user_auth_headers, monkeypatch
):
    for attr in (
        "SHODAN_API_KEY", "ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY",
    ):
        monkeypatch.setattr(settings, attr, "")
    ip = f"198.51.100.{uuid.uuid4().int % 200 + 1}"

    anonymous = await client.get(f"/api/v1/osint/ip/{ip}")
    assert anonymous.status_code == 401

    response = await client.get(
        f"/api/v1/osint/ip/{ip}", headers=admin_auth_headers
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["cached"] is False
    data = body["data"]
    assert data["target"] == ip
    assert data["provider_status"] == {
        "shodan": "api_key_not_configured",
        "abuseipdb": "api_key_not_configured",
        "virustotal": "api_key_not_configured",
    }
    for source in ("shodan", "abuseipdb", "virustotal"):
        assert data["sources"][source] == {"error": "api_key_not_configured"}

    verdict = evaluate_ip_report(ip, data)
    assert verdict["label"] == "unknown"
    assert verdict["degraded"] is True
    assert verdict["coverage"]["complete"] is False
    assert verdict["provenance"]["providers"] == {
        "shodan": "api_key_not_configured",
        "abuseipdb": "api_key_not_configured",
        "virustotal": "api_key_not_configured",
    }

    row = (await db_session.execute(
        select(OSINTReport).where(
            OSINTReport.query == ip, OSINTReport.source == "ip",
        )
    )).scalars().first()
    assert row is not None
    remaining = (row.cached_until - datetime.now(timezone.utc)).total_seconds()
    assert 0 < remaining <= 120
