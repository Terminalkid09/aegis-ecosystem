from datetime import datetime, timedelta, timezone
import uuid

import pytest
from httpx import AsyncClient, ASGITransport

from app.main import app
from app.database.connection import get_db
from app.database.models import OSINTReport, User
from app.core.security import create_access_token, hash_password
from app.services import osint_service


@pytest.mark.asyncio
async def test_cached_ip_returned(monkeypatch, db_session):
    suffix = uuid.uuid4().hex
    user = User(
        username=f"n1-{suffix}",
        email=f"n1-{suffix}@test",
        password_hash=hash_password("pass"),
        role="user",
        active=True,
    )
    db_session.add(user)
    db_session.add(
        OSINTReport(
            query="1.1.1.1",
            source="ip",
            data={"cached": True},
            cached_until=datetime.now(timezone.utc) + timedelta(hours=1),
        )
    )
    await db_session.commit()
    await db_session.refresh(user)

    class MockAsyncClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, *args, **kwargs):
            raise AssertionError("Should use cache")

    monkeypatch.setattr(osint_service.httpx, "AsyncClient", MockAsyncClient)
    token, _, _ = create_access_token(str(user.id), user.role)

    async def override_get_db():
        yield db_session
    app.dependency_overrides[get_db] = override_get_db

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        headers = {"Authorization": f"Bearer {token}"}
        r = await client.get("/api/v1/osint/ip/1.1.1.1", headers=headers)

    app.dependency_overrides.clear()

    assert r.status_code == 200
    assert r.json()["cached"] is True


async def _auth_client(db_session):
    suffix = uuid.uuid4().hex
    user = User(
        username=f"osint-{suffix}",
        email=f"osint-{suffix}@test",
        password_hash=hash_password("pass"),
        role="admin",
        active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    token, _, _ = create_access_token(str(user.id), user.role)

    async def override_get_db():
        yield db_session
    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    return AsyncClient(transport=transport, base_url="http://test"), {
        "Authorization": f"Bearer {token}",
    }


@pytest.mark.asyncio
async def test_extended_feeds_status_requires_auth_and_never_exposes_keys(db_session, monkeypatch, tmp_path):
    (tmp_path / "feodo_ip.csv").write_text("dst_ip,port,status\n198.51.100.9,443,online\n", encoding="utf-8")
    monkeypatch.setattr("app.services.osint_extended.settings.OSINT_LOCAL_FEED_DIR", str(tmp_path))
    monkeypatch.setattr("app.services.osint_extended.settings.OSINT_SPAMHAUS_DNSBL_ENABLED", False)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as anon:
        r = await anon.get("/api/v1/osint/feeds/status")
    assert r.status_code == 401

    client, headers = await _auth_client(db_session)
    try:
        r = await client.get("/api/v1/osint/feeds/status", headers=headers)
    finally:
        await client.aclose()
        app.dependency_overrides.clear()
    assert r.status_code == 200
    body = r.json()
    assert body["providers"] == {
        "virustotal": False, "abuseipdb": False, "shodan": False,
        "urlscan": False, "otx": False,
    }
    assert body["local_first"] is True
    assert body["extended"]["local_feeds"]["status"] == "ok"
    assert body["extended"]["local_feeds"]["files"] == 1
    assert "api_key" not in str(body).lower() and "secret" not in str(body).lower()


@pytest.mark.asyncio
async def test_cve_lookup_local_first_and_validation(db_session, monkeypatch, tmp_path):
    (tmp_path / "nvd_cve.json").write_text(
        '{"vulnerabilities": [{"cve": {"id": "CVE-2024-1234", "descriptions": [{"value": "test"}]}}]}',
        encoding="utf-8",
    )
    monkeypatch.setattr("app.services.osint_extended.settings.OSINT_LOCAL_FEED_DIR", str(tmp_path))
    monkeypatch.setattr("app.services.osint_extended.settings.OSINT_NVD_ONLINE_ENABLED", False)
    client, headers = await _auth_client(db_session)
    try:
        bad = await client.get("/api/v1/osint/cve/not-a-cve", headers=headers)
        found = await client.get("/api/v1/osint/cve/cve-2024-1234", headers=headers)
        missing = await client.get("/api/v1/osint/cve/CVE-2099-99999", headers=headers)
    finally:
        await client.aclose()
        app.dependency_overrides.clear()
    assert bad.status_code == 400
    assert found.status_code == 200 and found.json()["found"] is True
    assert found.json()["source"] == "local_nvd_feed"
    assert missing.status_code == 200 and missing.json()["found"] is False
