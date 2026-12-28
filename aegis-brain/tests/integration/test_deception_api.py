import jwt
import pytest
from fastapi import status

from app.core.config import settings


@pytest.mark.asyncio
async def test_overview_is_read_only_and_available(client, user_auth_headers):
    response = await client.get("/api/v1/deception/overview", headers=user_auth_headers)
    assert response.status_code == status.HTTP_200_OK
    body = response.json()
    assert body["available"] is True
    assert body["kraken_ui"] == "/kraken/"
    assert set(body["stats"]) == {
        "events", "unique_source_ips", "deception_alerts",
        "open_deception_alerts", "incidents",
    }
    assert isinstance(body["events"], list)


@pytest.mark.asyncio
async def test_sso_token_requires_the_dedicated_secret(client, user_auth_headers, monkeypatch):
    monkeypatch.setattr(settings, "KRAKEN_SSO_ENABLED", True)
    monkeypatch.setattr(settings, "KRAKEN_SSO_SECRET", "x" * 40)
    monkeypatch.setattr(settings, "KRAKEN_SSO_TTL_SECONDS", 30)
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "https://aegis.local/")

    response = await client.post("/api/v1/deception/token", headers=user_auth_headers)
    assert response.status_code == status.HTTP_200_OK
    body = response.json()
    assert body["expires_in"] == 30
    assert body["sso_url"] == "https://aegis.local/kraken/sso"

    claims = jwt.decode(
        body["token"],
        "x" * 40,
        algorithms=["HS256"],
        audience="kraken",
        issuer="aegis-brain",
    )
    assert claims["role"] == "user"
    assert claims["username"] == "testuser"
    assert claims["jti"]


@pytest.mark.asyncio
async def test_sso_url_falls_back_to_relative_when_public_base_is_empty(
    client, user_auth_headers, monkeypatch
):
    monkeypatch.setattr(settings, "KRAKEN_SSO_ENABLED", True)
    monkeypatch.setattr(settings, "KRAKEN_SSO_SECRET", "x" * 40)
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "")

    response = await client.post("/api/v1/deception/token", headers=user_auth_headers)
    assert response.status_code == status.HTTP_200_OK
    assert response.json()["sso_url"] == "/kraken/sso"


@pytest.mark.asyncio
async def test_sso_url_uses_allowed_browser_origin_and_loopback_alias(
    client, user_auth_headers, monkeypatch
):
    monkeypatch.setattr(settings, "KRAKEN_SSO_ENABLED", True)
    monkeypatch.setattr(settings, "KRAKEN_SSO_SECRET", "x" * 40)
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "https://aegis.local:18443")
    monkeypatch.setattr(
        settings, "ALLOWED_ORIGINS", "https://aegis.local:18443,http://localhost:13000"
    )

    local = await client.post(
        "/api/v1/deception/token",
        headers={**user_auth_headers, "Origin": "http://localhost:13000"},
    )
    assert local.status_code == status.HTTP_200_OK
    assert local.json()["sso_url"] == "http://localhost:13000/kraken/sso"

    loopback = await client.post(
        "/api/v1/deception/token",
        headers={**user_auth_headers, "Origin": "http://127.0.0.1:13000"},
    )
    assert loopback.status_code == status.HTTP_200_OK
    assert loopback.json()["sso_url"] == "http://127.0.0.1:13000/kraken/sso"


@pytest.mark.asyncio
async def test_sso_url_ignores_disallowed_or_malformed_origin(
    client, user_auth_headers, monkeypatch
):
    monkeypatch.setattr(settings, "KRAKEN_SSO_ENABLED", True)
    monkeypatch.setattr(settings, "KRAKEN_SSO_SECRET", "x" * 40)
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "https://aegis.local")
    monkeypatch.setattr(settings, "ALLOWED_ORIGINS", "https://aegis.local")

    for bad_origin in (
        "https://evil.example",
        "https://aegis.local.evil.example",
        "http://aegis.local",
        "https://aegis.local:8443",
        "https://aegis.local/path",
        "null",
    ):
        response = await client.post(
            "/api/v1/deception/token",
            headers={**user_auth_headers, "Origin": bad_origin},
        )
        assert response.status_code == status.HTTP_200_OK, bad_origin
        assert response.json()["sso_url"] == "https://aegis.local/kraken/sso", bad_origin


@pytest.mark.asyncio
async def test_sso_token_is_refused_when_not_configured(client, user_auth_headers, monkeypatch):
    monkeypatch.setattr(settings, "KRAKEN_SSO_ENABLED", False)
    monkeypatch.setattr(settings, "KRAKEN_SSO_SECRET", None)

    response = await client.post("/api/v1/deception/token", headers=user_auth_headers)
    assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
