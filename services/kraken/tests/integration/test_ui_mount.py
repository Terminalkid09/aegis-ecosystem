import pytest

from app.core.config import settings


@pytest.mark.asyncio
async def test_login_uses_public_base_path_and_local_assets(client, monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_BASE_PATH", "/kraken")
    response = await client.get("/login")
    assert response.status_code == 200
    html = response.text
    assert '<base href="/kraken/" />' in html
    assert "static/vendor/tailwind.js" in html
    assert "cdn.tailwindcss.com" not in html
    assert "<script>" not in html
    assert "onclick=" not in html


@pytest.mark.asyncio
async def test_login_page_has_brand_icon_and_title(client, monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_BASE_PATH", "/kraken")
    response = await client.get("/login")
    assert response.status_code == 200
    html = response.text
    assert "static/favicon.svg" in html
    assert "<title>Kraken</title>" in html
    assert "static/css/app.css" in html
    icon = await client.get("/static/favicon.svg")
    assert icon.status_code == 200
    assert "image/svg+xml" in icon.headers["content-type"]


@pytest.mark.asyncio
async def test_sso_landing_keeps_fixed_kraken_title(client, monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_BASE_PATH", "/kraken")
    response = await client.get("/sso")
    assert response.status_code == 200
    assert "<title>Kraken</title>" in response.text


@pytest.mark.asyncio
async def test_analysis_requires_session(client):
    response = await client.get("/analysis", follow_redirects=False)
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_sso_landing_is_served_without_a_session(client, monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_BASE_PATH", "/kraken")
    response = await client.get("/sso")
    assert response.status_code == 200
    assert 'src="static/js/sso.js"' in response.text
    assert "<script>" not in response.text
