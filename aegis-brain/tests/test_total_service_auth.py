from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.core import deps
from app.core.config import settings


@pytest.mark.asyncio
async def test_kraken_service_key_is_accepted(monkeypatch):
    monkeypatch.setattr(settings, "KRAKEN_INGEST_KEY", "service-key-123")
    user = await deps.get_current_user_or_kraken_service(
        authorization=None, x_api_key="service-key-123", request=None, db=None,
    )
    assert user.id is None
    assert user.username == "kraken-service"
    assert user.role == "service"


@pytest.mark.asyncio
async def test_kraken_service_key_rejects_wrong_or_unconfigured_key(monkeypatch):
    monkeypatch.setattr(settings, "KRAKEN_INGEST_KEY", "service-key-123")
    with pytest.raises(HTTPException) as exc:
        await deps.get_current_user_or_kraken_service(
            authorization=None, x_api_key="wrong", request=None, db=None,
        )
    assert exc.value.status_code == 403

    monkeypatch.setattr(settings, "KRAKEN_INGEST_KEY", "")
    with pytest.raises(HTTPException) as exc:
        await deps.get_current_user_or_kraken_service(
            authorization=None, x_api_key="anything", request=None, db=None,
        )
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_requests_without_service_key_keep_user_authentication(monkeypatch):
    monkeypatch.setattr(settings, "KRAKEN_INGEST_KEY", "service-key-123")
    request = SimpleNamespace(cookies={})
    with pytest.raises(HTTPException) as exc:
        await deps.get_current_user_or_kraken_service(
            authorization=None, x_api_key=None, request=request, db=None,
        )
    assert exc.value.status_code == 401
