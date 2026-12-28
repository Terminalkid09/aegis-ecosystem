"""Structured Telegram test endpoint: delivery fields, classification, audit, redaction."""
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from sqlalchemy import select

from app.database.models import AuditLog
from app.services import app_settings, integration_settings, telegram_notifier

FAKE_TOKEN = "123456:FAKE-TOKEN"


def _patch_token():
    return patch.object(
        integration_settings, "get_key",
        new=AsyncMock(return_value=FAKE_TOKEN),
    )


@pytest.fixture(autouse=True)
def _reset_notifier_state():
    telegram_notifier.invalidate_cache()
    telegram_notifier._known_chats.clear()
    yield
    telegram_notifier.invalidate_cache()
    telegram_notifier._known_chats.clear()


class _Resp:
    def __init__(self, status_code, text="ok", data=None):
        self.status_code = status_code
        self.text = text
        self._data = data

    def json(self):
        if self._data is None:
            raise ValueError("no json body")
        return self._data


class _HttpClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.posts = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def post(self, url, json=None):
        self.posts.append({"url": url, "json": json})
        if len(self.responses) > 1:
            return self.responses.pop(0)
        return self.responses[0]


async def _set_chat(db, chat_id="555111"):
    await app_settings.set_value(db, "telegram.chat_id", chat_id)
    await db.flush()
    telegram_notifier.invalidate_cache()


@pytest.mark.asyncio
async def test_telegram_test_success_exposes_delivery_fields_and_audit(
    client, admin_auth_headers, db_session,
):
    await _set_chat(db_session)
    fake = _HttpClient([
        _Resp(200, data={"ok": True, "result": {"message_id": 123}}),
    ])
    with _patch_token(), patch("httpx.AsyncClient", lambda *a, **k: fake):
        response = await client.post(
            "/api/v1/telegram/test", headers=admin_auth_headers,
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "sent"
    assert body["detail"] == "Check your Telegram chat."
    assert body["delivered"] is True
    assert body["provider_message_id"] == "123"
    assert body["error_code"] is None
    assert body["retryable"] is False
    assert FAKE_TOKEN not in response.text

    audit = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "telegram_test")
        .order_by(AuditLog.id.desc())
    )).scalars().first()
    assert audit is not None
    assert audit.resource == "telegram"
    assert audit.details == {
        "delivered": True,
        "provider_message_id": "123",
        "error_code": None,
        "retryable": False,
    }
    assert FAKE_TOKEN not in str(audit.details)


@pytest.mark.asyncio
async def test_telegram_test_rate_limit_returns_structured_502_and_redacts_token(
    client, admin_auth_headers, db_session,
):
    await _set_chat(db_session)
    fake = _HttpClient([
        _Resp(429, text=f"Too Many Requests for bot{FAKE_TOKEN}"),
    ])
    with _patch_token(), patch("httpx.AsyncClient", lambda *a, **k: fake):
        response = await client.post(
            "/api/v1/telegram/test", headers=admin_auth_headers,
        )
    assert response.status_code == 502, response.text
    body = response.json()
    assert "429" in body["detail"]
    assert body["delivered"] is False
    assert body["provider_message_id"] is None
    assert body["error_code"] == "rate_limited"
    assert body["retryable"] is True
    assert FAKE_TOKEN not in response.text

    audit = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "telegram_test")
        .order_by(AuditLog.id.desc())
    )).scalars().first()
    assert audit is not None
    assert audit.details["delivered"] is False
    assert audit.details["error_code"] == "rate_limited"
    assert audit.details["retryable"] is True
    assert FAKE_TOKEN not in str(audit.details)


@pytest.mark.asyncio
async def test_telegram_test_400_falls_back_to_plain_text_and_keeps_message_id(
    db_session,
):
    await _set_chat(db_session)
    fake = _HttpClient([
        _Resp(400, text="can't parse entities"),
        _Resp(200, data={"ok": True, "result": {"message_id": 456}}),
    ])
    with _patch_token(), patch("httpx.AsyncClient", lambda *a, **k: fake):
        result = await telegram_notifier.send_test_message(db_session)
    assert result["ok"] is True
    assert result["delivered"] is True
    assert result["provider_message_id"] == "456"
    assert result["error_code"] is None
    assert len(fake.posts) == 2
    assert fake.posts[0]["json"].get("parse_mode") == "HTML"
    assert "parse_mode" not in fake.posts[1]["json"]


@pytest.mark.asyncio
async def test_telegram_test_timeout_is_retryable_and_redacts_exception(
    db_session, monkeypatch,
):
    await _set_chat(db_session)
    failing = AsyncMock(side_effect=httpx.ReadTimeout(f"timeout bot{FAKE_TOKEN}"))
    monkeypatch.setattr(telegram_notifier, "_send", failing)
    with _patch_token():
        result = await telegram_notifier.send_test_message(db_session)
    assert result["ok"] is False
    assert result["delivered"] is False
    assert result["provider_message_id"] is None
    assert result["error_code"] == "timeout"
    assert result["retryable"] is True
    assert FAKE_TOKEN not in result["error"]


@pytest.mark.asyncio
async def test_telegram_test_missing_token_is_structured(db_session):
    await _set_chat(db_session)
    with patch.object(
        integration_settings, "get_key", new=AsyncMock(return_value=None),
    ):
        result = await telegram_notifier.send_test_message(db_session)
    assert result["ok"] is False
    assert result["delivered"] is False
    assert result["error_code"] == "token_missing"
    assert result["retryable"] is False
    assert "bot token missing" in result["error"]


@pytest.mark.parametrize("status_code,code,retryable", [
    (400, "invalid_request", False),
    (401, "unauthorized", False),
    (403, "forbidden", False),
    (404, "not_found", False),
    (418, "client_error", False),
    (429, "rate_limited", True),
    (500, "provider_unavailable", True),
    (503, "provider_unavailable", True),
])
def test_telegram_failure_status_classification(status_code, code, retryable):
    assert telegram_notifier._failure_from_status(status_code) == (code, retryable)


def test_telegram_failure_timeout_has_no_timezone_dependency():
    start = datetime.now(timezone.utc)
    assert start.tzinfo is not None
    assert telegram_notifier._failure_from_exception(
        httpx.ConnectTimeout("connect timeout")
    ) == ("timeout", True)
    assert telegram_notifier._failure_from_exception(
        httpx.ConnectError("connection refused")
    ) == ("network_error", True)
