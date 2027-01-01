"""Telegram delivery: bounded retry, outage classification and token redaction."""
import logging
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.services import app_settings, integration_settings, telegram_notifier

FAKE_TOKEN = "123456:FAKE-TOKEN"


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
        item = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(item, Exception):
            raise item
        return item


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    telegram_notifier.invalidate_cache()
    telegram_notifier._known_chats.clear()
    monkeypatch.setattr(telegram_notifier, "_RETRY_BASE_DELAY_S", 0.0)
    logging.getLogger("aegis.telegram").propagate = True
    yield
    telegram_notifier.invalidate_cache()
    telegram_notifier._known_chats.clear()


async def _set_chat(db):
    await app_settings.set_value(db, "telegram.chat_id", "555111")
    await db.flush()
    telegram_notifier.invalidate_cache()


def _patch_token():
    return patch.object(
        integration_settings, "get_key", new=AsyncMock(return_value=FAKE_TOKEN),
    )


@pytest.mark.asyncio
async def test_transient_503_is_retried_once_then_delivered(db_session, caplog):
    await _set_chat(db_session)
    fake = _HttpClient([
        _Resp(503, text="temporarily unavailable"),
        _Resp(200, data={"ok": True, "result": {"message_id": 777}}),
    ])
    with _patch_token(), patch("httpx.AsyncClient", lambda *a, **k: fake), \
         caplog.at_level(logging.ERROR, logger="aegis.telegram"):
        result = await telegram_notifier.send_test_message(db_session)
    assert result["ok"] is True and result["delivered"] is True
    assert result["provider_message_id"] == "777"
    assert len(fake.posts) == 2
    assert "attempt 1/2" in caplog.text


@pytest.mark.asyncio
async def test_429_retry_is_bounded_and_redacted(db_session, caplog):
    await _set_chat(db_session)
    fake = _HttpClient([
        _Resp(429, text=f"Too Many Requests for bot{FAKE_TOKEN}"),
        _Resp(429, text=f"Too Many Requests for bot{FAKE_TOKEN}"),
        _Resp(429, text="should never be requested"),
    ])
    with _patch_token(), patch("httpx.AsyncClient", lambda *a, **k: fake), \
         caplog.at_level(logging.ERROR, logger="aegis.telegram"):
        result = await telegram_notifier.send_test_message(db_session)
    assert result["ok"] is False and result["delivered"] is False
    assert result["error_code"] == "rate_limited" and result["retryable"] is True
    assert len(fake.posts) == 2  # initial + one bounded retry, no storm
    assert FAKE_TOKEN not in result["error"]
    assert FAKE_TOKEN not in caplog.text
    assert "attempt 2/2" in caplog.text


@pytest.mark.asyncio
async def test_timeout_once_then_success_is_delivered(db_session):
    await _set_chat(db_session)
    fake = _HttpClient([
        httpx.ReadTimeout(f"timeout bot{FAKE_TOKEN}"),
        _Resp(200, data={"ok": True, "result": {"message_id": 778}}),
    ])
    with _patch_token(), patch("httpx.AsyncClient", lambda *a, **k: fake):
        result = await telegram_notifier.send_test_message(db_session)
    assert result["ok"] is True and result["provider_message_id"] == "778"
    assert len(fake.posts) == 2


@pytest.mark.asyncio
async def test_400_still_falls_back_to_plain_text_without_extra_retry(db_session):
    await _set_chat(db_session)
    fake = _HttpClient([
        _Resp(400, text="can't parse entities"),
        _Resp(200, data={"ok": True, "result": {"message_id": 779}}),
    ])
    with _patch_token(), patch("httpx.AsyncClient", lambda *a, **k: fake):
        result = await telegram_notifier.send_test_message(db_session)
    assert result["ok"] is True and len(fake.posts) == 2
    assert "parse_mode" in fake.posts[0]["json"]
    assert "parse_mode" not in fake.posts[1]["json"]
