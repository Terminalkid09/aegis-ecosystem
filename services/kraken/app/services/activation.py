"""Client for the internal Kraken activation controller.

All calls stay inside the private Compose network and authenticate with the
shared internal API key. The controller owns container lifecycle; the Kraken
API only validates the operator role and relays the requested mode.
"""
from __future__ import annotations

from typing import Any

import httpx
from loguru import logger

from app.core.config import settings


class ActivationUnavailable(RuntimeError):
    """The controller is unreachable or rejected the activation request."""


async def _call(method: str, path: str, json: dict | None = None) -> dict[str, Any]:
    url = f"{settings.KRAKEN_ACTIVATION_URL.rstrip('/')}{path}"
    headers = {"X-Internal-API-Key": settings.INTERNAL_API_KEY}
    try:
        async with httpx.AsyncClient(timeout=settings.KRAKEN_ACTIVATION_TIMEOUT_S) as client:
            response = await client.request(method, url, json=json, headers=headers)
    except httpx.HTTPError as exc:
        logger.warning("Kraken activation controller unreachable: {}", exc)
        raise ActivationUnavailable("Kraken activation controller is unavailable.") from exc
    if response.status_code >= 400:
        detail = "Kraken activation controller rejected the request."
        try:
            body = response.json()
            if isinstance(body, dict) and body.get("detail"):
                detail = str(body["detail"])
        except ValueError:
            pass
        logger.warning("Kraken activation controller returned {}: {}", response.status_code, detail)
        raise ActivationUnavailable(detail)
    try:
        data = response.json()
    except ValueError as exc:
        raise ActivationUnavailable("Kraken activation controller returned invalid data.") from exc
    if not isinstance(data, dict):
        raise ActivationUnavailable("Kraken activation controller returned invalid data.")
    return data


async def get_activation_status() -> dict[str, Any]:
    try:
        return await _call("GET", "/status")
    except ActivationUnavailable as exc:
        return {
            "available": False,
            "mode": "unknown",
            "services": [],
            "resource_cost": {},
            "error": str(exc),
        }


async def set_activation_mode(mode: str) -> dict[str, Any]:
    return await _call("POST", "/activate", json={"mode": mode})
