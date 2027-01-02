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


def _normalize_status(data: dict[str, Any]) -> dict[str, Any]:
    """Never let an unreachable Docker daemon look like an available controller.

    The controller reports ``available=true`` as long as it can answer, even
    when every container state is ``unknown`` because the daemon or proxy is
    unreachable.  Present that condition as unavailable with an explicit error.
    """
    services = data.get("services")
    if not isinstance(services, list) or not services:
        return data
    states = [
        item.get("state") for item in services if isinstance(item, dict)
    ]
    if states and all(state == "unknown" for state in states):
        normalized = dict(data)
        normalized["available"] = False
        normalized["mode"] = "unknown"
        normalized.setdefault(
            "error", "Activation controller cannot reach the Docker daemon."
        )
        return normalized
    return data


async def get_activation_status() -> dict[str, Any]:
    try:
        return _normalize_status(await _call("GET", "/status"))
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
