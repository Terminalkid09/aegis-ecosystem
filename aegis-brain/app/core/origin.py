"""Origin checks shared by the CSRF middleware and delegated SSO.

The console can be exposed on a public host:port that is not in ALLOWED_ORIGINS
(for example http://localhost:13000 with the frontend proxy). Browsers set Host
and Origin to the same public origin; accepting only that exact (scheme, host,
port) pair keeps cross-origin CSRF blocked while allowing same-origin calls.
"""
from __future__ import annotations

from urllib.parse import urlsplit

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _origin_parts(value: str):
    try:
        u = urlsplit(value.strip())
        scheme = u.scheme.lower()
        if scheme not in ("http", "https") or not u.hostname:
            return None
        if u.username or u.password or u.path not in ("", "/") or u.query or u.fragment:
            return None
        port = u.port or (443 if scheme == "https" else 80)
        return scheme, u.hostname.lower(), port
    except ValueError:
        return None


def same_origin(request, origin: str) -> bool:
    """True when Origin matches this request's external origin behind a proxy.

    X-Forwarded-Proto is preserved by the trusted proxy; Host comes from the
    request itself (never from a client-supplied X-Forwarded-Host).
    """
    proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    if not proto:
        proto = (request.url.scheme or "").lower()
    host = (request.headers.get("host") or "").strip()
    if proto not in ("http", "https") or not host:
        return False
    if any(ch in host for ch in "\r\n\t ,"):
        return False

    request_origin = _origin_parts(f"{proto}://{host}")
    browser_origin = _origin_parts(origin or "")
    if not request_origin or not browser_origin:
        return False
    if request_origin[0] != browser_origin[0] or request_origin[2] != browser_origin[2]:
        return False
    if request_origin[1] == browser_origin[1]:
        return True
    return (request_origin[1] in _LOOPBACK_HOSTS
            and browser_origin[1] in _LOOPBACK_HOSTS)
