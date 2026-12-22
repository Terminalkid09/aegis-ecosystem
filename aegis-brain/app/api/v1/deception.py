"""Read-only deception view and delegated SSO for the Kraken microservice.

Kraken remains a separate service with its own database, users and session.
This module only exposes the minimum the Aegis console needs:

* a read-only overview of the events/alerts/incidents that originated there;
* a one-minute, single-use assertion that the browser can exchange at Kraken
  for a local Kraken session.

No Kraken-specific operation (sensors, sandbox, plugins, credentials) is
duplicated here. The assertion is signed with a dedicated key, not with the
Aegis access-token key.
"""
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
from urllib.parse import urlsplit
from uuid import uuid4

import jwt
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import log_audit
from app.core.config import settings
from app.core.origin import same_origin
from app.core.deps import get_current_user
from app.database.connection import get_db
from app.database.models import Alert, Incident, SiemEvent, User
from app.services import siem_store

router = APIRouter(tags=["Deception"])

KRAKEN_SSO_ISSUER = "aegis-brain"
KRAKEN_SSO_AUDIENCE = "kraken"
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _allowed_origin(request: Request) -> Optional[str]:
    """Return the normalized browser Origin when ALLOWED_ORIGINS permits it.

    The console can be served from a different origin than PUBLIC_BASE_URL
    (for example http://localhost:13000 during local development). Pointing SSO
    at PUBLIC_BASE_URL would send that browser to the Caddy local CA on
    https://aegis.local, which it does not trust. Only an explicitly allowed
    origin is reflected; arbitrary Origin headers are ignored.
    """
    raw = (request.headers.get("origin") or "").strip()
    if not raw or len(raw) > 512 or any(ch in raw for ch in "\r\n\x00 \t"):
        return None
    try:
        origin = urlsplit(raw)
        port = origin.port
    except ValueError:
        return None
    scheme = origin.scheme.lower()
    if scheme not in ("http", "https") or not origin.hostname:
        return None
    if origin.username or origin.password:
        return None
    if origin.path not in ("", "/") or origin.query or origin.fragment:
        return None
    default_port = 443 if scheme == "https" else 80
    origin_port = port or default_port
    # The local console may be served on a public host:port not listed in
    # ALLOWED_ORIGINS (e.g. http://localhost:13000 via the frontend proxy).
    # Reflect only the request's own validated origin; cross-origin stays blocked.
    if same_origin(request, raw):
        host = origin.hostname.lower()
        if ":" in host:
            host = f"[{host}]"
        netloc = host if port in (None, default_port) else f"{host}:{port}"
        return f"{scheme}://{netloc}"
    for item in (settings.ALLOWED_ORIGINS or "").split(","):
        item = item.strip().rstrip("/")
        if not item:
            continue
        try:
            allowed = urlsplit(item)
            allowed_port = allowed.port
        except ValueError:
            continue
        allowed_scheme = allowed.scheme.lower()
        if allowed_scheme not in ("http", "https") or not allowed.hostname:
            continue
        if allowed_scheme == scheme and (allowed_port or default_port) == origin_port:
            same_host = origin.hostname.lower() == allowed.hostname.lower()
            loopback = (origin.hostname in _LOOPBACK_HOSTS
                        and allowed.hostname in _LOOPBACK_HOSTS)
            if same_host or loopback:
                host = origin.hostname.lower()
                if ":" in host:
                    host = f"[{host}]"
                netloc = host if port in (None, default_port) else f"{host}:{port}"
                return f"{scheme}://{netloc}"
    return None


@router.get("/overview")
async def kraken_overview(
    hours: int = Query(24, ge=1, le=720),
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Kraken-originated data, read-only, already normalised by ingest."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    events = await siem_store.query_events(
        db,
        since=since,
        filters={"source_type": "kraken"},
        limit=limit,
    )

    event_count = int(await db.scalar(
        select(func.count(SiemEvent.id)).where(
            SiemEvent.source_type == "kraken",
            SiemEvent.time >= since,
        )
    ) or 0)
    unique_ips = int(await db.scalar(
        select(func.count(func.distinct(SiemEvent.src_ip))).where(
            SiemEvent.source_type == "kraken",
            SiemEvent.time >= since,
            SiemEvent.src_ip.is_not(None),
        )
    ) or 0)

    alert_rows = (await db.execute(
        select(Alert)
        .where(Alert.event_type == "DECEPTION", Alert.timestamp >= since)
        .order_by(Alert.timestamp.desc())
        .limit(limit)
    )).scalars().all()
    open_alerts = int(await db.scalar(
        select(func.count(Alert.id)).where(
            Alert.event_type == "DECEPTION",
            Alert.is_resolved.is_(False),
        )
    ) or 0)

    incident_rows = (await db.execute(
        select(Incident)
        .where(Incident.title.ilike("[KRAKEN]%"))
        .order_by(Incident.updated_at.desc())
        .limit(limit)
    )).scalars().all()

    return {
        "hours": hours,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "available": True,
        "sso_enabled": bool(settings.KRAKEN_SSO_ENABLED),
        "kraken_ui": "/kraken/",
        "stats": {
            "events": event_count,
            "unique_source_ips": unique_ips,
            "deception_alerts": len(alert_rows),
            "open_deception_alerts": open_alerts,
            "incidents": len(incident_rows),
        },
        "events": events["items"],
        "alerts": [
            {
                "id": a.id,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                "severity": a.severity,
                "description": a.description,
                "process_name": a.process_name,
                "is_resolved": a.is_resolved,
            }
            for a in alert_rows
        ],
        "incidents": [
            {
                "id": i.id,
                "title": i.title,
                "severity": i.severity,
                "status": i.status,
                "created_at": i.created_at.isoformat() if i.created_at else None,
                "updated_at": i.updated_at.isoformat() if i.updated_at else None,
            }
            for i in incident_rows
        ],
    }


@router.post("/token")
async def issue_kraken_sso_token(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Issue a short-lived assertion for the browser's Kraken login exchange."""
    if not settings.KRAKEN_SSO_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Kraken SSO is not enabled",
        )
    secret = (settings.KRAKEN_SSO_SECRET or "").strip()
    if len(secret) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Kraken SSO is not configured",
        )

    now = datetime.now(timezone.utc)
    jti = str(uuid4())
    ttl = max(15, min(int(settings.KRAKEN_SSO_TTL_SECONDS), 300))
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": (user.role or "user").lower(),
        "iss": KRAKEN_SSO_ISSUER,
        "aud": KRAKEN_SSO_AUDIENCE,
        "iat": now,
        "exp": now + timedelta(seconds=ttl),
        "jti": jti,
    }
    token = jwt.encode(payload, secret, algorithm="HS256")

    await log_audit(
        db,
        action="kraken_sso_token_issued",
        resource="kraken",
        resource_id=jti,
        user_id=user.id,
        username=user.username,
        details={"ttl_seconds": ttl, "audience": KRAKEN_SSO_AUDIENCE},
        ip_address=request.client.host if request.client else None,
    )
    # Same-origin when the calling console is an allowed origin (the frontend
    # nginx proxies /kraken/ to Kraken), otherwise fall back to PUBLIC_BASE_URL.
    public_base = (
        _allowed_origin(request)
        or (settings.PUBLIC_BASE_URL or "").strip().rstrip("/")
    )
    return {
        "token": token,
        "expires_in": ttl,
        "audience": KRAKEN_SSO_AUDIENCE,
        "sso_url": f"{public_base}/kraken/sso" if public_base else "/kraken/sso",
    }
