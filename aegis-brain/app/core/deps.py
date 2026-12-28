import hmac
from types import SimpleNamespace
from fastapi import Header, HTTPException, status, Depends, Request
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.config import settings
from app.core.security import decode_access_token, is_token_blacklisted
from app.database.connection import get_db
from app.database.models import User
from sqlalchemy import func, select


def require_roles(*roles: str):
    """Create a dependency for endpoints that mutate SOC state."""
    allowed = {role.lower() for role in roles}

    async def _dependency(user=Depends(get_current_user)):
        if (user.role or "user").lower() not in allowed:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user

    return _dependency


# M7 Fase 8: matrice ruoli → permessi. I ruoli legacy restano validi:
# "user" legge come viewer; le restrizioni esistenti NON si allentano qui,
# i nuovi endpoint usano require_perm. Enforcement completo viewer/auditor
# read-only sugli endpoint legacy = hardening Fase 10 (suite congelata).
async def count_active_admins(db: AsyncSession) -> int:
    """Numero di admin attivi, usato dal guard last-admin condiviso."""
    result = await db.execute(
        select(func.count(User.id)).where(User.role == "admin", User.active == True)
    )
    return int(result.scalar() or 0)


ROLE_PERMISSIONS = {
    "viewer": frozenset({"read"}),
    "user": frozenset({"read"}),  # legacy = viewer
    "auditor": frozenset({"read", "audit"}),
    "responder": frozenset({"read", "respond"}),
    "analyst": frozenset({"read", "audit", "respond", "triage", "deploy", "rules"}),
    "admin": frozenset({"read", "audit", "respond", "triage", "deploy", "rules", "manage"}),
}

KNOWN_ROLES = tuple(ROLE_PERMISSIONS)


def has_perm(role: str | None, perm: str) -> bool:
    """True se il ruolo ha il permesso (sconosciuto = niente). Puro."""
    return perm in ROLE_PERMISSIONS.get((role or "").lower(), frozenset())


def require_perm(*perms: str):
    """Dependency: basta UNO dei permessi elencati."""
    wanted = set(perms)

    async def _dependency(user=Depends(get_current_user)):
        role = (user.role or "user").lower()
        if not (ROLE_PERMISSIONS.get(role, frozenset()) & wanted):
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user

    return _dependency


def _extract_token(authorization: Optional[str], request: Request) -> Optional[str]:
    """Extract JWT from Authorization header or httpOnly cookie."""
    if authorization and authorization.startswith("Bearer "):
        return authorization[7:]
    cookie_token = request.cookies.get("aegis_token")
    if cookie_token:
        return cookie_token
    return None


async def _validate_token(token: str, db: AsyncSession) -> User:
    """Decode + blacklist-check + load user from a JWT."""
    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    jti = payload.get("jti")
    if await is_token_blacklisted(jti):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token revoked")

    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload")

    result = await db.execute(select(User).where(User.id == int(user_id)))
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    # Password reset increments token_version: every token issued before the
    # reset is invalid immediately, without waiting for its expiry.
    if int(payload.get("ver", 0)) != int(getattr(user, "token_version", 0) or 0):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token revoked")
    # Account disattivato dall'admin: il token esistente perde valore subito,
    # senza attendere la sua scadenza naturale.
    if not user.active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account disabled")
    return user


def verify_api_key(x_api_key: Optional[str] = Header(None)):
    """Validate a global API key (shipper/automation only, never the dashboard)."""
    expected_key = settings.AEGIS_API_KEY
    if not expected_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="API Key not configured on server"
        )
    # Constant-time comparison to prevent timing attacks
    # (None-safe: missing header must be 403, never TypeError -> 500)
    if not x_api_key or not hmac.compare_digest(x_api_key, expected_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Invalid or missing X-Api-Key"
        )
    return x_api_key


async def get_current_user(
    authorization: Optional[str] = Header(None, alias="Authorization"),
    request: Request = None,
    db: AsyncSession = Depends(get_db),
):
    token = _extract_token(authorization, request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication. Provide Authorization header or aegis_token cookie.",
        )
    return await _validate_token(token, db)


async def get_current_user_or_kraken_service(
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_api_key: Optional[str] = Header(None, alias="X-Api-Key"),
    request: Request = None,
    db: AsyncSession = Depends(get_db),
):
    """User JWT, or Kraken's dedicated service key for its own analysis calls.

    A request carrying X-Api-Key is authenticated as the service only when it
    matches KRAKEN_INGEST_KEY; it never falls back to a user JWT. Requests
    without X-Api-Key keep the normal dashboard authentication.
    """
    if x_api_key is not None:
        expected = (settings.KRAKEN_INGEST_KEY or "").strip()
        provided = x_api_key.strip()
        if not expected or not provided or not hmac.compare_digest(provided, expected):
            raise HTTPException(status_code=403, detail="Invalid service API key")
        return SimpleNamespace(id=None, username="kraken-service", role="service", active=True)
    return await get_current_user(authorization=authorization, request=request, db=db)


async def get_optional_user(
    authorization: Optional[str] = Header(None),
    request: Request = None,
    db: AsyncSession = Depends(get_db),
):
    token = _extract_token(authorization, request)
    if not token:
        return None
    try:
        return await _validate_token(token, db)
    except HTTPException:
        return None
