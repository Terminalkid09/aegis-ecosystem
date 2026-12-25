import hashlib
import secrets
import time
from datetime import datetime, timezone
from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import func, or_, select, update
from app.db.session import get_db
from app.models.models import AuditLog, User, SetupToken
from app.api.v1.endpoints.deps import get_current_user, require_permission
from app.core.rbac import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_VIEWER,
    normalize_role,
    role_of,
)
from app.services.audit import record_audit
from app.schemas.schemas import (
    LoginRequest,
    TokenResponse,
    RefreshRequest,
    SsoRequest,
    UserCreate,
    UserOut,
    UserUpdate,
)
from app.core.security import (
    verify_password, hash_password,
    create_access_token, create_refresh_token,
    decode_access_payload, decode_refresh_payload, decode_sso_assertion,
)
from app.core.limiter import limiter
from app.core.config import settings
from app.db.redis import consume_refresh_jti, consume_sso_jti

router = APIRouter(prefix="/auth", tags=["auth"])


def _cookie_path() -> str:
    """Scope session cookies to the mounted prefix (or / when standalone)."""
    return settings.base_path() or "/"


def _user_out(user: User) -> dict:
    effective = role_of(user)
    return {
        "id": user.id,
        "username": user.username,
        "is_active": bool(user.is_active),
        "is_admin": effective == ROLE_ADMIN,
        "role": effective,
        "created_at": user.created_at,
    }


class SetupRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_\-]+$")
    password: str = Field(..., min_length=12, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=12, max_length=128)


def _issue_session(response: Response, user: User) -> TokenResponse:
    version = int(getattr(user, "token_version", 0) or 0)
    access_token = create_access_token(subject=user.username, token_version=version)
    refresh_token = create_refresh_token(subject=user.username, token_version=version)
    path = _cookie_path()
    response.set_cookie(
        key="kraken_token",
        value=access_token,
        httponly=True,
        samesite="strict",
        secure=not settings.DEBUG,
        max_age=settings.JWT_ACCESS_EXPIRE_MINUTES * 60,
        path=path,
    )
    response.set_cookie(
        key="kraken_refresh",
        value=refresh_token,
        httponly=True,
        samesite="strict",
        secure=not settings.DEBUG,
        max_age=settings.JWT_REFRESH_EXPIRE_MINUTES * 60,
        path=path,
    )
    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


@router.post("/login", response_model=TokenResponse)
@limiter.limit(settings.RATE_LIMIT_LOGIN)
async def login(request: Request, response: Response, payload: LoginRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.username == payload.username))
    user = result.scalar_one_or_none()
    if not user or not user.is_active or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")
    record = _issue_session(response, user)
    await record_audit(
        db, actor=user.username, actor_role=role_of(user), action="auth.login",
        target_type="user", target_id=user.username,
    )
    await db.commit()
    return record


@router.get("/setup/status")
@limiter.limit("60/minute")
async def setup_status(request: Request, db: AsyncSession = Depends(get_db)):
    admins = await db.scalar(
        select(func.count(User.id)).where(User.is_admin == True, User.is_active == True)
    )
    if int(admins or 0) > 0:
        return {"setup_required": False, "token_available": False}
    now = datetime.now(timezone.utc)
    token_id = await db.scalar(
        select(SetupToken.id).where(
            SetupToken.used_at.is_(None), SetupToken.expires_at > now).limit(1)
    )
    return {"setup_required": True, "token_available": token_id is not None}


@router.post("/setup", response_model=TokenResponse)
@limiter.limit("5/minute")
async def setup_first_admin(
    request: Request, response: Response, payload: SetupRequest,
    db: AsyncSession = Depends(get_db),
):
    admins = await db.scalar(
        select(func.count(User.id)).where(User.is_admin == True, User.is_active == True)
    )
    if int(admins or 0) > 0:
        raise HTTPException(status_code=409, detail="Setup already completed")
    now = datetime.now(timezone.utc)
    digest = hashlib.sha256(payload.token.strip().encode("utf-8")).hexdigest()
    result = await db.execute(
        select(SetupToken).where(SetupToken.token_hash == digest).with_for_update())
    row = result.scalar_one_or_none()
    expires = row.expires_at if row else None
    if expires is not None and expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if not row or row.used_at is not None or expires is None or expires < now:
        raise HTTPException(status_code=400, detail="Invalid or expired setup token")
    taken = await db.scalar(select(User.id).where(User.username == payload.username))
    if taken:
        raise HTTPException(status_code=409, detail="Username already taken.")
    user = User(
        username=payload.username,
        hashed_password=hash_password(payload.password),
        is_active=True,
        is_admin=True,
        role=ROLE_ADMIN,
        token_version=0,
    )
    db.add(user)
    await db.flush()
    row.used_at = now
    await db.execute(
        update(SetupToken).where(SetupToken.used_at.is_(None), SetupToken.id != row.id)
        .values(used_at=now)
    )
    await record_audit(
        db, actor=user.username, actor_role=ROLE_ADMIN, action="auth.setup_admin",
        target_type="user", target_id=user.username, detail={"role": ROLE_ADMIN},
    )
    await db.commit()
    await db.refresh(user)
    return _issue_session(response, user)


@router.post("/change-password")
@limiter.limit("10/minute")
async def change_password(
    request: Request, response: Response, payload: ChangePasswordRequest,
    user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
):
    if not verify_password(payload.current_password, user.hashed_password):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if payload.current_password == payload.new_password:
        raise HTTPException(status_code=400, detail="New password must be different")
    user.hashed_password = hash_password(payload.new_password)
    user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    await record_audit(
        db, actor=user.username, actor_role=role_of(user), action="auth.change_password",
        target_type="user", target_id=user.username,
    )
    await db.commit()
    await db.refresh(user)
    return _issue_session(response, user)


@router.post("/refresh", response_model=TokenResponse)
@limiter.limit("10/minute")
async def refresh(
    request: Request,
    response: Response,
    payload: RefreshRequest | None = Body(default=None),
    db: AsyncSession = Depends(get_db),
):
    raw_refresh = (payload.refresh_token if payload else None) or request.cookies.get("kraken_refresh")
    if not raw_refresh:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token.")
    token_payload = decode_refresh_payload(raw_refresh)
    if not token_payload or not token_payload.get("sub") or not token_payload.get("jti"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token.")
    ttl = max(int(token_payload.get("exp", time.time()) - time.time()), 1)
    if not await consume_refresh_jti(token_payload["jti"], ttl):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token already used or revoked.")
    username = token_payload["sub"]
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive.")
    if int(token_payload.get("ver", 0)) != int(getattr(user, "token_version", 0) or 0):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token revoked.")
    return _issue_session(response, user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(request: Request, response: Response):
    token = request.cookies.get("kraken_token")
    if not token:
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth[7:]
    if token:
        payload = decode_access_payload(token)
        if payload and payload.get("jti"):
            exp = payload.get("exp")
            now = time.time()
            ttl = max(int(exp - now), 0) if exp else 0
            from app.db.redis import blacklist_token
            await blacklist_token(payload["jti"], ttl)
    refresh_token = request.cookies.get("kraken_refresh")
    if refresh_token:
        refresh_payload = decode_refresh_payload(refresh_token)
        if refresh_payload and refresh_payload.get("jti"):
            exp = refresh_payload.get("exp")
            ttl = max(int(exp - time.time()), 0) if exp else 0
            from app.db.redis import blacklist_token
            await blacklist_token(refresh_payload["jti"], ttl)
    for path in {_cookie_path(), "/"}:
        response.delete_cookie("kraken_token", path=path)
        response.delete_cookie("kraken_refresh", path=path)
    return None


def _sso_desired_role(claimed_role: str) -> str:
    """Role requested by the Brain claim when claim trust is explicitly enabled."""
    claimed = (claimed_role or "").strip().lower()
    if claimed == ROLE_ADMIN:
        return ROLE_ADMIN
    if claimed == ROLE_VIEWER:
        return ROLE_VIEWER
    return ROLE_ANALYST


@router.post("/sso", response_model=TokenResponse)
@limiter.limit("20/minute")
async def sso_exchange(
    request: Request,
    response: Response,
    payload: SsoRequest,
    db: AsyncSession = Depends(get_db),
):
    """Exchange a Brain assertion for a real local Kraken session.

    The assertion is valid for one minute and can be used once. The local user
    is namespaced (`aegis:<brain-username>`) so it can never shadow a native
    Kraken account; no password is ever set for it.

    K1 governance: a new SSO account starts as ``viewer``. The Brain ``admin``
    claim does not promote it; only an explicit, audited role change by a
    Kraken admin does. ``KRAKEN_SSO_TRUST_ADMIN_CLAIM=true`` opts into the
    legacy claim-driven sync for a suite deployment and is audited on change.
    """
    claims = decode_sso_assertion(payload.token)
    if not claims or not claims.get("jti") or not claims.get("username"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired SSO assertion.",
        )
    ttl = max(int(claims.get("exp", time.time()) - time.time()), 1)
    if not await consume_sso_jti(str(claims["jti"]), ttl):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SSO assertion already used or revoked.",
        )

    username = f"aegis:{str(claims['username'])[:56]}"
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()
    claimed_role = str(claims.get("role") or "user").lower()
    trust_claim = bool(getattr(settings, "KRAKEN_SSO_TRUST_ADMIN_CLAIM", False))
    if user is None:
        assigned = _sso_desired_role(claimed_role) if trust_claim else ROLE_VIEWER
        user = User(
            username=username,
            # Unguessable random secret: this account only authenticates via SSO.
            hashed_password=hash_password(secrets.token_urlsafe(48)),
            is_active=True,
            role=assigned,
            is_admin=assigned == ROLE_ADMIN,
        )
        db.add(user)
        await db.flush()
        await record_audit(
            db, actor=username, actor_role=assigned, action="auth.sso.provision",
            target_type="user", target_id=username,
            detail={
                "claimed_role": claimed_role[:16],
                "assigned_role": assigned,
                "trust_admin_claim": trust_claim,
            },
        )
        await db.commit()
        await db.refresh(user)
    elif not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account disabled.")
    else:
        current = role_of(user)
        changed = False
        if trust_claim:
            desired = _sso_desired_role(claimed_role)
            if desired != current:
                user.role = desired
                user.is_admin = desired == ROLE_ADMIN
                user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
                changed = True
                await record_audit(
                    db, actor=username, actor_role=desired, action="user.role.sso_sync",
                    target_type="user", target_id=username,
                    detail={
                        "from_role": current,
                        "to_role": desired,
                        "claimed_role": claimed_role[:16],
                    },
                )
        await record_audit(
            db, actor=username, actor_role=role_of(user), action="auth.sso",
            target_type="user", target_id=username,
            detail={
                "claimed_role": claimed_role[:16],
                "trust_admin_claim": trust_claim,
                "role_changed": changed,
            },
        )
        await db.commit()
        await db.refresh(user)

    return _issue_session(response, user)


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
@limiter.limit("5/minute")
async def register(request: Request, payload: UserCreate, db: AsyncSession = Depends(get_db)):
    if not settings.ALLOW_REGISTRATION:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public registration is disabled.",
        )
    result = await db.execute(select(User).where(User.username == payload.username))
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Username already taken.")
    user = User(
        username=payload.username,
        hashed_password=hash_password(payload.password),
        is_admin=False,
        role=ROLE_VIEWER,
    )
    db.add(user)
    await db.flush()
    await record_audit(
        db, actor=payload.username, actor_role=ROLE_VIEWER, action="user.register",
        target_type="user", target_id=payload.username, detail={"role": ROLE_VIEWER},
    )
    await db.commit()
    await db.refresh(user)
    return _user_out(user)


@router.get("/users", response_model=list[UserOut])
async def list_users(
    db: AsyncSession = Depends(get_db),
    _admin: User = Depends(require_permission("users:manage")),
):
    rows = (await db.execute(select(User).order_by(User.username))).scalars().all()
    return [_user_out(user) for user in rows]


@router.patch("/users/{username}", response_model=UserOut)
async def update_user(
    username: str,
    payload: UserUpdate,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_permission("users:manage")),
):
    if payload.role is None and payload.is_active is None:
        raise HTTPException(status_code=422, detail="No user fields to update.")
    target = (await db.execute(select(User).where(User.username == username))).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    old_role = role_of(target)
    old_active = bool(target.is_active)
    new_role = normalize_role(payload.role) if payload.role is not None else old_role
    if new_role is None:
        raise HTTPException(status_code=422, detail="Unknown role.")
    new_active = bool(payload.is_active) if payload.is_active is not None else old_active

    if old_role == ROLE_ADMIN and old_active and (new_role != ROLE_ADMIN or not new_active):
        active_admins = await db.scalar(
            select(func.count(User.id)).where(
                User.is_active == True,
                or_(User.is_admin == True, User.role == ROLE_ADMIN),
            )
        )
        if int(active_admins or 0) <= 1:
            raise HTTPException(status_code=409, detail="Cannot remove the last active admin.")

    target.role = new_role
    target.is_admin = new_role == ROLE_ADMIN
    target.is_active = new_active
    # Revoke every issued access/refresh token of the target account.
    target.token_version = int(getattr(target, "token_version", 0) or 0) + 1
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="user.update",
        target_type="user", target_id=target.username,
        detail={
            "old_role": old_role,
            "new_role": new_role,
            "old_active": old_active,
            "new_active": new_active,
        },
    )
    await db.commit()
    await db.refresh(target)
    return _user_out(target)
