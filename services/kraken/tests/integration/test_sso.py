import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from sqlalchemy import select

from app.core.config import settings
from app.models.models import AuditLog, User

SECRET = "sso-test-secret-that-is-long-enough-123456"


def _assertion(username: str, *, audience: str = "kraken", jti: str | None = None,
               role: str = "admin") -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": "42",
            "username": username,
            "role": role,
            "iss": "aegis-brain",
            "aud": audience,
            "iat": now,
            "exp": now + timedelta(seconds=60),
            "jti": jti or str(uuid.uuid4()),
        },
        SECRET,
        algorithm="HS256",
    )


def _enable_sso(monkeypatch, *, trust_admin_claim: bool = False) -> None:
    monkeypatch.setattr(settings, "KRAKEN_SSO_ENABLED", True)
    monkeypatch.setattr(settings, "KRAKEN_SSO_SECRET", SECRET)
    monkeypatch.setattr(settings, "KRAKEN_SSO_TRUST_ADMIN_CLAIM", trust_admin_claim)


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_sso_exchange_creates_namespaced_viewer_user_and_session(client, db_session, monkeypatch):
    _enable_sso(monkeypatch)
    username = f"alice-{uuid.uuid4().hex[:8]}"

    response = await client.post("/api/v1/auth/sso", json={"token": _assertion(username)})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["access_token"]
    assert "kraken_token" in response.cookies

    row = (await db_session.execute(
        select(User).where(User.username == f"aegis:{username}")
    )).scalar_one()
    # K1: the Brain `admin` claim never promotes a Kraken account by default.
    assert row.is_admin is False
    assert row.role == "viewer"
    assert row.is_active is True

    # The session is real but limited to the viewer role.
    denied = await client.post(
        "/api/v1/ops/campaigns", json={"name": "sso-campaign"},
        headers=_bearer(body["access_token"]),
    )
    assert denied.status_code == 403

    audit = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "auth.sso.provision",
            AuditLog.target_id == f"aegis:{username}",
        )
    )).scalar_one()
    assert audit.detail["assigned_role"] == "viewer"
    assert audit.detail["claimed_role"] == "admin"


@pytest.mark.asyncio
async def test_sso_local_role_is_authoritative_until_admin_changes_it(client, db_session, monkeypatch):
    _enable_sso(monkeypatch)
    username = f"carol-{uuid.uuid4().hex[:8]}"
    local = f"aegis:{username}"

    first = await client.post("/api/v1/auth/sso", json={"token": _assertion(username)})
    assert first.status_code == 200

    # An explicit, audited admin promotion is the only path to admin.
    from app.core.security import create_access_token, hash_password
    admin_name = f"sso-admin-{uuid.uuid4().hex[:8]}"
    db_session.add(User(username=admin_name, hashed_password=hash_password("adminpass123"),
                        is_admin=True, role="admin", is_active=True))
    await db_session.commit()
    admin_headers = _bearer(create_access_token(subject=admin_name))
    promoted = await client.patch(
        f"/api/v1/auth/users/{local}", json={"role": "admin"}, headers=admin_headers,
    )
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["role"] == "admin"
    assert promoted.json()["is_admin"] is True

    # A later SSO login with a non-admin claim does not declassify the local admin.
    again = await client.post(
        "/api/v1/auth/sso", json={"token": _assertion(username, role="user")},
    )
    assert again.status_code == 200
    row = (await db_session.execute(select(User).where(User.username == local))).scalar_one()
    assert row.role == "admin"
    assert row.is_admin is True
    assert (await client.get("/api/v1/ops/audit", headers=_bearer(again.json()["access_token"]))).status_code == 200


@pytest.mark.asyncio
async def test_sso_trust_flag_syncs_claim_role_and_audits_change(client, db_session, monkeypatch):
    _enable_sso(monkeypatch, trust_admin_claim=True)
    username = f"dave-{uuid.uuid4().hex[:8]}"
    local = f"aegis:{username}"

    first = await client.post("/api/v1/auth/sso", json={"token": _assertion(username, role="admin")})
    assert first.status_code == 200, first.text
    row = (await db_session.execute(select(User).where(User.username == local))).scalar_one()
    assert row.role == "admin" and row.is_admin is True
    old_version = row.token_version

    second = await client.post("/api/v1/auth/sso", json={"token": _assertion(username, role="analyst")})
    assert second.status_code == 200, second.text
    await db_session.refresh(row)
    assert row.role == "analyst" and row.is_admin is False
    assert row.token_version == old_version + 1
    # The previous session is revoked by the role change.
    stale = await client.get("/api/v1/ops/audit", headers=_bearer(first.json()["access_token"]))
    assert stale.status_code == 401

    actions = (await db_session.execute(
        select(AuditLog.action).where(AuditLog.target_id == local)
    )).scalars().all()
    assert "user.role.sso_sync" in actions


@pytest.mark.asyncio
async def test_sso_assertion_is_single_use(client, monkeypatch):
    _enable_sso(monkeypatch)
    token = _assertion(f"bob-{uuid.uuid4().hex[:8]}")

    first = await client.post("/api/v1/auth/sso", json={"token": token})
    second = await client.post("/api/v1/auth/sso", json={"token": token})
    assert first.status_code == 200
    assert second.status_code == 401


@pytest.mark.asyncio
async def test_sso_rejects_wrong_audience(client, monkeypatch):
    _enable_sso(monkeypatch)
    response = await client.post(
        "/api/v1/auth/sso",
        json={"token": _assertion("mallory", audience="aegis-api")},
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_sso_rejects_disabled_account(client, db_session, monkeypatch):
    _enable_sso(monkeypatch)
    username = f"disabled-{uuid.uuid4().hex[:8]}"
    local = f"aegis:{username}"
    db_session.add(User(username=local, hashed_password="x", role="viewer",
                        is_admin=False, is_active=False, token_version=1))
    await db_session.commit()
    response = await client.post("/api/v1/auth/sso", json={"token": _assertion(username)})
    assert response.status_code == 403
