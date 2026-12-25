"""K1: RBAC matrix, object-level denial, audit trail, user administration and
migration 0008.  Tests run against the real FastAPI app and DB session; only
external services (Redis) use the conftest fake.
"""
import os
import sqlite3
import sys
import tempfile
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import select, update

from app.core.config import settings
from app.core.rbac import (
    ALL_PERMISSIONS,
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_PERMISSIONS,
    ROLE_VIEWER,
    has_permission,
    permissions_for,
    role_of,
)
from app.core.security import create_access_token, hash_password
from app.models.models import AuditLog, User
from app.services.audit import record_audit, redact_detail


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


async def _login(client, username: str, password: str) -> dict:
    res = await client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return _auth(res.json()["access_token"])


async def _make_user(db_session, *, role: str, password: str = "password1234", active: bool = True) -> User:
    user = User(
        username=f"{role}-{uuid.uuid4().hex[:8]}",
        hashed_password=hash_password(password),
        is_admin=role == ROLE_ADMIN,
        role=role,
        is_active=active,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    return user


# ── Pure matrix ───────────────────────────────────────────────────────────────

def test_role_permission_matrix_is_minimal_and_additive():
    assert ROLE_PERMISSIONS[ROLE_VIEWER] == frozenset({"ops:read"})
    assert ROLE_PERMISSIONS[ROLE_ANALYST] == frozenset(
        {"ops:read", "data:read", "events:export", "lab:validate"}
    )
    assert ROLE_PERMISSIONS[ROLE_ADMIN] == ALL_PERMISSIONS
    assert ROLE_PERMISSIONS[ROLE_VIEWER] < ROLE_PERMISSIONS[ROLE_ANALYST] < ALL_PERMISSIONS
    for role in (ROLE_VIEWER, ROLE_ANALYST, ROLE_ADMIN):
        assert permissions_for(SimpleNamespace(role=role, is_admin=False)) == ROLE_PERMISSIONS[role]


def test_role_of_fails_closed_and_honours_legacy_admin_flag():
    assert role_of(SimpleNamespace(role="viewer", is_admin=False)) == ROLE_VIEWER
    assert role_of(SimpleNamespace(role="analyst", is_admin=False)) == ROLE_ANALYST
    assert role_of(SimpleNamespace(role="analyst", is_admin=True)) == ROLE_ADMIN
    assert role_of(SimpleNamespace(role="admin", is_admin=False)) == ROLE_ADMIN
    assert role_of(SimpleNamespace(role="superuser", is_admin=False)) == ROLE_VIEWER
    assert role_of(SimpleNamespace(role=None, is_admin=False)) == ROLE_VIEWER
    assert role_of(None) == ROLE_VIEWER

    class Legacy:
        is_admin = True

    assert role_of(Legacy()) == ROLE_ADMIN
    assert has_permission(SimpleNamespace(role="viewer", is_admin=False), "data:read") is False
    assert has_permission(SimpleNamespace(role="analyst", is_admin=False), "data:read") is True


def test_redact_detail_hides_secret_keys_and_bounds_size():
    detail = {
        "password": "p@ss",
        "nested": {"api_token": "tok", "sensor_key": "ks_x", "safe": "ok"},
        "authorization": "Bearer abc",
        "list": [{"secret_value": "s"}] * 3,
        "long": "x" * 2000,
        "items": list(range(100)),
    }
    out = redact_detail(detail)
    assert out["password"] == "[redacted]"
    assert out["nested"]["api_token"] == "[redacted]"
    assert out["nested"]["sensor_key"] == "[redacted]"
    assert out["nested"]["safe"] == "ok"
    assert out["authorization"] == "[redacted]"
    assert out["list"][0]["secret_value"] == "[redacted]"
    assert len(out["long"]) == 512
    assert len(out["items"]) == 50


# ── Endpoint matrix ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_viewer_reads_status_only_and_gets_403_on_data_and_mutations(
    client, viewer_auth_headers,
):
    h = viewer_auth_headers
    ok = [
        ("get", "/api/v1/ops/summary"),
        ("get", "/api/v1/events/stats"),
        ("get", "/api/v1/ops/campaigns"),
        ("get", "/api/v1/ops/sensors"),
        ("get", "/api/v1/ops/topologies"),
        ("get", "/api/v1/ops/analysis-capabilities"),
        ("get", "/api/v1/lab/templates"),
        ("get", "/api/v1/lab/templates/enterprise-dmz"),
        ("get", "/api/v1/lab/status"),
    ]
    for method, path in ok:
        res = await client.request(method, path, headers=h)
        assert res.status_code == 200, f"{method} {path} -> {res.status_code} {res.text}"

    denied = [
        ("get", "/api/v1/events/"),
        ("get", "/api/v1/events/evt-1"),
        ("get", "/api/v1/ops/analysis-jobs"),
        ("get", "/api/v1/ops/analysis-jobs/analysis-1"),
        ("get", "/api/v1/ops/lab-runs"),
        ("get", "/api/v1/ops/samples"),
        ("get", "/api/v1/reports/"),
        ("get", "/api/v1/reports/templates"),
        ("get", "/api/v1/reports/rep-1/html"),
        ("get", "/api/v1/export/csv"),
        ("get", "/api/v1/export/json"),
        ("get", "/api/v1/export/pdf"),
        ("get", "/api/v1/lab/events"),
        ("get", "/api/v1/lab/evidence"),
        ("get", "/api/v1/lab/history"),
        ("get", "/api/v1/containers/active"),
        ("get", "/api/v1/plugins/"),
        ("get", "/api/v1/ops/audit"),
        ("get", "/api/v1/auth/users"),
        ("post", "/api/v1/lab/validate"),
        ("post", "/api/v1/ops/campaigns"),
        ("post", "/api/v1/ops/sensors"),
        ("post", "/api/v1/ops/topologies"),
        ("post", "/api/v1/ops/lab-runs"),
        ("post", "/api/v1/lab/start"),
        ("post", "/api/v1/lab/stop"),
        ("post", "/api/v1/reports/generate"),
        ("delete", "/api/v1/reports/rep-1"),
        ("post", "/api/v1/activation"),
        ("post", "/api/v1/containers/create?session_id=abcdefgh"),
        ("patch", "/api/v1/auth/users/someone"),
    ]
    for method, path in denied:
        kwargs = {"headers": h}
        if method in ("post", "patch"):
            kwargs["json"] = {"name": "nope"}
        res = await client.request(method, path, **kwargs)
        assert res.status_code == 403, f"{method} {path} -> {res.status_code} {res.text}"

    # Activation status is inventory, so a viewer may read it (it reports
    # available=false when the controller is unreachable instead of leaking).
    res = await client.get("/api/v1/activation", headers=h)
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_analyst_reads_and_exports_but_cannot_mutate(client, analyst_auth_headers):
    h = analyst_auth_headers
    ok = [
        "/api/v1/events/",
        "/api/v1/ops/analysis-jobs",
        "/api/v1/ops/lab-runs",
        "/api/v1/ops/samples",
        "/api/v1/reports/",
        "/api/v1/reports/templates",
        "/api/v1/export/csv",
        "/api/v1/export/json",
        "/api/v1/lab/events",
        "/api/v1/lab/evidence",
        "/api/v1/lab/history",
    ]
    for path in ok:
        res = await client.get(path, headers=h)
        assert res.status_code == 200, f"GET {path} -> {res.status_code} {res.text}"

    denied = [
        ("get", "/api/v1/ops/audit"),
        ("get", "/api/v1/auth/users"),
        ("get", "/api/v1/plugins/"),
        ("post", "/api/v1/ops/campaigns"),
        ("post", "/api/v1/ops/sensors"),
        ("post", "/api/v1/ops/topologies"),
        ("post", "/api/v1/ops/lab-runs"),
        ("post", "/api/v1/lab/start"),
        ("post", "/api/v1/lab/stop"),
        ("post", "/api/v1/reports/generate"),
        ("delete", "/api/v1/reports/rep-1"),
        ("post", "/api/v1/activation"),
        ("post", "/api/v1/containers/create?session_id=abcdefgh"),
        ("post", "/api/v1/plugins/x/enable"),
        ("patch", "/api/v1/auth/users/someone"),
        ("delete", "/api/v1/ops/analysis-jobs/analysis-1"),
    ]
    for method, path in denied:
        kwargs = {"headers": h}
        if method in ("post", "patch"):
            kwargs["json"] = {"name": "nope"}
        res = await client.request(method, path, **kwargs)
        assert res.status_code == 403, f"{method} {path} -> {res.status_code} {res.text}"


@pytest.mark.asyncio
async def test_analyst_can_validate_lab_topology(client, analyst_auth_headers):
    from app.services.lab_topology import load_template, topology_to_dict
    payload = topology_to_dict(load_template("enterprise-dmz"))
    res = await client.post("/api/v1/lab/validate", json=payload, headers=analyst_auth_headers)
    assert res.status_code == 200, res.text
    assert res.json()["valid"] is True


@pytest.mark.asyncio
async def test_admin_manages_users_audit_and_inventory(client, admin_auth_headers, db_session):
    h = admin_auth_headers
    assert (await client.get("/api/v1/ops/audit", headers=h)).status_code == 200
    users = await client.get("/api/v1/auth/users", headers=h)
    assert users.status_code == 200
    body = users.json()
    assert all("hashed_password" not in row for row in body)
    assert any(row["role"] == "admin" and row["is_admin"] is True for row in body)

    campaign = await client.post(
        "/api/v1/ops/campaigns",
        json={"name": f"rbac-campaign-{uuid.uuid4().hex[:6]}", "description": "rbac"},
        headers=h,
    )
    assert campaign.status_code == 201, campaign.text

    sensor = await client.post(
        "/api/v1/ops/sensors",
        json={"name": "rbac-sensor", "site": "lab", "config": {"smb_port": 445}},
        headers=h,
    )
    assert sensor.status_code == 201, sensor.text
    node_id = sensor.json()["node_id"]
    raw_key = sensor.json()["sensor_key"]

    audit = await client.get("/api/v1/ops/audit?action=sensor.create&limit=200", headers=h)
    assert audit.status_code == 200
    assert int(audit.headers["X-Total-Count"]) >= 1
    rows = audit.json()
    row = next(r for r in rows if r["target_id"] == node_id)
    assert row["actor_role"] == "admin"
    assert row["target_type"] == "sensor"
    # The raw sensor key and its hash never reach the audit trail.
    serialized = str(rows)
    assert raw_key not in serialized
    assert "key_hash" not in serialized
    assert row["detail"]["name"] == "rbac-sensor"

    campaign_audit = await client.get("/api/v1/ops/audit?action=campaign.create&limit=200", headers=h)
    assert any(r["target_id"] == str(campaign.json()["id"]) for r in campaign_audit.json())


# ── User administration ──────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_register_creates_viewer_and_rejects_admin_field(client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "ALLOW_REGISTRATION", True)
    uname = f"reg-{uuid.uuid4().hex[:8]}"
    rejected = await client.post(
        "/api/v1/auth/register",
        json={"username": uname, "password": "password1234", "is_admin": True},
    )
    assert rejected.status_code == 422
    created = await client.post(
        "/api/v1/auth/register",
        json={"username": uname, "password": "password1234"},
    )
    assert created.status_code == 201, created.text
    assert created.json()["role"] == "viewer"
    assert created.json()["is_admin"] is False
    row = (await db_session.execute(select(User).where(User.username == uname))).scalar_one()
    assert row.role == "viewer" and not row.is_admin


@pytest.mark.asyncio
async def test_role_change_revokes_existing_tokens_and_is_audited(
    client, admin_auth_headers, viewer_user, db_session,
):
    old_headers = _auth(create_access_token(subject=viewer_user.username))
    assert (await client.get("/api/v1/ops/summary", headers=old_headers)).status_code == 200

    res = await client.patch(
        f"/api/v1/auth/users/{viewer_user.username}",
        json={"role": "analyst"}, headers=admin_auth_headers,
    )
    assert res.status_code == 200, res.text
    assert res.json()["role"] == "analyst"
    assert res.json()["is_admin"] is False

    stale = await client.get("/api/v1/events/", headers=old_headers)
    assert stale.status_code == 401

    new_headers = await _login(client, viewer_user.username, "viewerpass123")
    assert (await client.get("/api/v1/events/", headers=new_headers)).status_code == 200

    audit = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action == "user.update",
            AuditLog.target_id == viewer_user.username,
        )
    )).scalars().all()
    assert len(audit) == 1
    assert audit[0].detail == {
        "old_role": "viewer", "new_role": "analyst",
        "old_active": True, "new_active": True,
    }


@pytest.mark.asyncio
async def test_patch_validation_and_missing_user(client, admin_auth_headers):
    h = admin_auth_headers
    assert (await client.patch("/api/v1/auth/users/someone", json={}, headers=h)).status_code == 422
    assert (await client.patch(
        "/api/v1/auth/users/someone", json={"role": "root"}, headers=h)).status_code == 422
    assert (await client.patch(
        "/api/v1/auth/users/someone", json={"is_admin": True}, headers=h)).status_code == 422
    assert (await client.patch(
        "/api/v1/auth/users/missing-user-xyz", json={"role": "viewer"}, headers=h)).status_code == 404


@pytest.mark.asyncio
async def test_last_active_admin_cannot_be_removed_or_disabled(client, db_session):
    # Isolate the admin population: disable any admin left by earlier tests.
    await db_session.execute(update(User).where(User.is_admin == True).values(is_active=False))
    await db_session.commit()
    root = await _make_user(db_session, role=ROLE_ADMIN, password="rootpass1234")
    other = await _make_user(db_session, role=ROLE_VIEWER, password="otherpass1234")
    root_headers = await _login(client, root.username, "rootpass1234")

    self_demote = await client.patch(
        f"/api/v1/auth/users/{root.username}", json={"role": "analyst"}, headers=root_headers,
    )
    assert self_demote.status_code == 409
    self_disable = await client.patch(
        f"/api/v1/auth/users/{root.username}", json={"is_active": False}, headers=root_headers,
    )
    assert self_disable.status_code == 409

    promoted = await client.patch(
        f"/api/v1/auth/users/{other.username}", json={"role": "admin"}, headers=root_headers,
    )
    assert promoted.status_code == 200, promoted.text
    # Root's token was not revoked by the other user's promotion: demote root now.
    demoted = await client.patch(
        f"/api/v1/auth/users/{root.username}", json={"role": "analyst"}, headers=root_headers,
    )
    assert demoted.status_code == 200, demoted.text
    new_admin_headers = await _login(client, other.username, "otherpass1234")
    last = await client.patch(
        f"/api/v1/auth/users/{other.username}", json={"role": "viewer"},
        headers=new_admin_headers,
    )
    assert last.status_code == 409
    active_admins = (await db_session.execute(
        select(User).where(User.role == ROLE_ADMIN, User.is_active == True)
    )).scalars().all()
    assert len(active_admins) == 1


@pytest.mark.asyncio
async def test_disabled_user_token_and_login_are_rejected(client, admin_auth_headers, viewer_user):
    old_headers = _auth(create_access_token(subject=viewer_user.username))
    res = await client.patch(
        f"/api/v1/auth/users/{viewer_user.username}",
        json={"is_active": False}, headers=admin_auth_headers,
    )
    assert res.status_code == 200, res.text
    assert (await client.get("/api/v1/ops/summary", headers=old_headers)).status_code == 401
    login = await client.post(
        "/api/v1/auth/login",
        json={"username": viewer_user.username, "password": "viewerpass123"},
    )
    assert login.status_code == 401


@pytest.mark.asyncio
async def test_activation_admin_is_audited(client, admin_auth_headers, db_session, monkeypatch):
    import app.api.v1.endpoints.activation as activation_mod

    async def fake_set(mode):
        return {"available": True, "mode": mode}

    monkeypatch.setattr(activation_mod, "set_controller_mode", fake_set)
    res = await client.post("/api/v1/activation", json={"mode": "off"}, headers=admin_auth_headers)
    assert res.status_code == 200, res.text
    assert res.json()["mode"] == "off"
    audit = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "activation.set").order_by(AuditLog.id.desc()).limit(1)
    )).scalar_one()
    assert audit.detail == {"mode": "off"}


# ── Migration 0008 ───────────────────────────────────────────────────────────

def test_migration_0008_upgrade_backfills_and_downgrade_is_reversible(monkeypatch):
    """Run the real Alembic chain on a temporary SQLite database."""
    service_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    removed = [p for p in list(sys.path) if os.path.abspath(p or ".") == service_root]
    for p in removed:
        sys.path.remove(p)
    try:
        from alembic.config import Config
        from alembic import command
    finally:
        sys.path.extend(removed)

    tmp = tempfile.mktemp(suffix=".db")
    url = "sqlite+aiosqlite:///" + tmp.replace("\\", "/")
    monkeypatch.setattr(settings, "DATABASE_URL", url)
    cfg = Config(os.path.join(service_root, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(service_root, "alembic"))
    cfg.set_main_option("sqlalchemy.url", url)
    try:
        command.upgrade(cfg, "0007")
        con = sqlite3.connect(tmp)
        con.execute(
            "INSERT INTO users (username, hashed_password, is_active, is_admin, token_version) "
            "VALUES ('admin-legacy', 'h', 1, 1, 0)"
        )
        con.execute(
            "INSERT INTO users (username, hashed_password, is_active, is_admin, token_version) "
            "VALUES ('analyst-legacy', 'h', 1, 0, 0)"
        )
        con.commit()
        con.close()

        command.upgrade(cfg, "head")
        con = sqlite3.connect(tmp)
        roles = dict(con.execute("SELECT username, role FROM users").fetchall())
        assert roles == {"admin-legacy": "admin", "analyst-legacy": "analyst"}
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "audit_logs" in tables
        indexes = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        assert {"ix_audit_logs_actor", "ix_audit_logs_action"} <= indexes
        con.close()

        command.downgrade(cfg, "0007")
        con = sqlite3.connect(tmp)
        user_cols = [r[1] for r in con.execute("PRAGMA table_info(users)")]
        assert "role" not in user_cols
        assert not [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='audit_logs'"
        )]
        con.close()

        command.upgrade(cfg, "head")
        con = sqlite3.connect(tmp)
        assert "audit_logs" in {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        con.close()
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
