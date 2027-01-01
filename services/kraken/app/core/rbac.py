"""Single-tenant Kraken role and permission matrix (K1).

One deployment has one organisation and multiple users.  Roles are additive
across the two product areas (deception, analysis) and are enforced by the
API; the UI only hides actions the role cannot perform.

- ``viewer``  reads operational status and inventory only.
- ``analyst`` reads deployment data (events, reports, jobs, samples, exports).
- ``admin``   performs every mutation and manages users and audit.

``lab:control`` is kept only for admin mutations on historical
``/ops/lab-runs`` records (listing requires ``data:read``); the native Lab
backend was retired.
"""
from __future__ import annotations

ROLE_VIEWER = "viewer"
ROLE_ANALYST = "analyst"
ROLE_ADMIN = "admin"

VALID_ROLES = (ROLE_VIEWER, ROLE_ANALYST, ROLE_ADMIN)

# Permission names used by require_permission() in the API layer.
P_OPS_READ = "ops:read"
P_DATA_READ = "data:read"
P_EVENTS_EXPORT = "events:export"
P_LAB_CONTROL = "lab:control"
P_SAMPLES_UPLOAD = "samples:upload"
P_SAMPLES_DELETE = "samples:delete"
P_OPS_MANAGE = "ops:manage"
P_REPORTS_MANAGE = "reports:manage"
P_PLUGINS_MANAGE = "plugins:manage"
P_ACTIVATION_MANAGE = "activation:manage"
P_USERS_MANAGE = "users:manage"
P_AUDIT_READ = "audit:read"
P_SANDBOX_MANAGE = "sandbox:manage"

ALL_PERMISSIONS = frozenset({
    P_OPS_READ,
    P_DATA_READ,
    P_EVENTS_EXPORT,
    P_LAB_CONTROL,
    P_SAMPLES_UPLOAD,
    P_SAMPLES_DELETE,
    P_OPS_MANAGE,
    P_REPORTS_MANAGE,
    P_PLUGINS_MANAGE,
    P_ACTIVATION_MANAGE,
    P_USERS_MANAGE,
    P_AUDIT_READ,
    P_SANDBOX_MANAGE,
})

ROLE_PERMISSIONS = {
    ROLE_VIEWER: frozenset({P_OPS_READ}),
    ROLE_ANALYST: frozenset({
        P_OPS_READ,
        P_DATA_READ,
        P_EVENTS_EXPORT,
    }),
    ROLE_ADMIN: ALL_PERMISSIONS,
}


def normalize_role(value: str | None) -> str | None:
    """Return a valid role name or None for unknown input."""
    if not isinstance(value, str):
        return None
    role = value.strip().lower()
    return role if role in VALID_ROLES else None


def role_of(user) -> str:
    """Effective role for a User row or dict-like object.

    ``is_admin`` is kept for compatibility with existing rows and scripts:
    an admin flag always means admin, and ``role == "admin"`` means admin even
    if a caller forgot to set the legacy flag.  Unknown or missing values
    fail closed to ``viewer``.
    """
    if user is None:
        return ROLE_VIEWER
    if getattr(user, "is_admin", False):
        return ROLE_ADMIN
    role = normalize_role(getattr(user, "role", None))
    if role is None:
        return ROLE_VIEWER
    return role


def permissions_for(user) -> frozenset[str]:
    return ROLE_PERMISSIONS.get(role_of(user), ROLE_PERMISSIONS[ROLE_VIEWER])


def has_permission(user, permission: str) -> bool:
    return permission in permissions_for(user)
