"""Server-authorized, auditable detection profile for developer workstations.

The active profile is read only from server-controlled ``Agent.meta`` under
``detection_profile``. An agent heartbeat/report can send any capabilities,
including a client-declared ``detection_profile=dev``; that declaration is
never trusted and the marker is stripped from stored capabilities. Only an
admin-authorized update (``require_perm("manage")``) can write the server
metadata, and every change is audited.

The metadata entry written by the admin API has the shape::

    {"profile": "dev", "authorized_by": "<username>", "user_id": 1,
     "reason": "...", "updated_at": "<iso8601>"}

Missing, malformed or unauthorized metadata fails closed to ``standard``.

What the profile does:
* keeps raw telemetry and audit records untouched;
* lowers by one level only context-sensitive detections (path, lineage,
  interpreter/LOLBin context, resource anomaly, rate/first-seen UEBA);
* never drops an alert, never disables a rule family, never changes a
  fact-based rule (attack tool, encoded payload, log deletion, canary);
* disables automatic remediation (the custom rule can still alert).

It is not a process-name allowlist: process names such as node.exe or an IDE
have no effect unless the workstation carries the authorized server marker.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

PROFILE_CAPABILITY = "detection_profile"
PROFILE_META_KEY = "detection_profile"
STANDARD_PROFILE = "standard"
DEV_PROFILE = "dev"
_VALID_PROFILES = frozenset({STANDARD_PROFILE, DEV_PROFILE})

# Rules whose weight comes from execution context rather than an intrinsic
# malicious fact. Same set used by execution_trust context rules.
CONTEXT_RULE_IDS = frozenset({
    "AEGIS-S002",  # parent-child
    "AEGIS-S004",  # suspicious path
    "AEGIS-S009",  # script interpreter
    "AEGIS-S012",  # LOLBin
    "AEGIS-S014",  # network beacon
})

CONTEXT_UEBA_KINDS = frozenset({"new_process", "dns_rate", "tcp_rate"})

_SEVERITY_ORDER = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def normalize_profile(value: Any) -> str | None:
    """Return ``"dev"`` only for an explicit valid marker, else None.

    Used for the active dev marker; callers must fail closed to ``standard``
    when this returns None.
    """
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    if normalized == DEV_PROFILE:
        return DEV_PROFILE
    return None


def normalize_requested_profile(value: Any) -> str | None:
    """Return a valid server-requested profile (standard or dev), else None."""
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    return normalized if normalized in _VALID_PROFILES else None


def normalize_capability_profile(caps: Any) -> Any:
    """Strip the untrusted client profile marker from capabilities.

    Client capabilities are telemetry, not authorization. The marker can be
    sent by an agent or a stale client; it is never stored or used to lower
    detection policy.
    """
    if not isinstance(caps, dict) or PROFILE_CAPABILITY not in caps:
        return caps
    caps = dict(caps)
    caps.pop(PROFILE_CAPABILITY, None)
    return caps


def profile_from_metadata(meta: Any) -> str:
    """Resolve the active profile from server-controlled Agent.meta.

    Fail closed: only a dict entry with a valid profile and a non-empty
    ``authorized_by`` is accepted; anything else is ``standard``.
    """
    if not isinstance(meta, dict):
        return STANDARD_PROFILE
    entry = meta.get(PROFILE_META_KEY)
    if not isinstance(entry, dict):
        return STANDARD_PROFILE
    authorized_by = entry.get("authorized_by")
    if not isinstance(authorized_by, str) or not authorized_by.strip():
        return STANDARD_PROFILE
    normalized = normalize_profile(entry.get("profile"))
    return normalized or STANDARD_PROFILE


def profile_from_agent(agent: Any, data: Any = None) -> str:
    """Resolve profile only from server-controlled agent metadata.

    ``data`` is accepted for call-site compatibility and deliberately ignored:
    incoming telemetry/heartbeat capabilities cannot authorize a downgrade.
    An expired/detached ORM object or malformed metadata fails closed to
    standard instead of crashing ingest or activating the profile.
    """
    if agent is None:
        return STANDARD_PROFILE
    try:
        meta = getattr(agent, "meta", None)
    except Exception:
        return STANDARD_PROFILE
    return profile_from_metadata(meta)


def is_dev(profile: Any) -> bool:
    return profile == DEV_PROFILE


def effective_profile_state(agent: Any) -> dict[str, Any]:
    """Read-only, sanitized view of the server-authorized detection profile.

    The active profile comes only from ``Agent.meta`` via ``profile_from_agent``;
    client capabilities and malformed metadata never activate ``dev``. The
    returned fields are safe to expose in API responses: unexpected metadata
    types become ``None``/empty strings instead of leaking or failing schema
    validation. No mutation and no audit record occur on read.
    """
    profile = profile_from_agent(agent)
    if not is_dev(profile):
        return {
            "profile": STANDARD_PROFILE,
            "authorized_by": None,
            "user_id": None,
            "reason": "",
            "updated_at": None,
        }

    try:
        meta = getattr(agent, "meta", None)
    except Exception:
        meta = None
    entry = meta.get(PROFILE_META_KEY) if isinstance(meta, dict) else None
    if not isinstance(entry, dict):
        entry = {}

    authorized_by = entry.get("authorized_by")
    if not isinstance(authorized_by, str) or not authorized_by.strip():
        # Defensive fail-closed fallback if the profile resolver changed.
        return {
            "profile": STANDARD_PROFILE,
            "authorized_by": None,
            "user_id": None,
            "reason": "",
            "updated_at": None,
        }

    user_id = entry.get("user_id")
    if isinstance(user_id, bool) or not isinstance(user_id, int):
        user_id = None

    reason = entry.get("reason")
    if not isinstance(reason, str):
        reason = ""
    else:
        reason = reason[:500]

    updated_at = entry.get("updated_at")
    if not isinstance(updated_at, str) or not updated_at.strip():
        updated_at = None
    else:
        try:
            datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
        except (TypeError, ValueError):
            updated_at = None
        else:
            updated_at = updated_at[:64]

    return {
        "profile": DEV_PROFILE,
        "authorized_by": authorized_by[:128],
        "user_id": user_id,
        "reason": reason,
        "updated_at": updated_at,
    }


def severity_index(severity: Any) -> int:
    text = str(severity or "").strip().upper()
    try:
        return _SEVERITY_ORDER.index(text)
    except ValueError:
        return 0


def severity_name(index: int) -> str:
    return _SEVERITY_ORDER[max(0, min(index, len(_SEVERITY_ORDER) - 1))]


def adjust_severity(severity: Any, profile: str, context_sensitive: bool) -> tuple[str, dict[str, Any]]:
    """Return (effective_severity, adjustment_evidence).

    The adjustment evidence is always returned when the profile is active so
    the alert stays auditable even when the severity did not change.
    """
    original = severity_name(severity_index(severity))
    if not is_dev(profile):
        return original, {}
    if not context_sensitive:
        return original, {
            "detection_profile": DEV_PROFILE,
            "profile_applied": False,
            "profile_reason": "fact-based detection: severity unchanged under dev profile",
            "original_severity": original,
        }
    downgraded = severity_name(max(0, severity_index(original) - 1))
    return downgraded, {
        "detection_profile": DEV_PROFILE,
        "profile_applied": downgraded != original,
        "profile_reason": "context-sensitive detection downgraded one level under dev profile",
        "original_severity": original,
    }
