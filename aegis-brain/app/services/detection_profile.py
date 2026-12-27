"""Explicit, auditable detection profile for opt-in developer workstations.

The profile is stored in the existing free-form ``Agent.capabilities`` JSON as
``{"detection_profile": "dev"}``. No API, event schema or UI contract changes:
an operator/agent opts in explicitly and the marker stays visible in the
capabilities audit trail and in every alert produced under the profile.

What the profile does:
* keeps raw telemetry and audit records untouched;
* lowers by one level only context-sensitive detections (path, lineage,
  interpreter/LOLBin context, resource anomaly, rate/first-seen UEBA);
* never drops an alert, never disables a rule family, never changes a
  fact-based rule (attack tool, encoded payload, log deletion, canary);
* disables automatic remediation (the custom rule can still alert).

It is not a process-name allowlist: process names such as node.exe or an IDE
have no effect unless the workstation carries the explicit capability marker.
"""
from __future__ import annotations

from typing import Any

PROFILE_CAPABILITY = "detection_profile"
STANDARD_PROFILE = "standard"
DEV_PROFILE = "dev"
_VALID_PROFILES = frozenset({DEV_PROFILE})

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
    """Return ``"dev"`` only for an explicit valid marker, else None."""
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    return normalized if normalized in _VALID_PROFILES else None


def normalize_capability_profile(caps: Any) -> Any:
    """Drop invalid ``detection_profile`` markers from a capabilities dict.

    Mirrors ``sensor_mode`` validation: unknown values are never stored as a
    healthy/active profile.
    """
    if not isinstance(caps, dict) or PROFILE_CAPABILITY not in caps:
        return caps
    normalized = normalize_profile(caps.get(PROFILE_CAPABILITY))
    if normalized is None:
        caps = dict(caps)
        caps.pop(PROFILE_CAPABILITY, None)
    else:
        caps = dict(caps)
        caps[PROFILE_CAPABILITY] = normalized
    return caps


def profile_from_capabilities(caps: Any) -> str:
    if isinstance(caps, dict):
        normalized = normalize_profile(caps.get(PROFILE_CAPABILITY))
        if normalized:
            return normalized
    return STANDARD_PROFILE


def profile_from_agent(agent: Any, data: Any = None) -> str:
    """Resolve profile from incoming telemetry capabilities or stored agent."""
    if isinstance(data, dict):
        incoming = profile_from_capabilities(data.get("capabilities"))
        if incoming == DEV_PROFILE:
            return DEV_PROFILE
    if agent is not None:
        try:
            caps = getattr(agent, "capabilities", None)
        except Exception:
            # Expired/detached ORM object after a failed commit/rollback: the
            # profile cannot be read, so fail safe to standard (do not crash
            # telemetry ingest/retry).
            caps = None
        return profile_from_capabilities(caps)
    return STANDARD_PROFILE


def is_dev(profile: Any) -> bool:
    return profile == DEV_PROFILE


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
