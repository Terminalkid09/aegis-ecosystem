"""Governed suppression matching and validation.

When a row matches, the caller skips the alert and the row increments its
counter. The rule itself remains enabled; the weekly review can see exactly
how many detections were hidden and when the suppression expires.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from typing import Any, Dict, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.core.severity import is_critical
from app.database.models import Suppression

logger = get_logger(__name__)

MAX_TTL_DAYS = 90
MIN_TTL_SECONDS = 60

SCOPE_ALIASES = {
    "parent": "parent_process_name",
    "path": "process_path",
    "hash": "file_hash",
}
ALLOWED_SCOPE_KEYS = frozenset({
    "hostname", "process_name", "process_path",
    "parent_process_name", "file_hash", "user", "agent_id",
})
_WILDCARD_CHARS = set("*?%[]")
_BROAD_PATH_ROOTS = frozenset({
    "c:/users", "c:/windows", "c:/program files", "c:/program files (x86)",
    "c:/programdata", "/users", "/home", "/etc", "/usr", "/var", "/bin",
    "/tmp", "/opt", "/root",  # nosec B108
})
_HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
_PATH_KEYS = frozenset({"process_path"})
_CASE_INSENSITIVE_KEYS = frozenset({
    "hostname", "process_name", "process_path", "parent_process_name",
    "file_hash", "user",
})


def _normalize_path(value: Any) -> str:
    text = str(value or "").strip().replace("\\", "/")
    while "//" in text:
        text = text.replace("//", "/")
    return text.rstrip("/").lower() if text != "/" else "/"


def normalize_scope(scope: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Normalizza alias e valori senza allargare il significato dello scope."""
    if scope is None:
        return {}
    if not isinstance(scope, dict):
        raise ValueError("scope must be an object")
    out: Dict[str, Any] = {}
    for raw_key, raw_value in scope.items():
        key = SCOPE_ALIASES.get(str(raw_key), str(raw_key))
        if key not in ALLOWED_SCOPE_KEYS:
            raise ValueError(f"unsupported suppression scope field: {raw_key}")
        if key in out:
            raise ValueError(f"duplicate suppression scope field: {key}")
        if isinstance(raw_value, (list, tuple, set)):
            raise ValueError("scope values must be exact scalars, not lists")
        value = str(raw_value).strip() if raw_value is not None else ""
        if not value:
            raise ValueError(f"empty suppression scope value for {key}")
        if any(ch in value for ch in _WILDCARD_CHARS):
            raise ValueError(f"wildcards are not allowed in suppression scope ({key})")
        if key in _PATH_KEYS:
            value = _normalize_path(value)
            if value in _BROAD_PATH_ROOTS or value.count("/") < 2:
                raise ValueError(
                    "process_path must point to a specific file, not a broad directory"
                )
        elif key == "file_hash":
            value = value.lower()
            if not _HASH_RE.match(value):
                raise ValueError("file_hash must be a full md5/sha1/sha256 hex digest")
        elif key in {"process_name", "parent_process_name"}:
            value = value.replace("\\", "/").rsplit("/", 1)[-1].lower()
        else:
            value = value.lower()
        if len(value) > 512:
            raise ValueError(f"suppression scope value too long ({key})")
        out[key] = value
    return out


def validate_suppression_scope(
    scope: Optional[Dict[str, Any]], rule_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Validazione stretta: niente wildcard, prefissi ampi o scope vuoto."""
    normalized = normalize_scope(scope)
    if not normalized:
        raise ValueError("scope must identify at least one exact field")
    if len(normalized) > 12:
        raise ValueError("scope supports at most 12 fields")
    if rule_id and str(rule_id).upper().startswith("AEGIS-S"):
        # Le allowlist delle regole statiche devono restare granulari.
        if not ({"process_path", "file_hash", "parent_process_name"} & set(normalized)) \
                and set(normalized) != {"hostname"}:
            raise ValueError(
                "static-rule suppression needs parent_process_name, process_path, "
                "file_hash, or an exact hostname"
            )
    return normalized


def normalize_expiry(expires_at: datetime, now: Optional[datetime] = None) -> datetime:
    now = now or datetime.now(timezone.utc)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    delta = expires_at - now
    if delta.total_seconds() < MIN_TTL_SECONDS:
        raise ValueError("expires_at must be at least 60 seconds in the future")
    if delta > timedelta(days=MAX_TTL_DAYS):
        raise ValueError(f"expires_at cannot exceed {MAX_TTL_DAYS} days")
    return expires_at


def _event_value(event: Any, key: str) -> Any:
    if isinstance(event, dict):
        if key in event:
            return event.get(key)
        aliases = {
            "parent_process_name": ("parentProcessName", "parent"),
            "process_path": ("processPath", "path"),
            "process_name": ("processName", "name"),
            "file_hash": ("fileHash", "hash"),
            "user": ("username",),
        }
        for alias in aliases.get(key, ()):
            if alias in event:
                return event.get(alias)
        return None
    return getattr(event, key, None)


def _matches(scope: Dict[str, Any], event: Any) -> bool:
    if not isinstance(scope, dict) or not scope:
        return False
    for raw_key, expected in scope.items():
        key = SCOPE_ALIASES.get(str(raw_key), str(raw_key))
        actual = _event_value(event, key)
        if actual is None:
            return False
        if key in _CASE_INSENSITIVE_KEYS:
            if key in _PATH_KEYS:
                actual_norm = _normalize_path(actual)
            else:
                actual_norm = str(actual).strip().replace("\\", "/").rsplit("/", 1)[-1].lower() \
                    if key in {"process_name", "parent_process_name"} else str(actual).strip().lower()
            if isinstance(expected, (list, tuple, set)):
                expected_norm = {
                    _normalize_path(item) if key in _PATH_KEYS
                    else (str(item).strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
                          if key in {"process_name", "parent_process_name"}
                          else str(item).strip().lower())
                    for item in expected
                }
                if actual_norm not in expected_norm:
                    return False
            elif actual_norm != (expected if key != "file_hash" else str(expected).lower()):
                # expected gia' normalizzato dal validate; confronto robusto
                expected_norm = (
                    _normalize_path(expected) if key in _PATH_KEYS
                    else (str(expected).strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
                          if key in {"process_name", "parent_process_name"}
                          else str(expected).strip().lower())
                )
                if actual_norm != expected_norm:
                    return False
        elif isinstance(expected, (list, tuple, set)):
            if actual not in expected:
                return False
        elif actual != expected:
            return False
    return True


async def find_matching_suppression(
    db: AsyncSession, rule_id: str, event: Any,
    now: Optional[datetime] = None, severity: Optional[str] = None,
) -> Optional[Suppression]:
    # A suppression must never hide a critical detection (DQ3). The check is
    # before the query so the suppressed counter cannot count it either.
    if is_critical(severity):
        return None
    now = now or datetime.now(timezone.utc)
    rows = (await db.execute(
        select(Suppression).where(
            Suppression.rule_id == rule_id,
            Suppression.active.is_(True),
            Suppression.expires_at > now,
        )
    )).scalars().all()
    for row in rows:
        scope = row.scope if isinstance(row.scope, dict) else {}
        if _matches(scope, event):
            row.suppressed_count = int(row.suppressed_count or 0) + 1
            row.last_suppressed_at = now
            await db.flush()
            return row
    return None


async def is_suppressed(
    db: AsyncSession, rule_id: str, event: Any, severity: Optional[str] = None,
) -> bool:
    try:
        return await find_matching_suppression(
            db, rule_id, event, severity=severity
        ) is not None
    except Exception as exc:
        # Hiding an alert because the suppression table is broken would turn a
        # governance feature into a detection bypass. Fail open to visibility.
        logger.warning("Suppression lookup failed for %s: %s", rule_id, exc)
        # Never roll back the caller's transaction: it also contains the
        # SIEM event that was just stored. Visibility is the safe fallback.
        return False
