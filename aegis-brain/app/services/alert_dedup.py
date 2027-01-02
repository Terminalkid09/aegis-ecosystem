"""Aggregazione alert su finestra con chiave di deduplica stabile.

Gli eventi equivalenti non creano alert duplicati: incrementano
``seen_count``, aggiornano ``first_seen``/``last_seen`` e accumulano
``evidence.occurrences`` sull'alert esistente. La chiave include sempre
l'agente e la risorsa osservata:

- regole: ``(agent_id, process.name, identity.file_hash, rule_id)``
- anomalie: ``(agent_id, process.name, metric)``
- tag/anomalie host: ``(agent_id, process.name, tag)``
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select

from app.core.severity import SEVERITY_RANK

DEFAULT_DEDUP_WINDOW_SECONDS = 3600
MAX_STORED_OCCURRENCES = 20
_MAX_KEY_PART = 512


def _clean(value: Any) -> str:
    return str(value or "").strip().lower()[:_MAX_KEY_PART]


def _basename(value: Any) -> str:
    text = _clean(value).replace("\\", "/").rsplit("/", 1)[-1]
    return text


def _path(value: Any) -> str:
    return _clean(value).replace("\\", "/")


def _digest(kind: str, parts: List[str]) -> str:
    raw = "|".join([kind] + parts)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:48]
    return f"{kind}:{digest}"


def dedup_key_for(
    kind: str,
    agent_id: Any,
    process_name: Any,
    *,
    rule_id: Any = None,
    file_hash: Any = None,
    metric: Any = None,
    tag: Any = None,
) -> str:
    """Costruisce la chiave canonica; mai include severità (non deve nascondere escalation)."""
    kind = (kind or "rule").strip().lower()[:24]
    parts = [_clean(agent_id), _basename(process_name) or "unknown"]
    if kind == "anomaly":
        parts.append(_clean(metric) or "unknown")
    elif kind in {"host", "tag"}:
        parts.append(_clean(tag) or "unknown")
    else:
        parts.append(_path(file_hash) or "-")
        parts.append(_clean(rule_id) or "unknown")
    return _digest(kind, parts)


def _aware(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return None


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def build_occurrence(alert: Any, *, timestamp: Optional[datetime] = None) -> Dict[str, Any]:
    """Rappresentazione compatta dell'occorrenza aggregata."""
    ev = getattr(alert, "evidence", None)
    evidence = ev if isinstance(ev, dict) else {}
    proc = evidence.get("process") if isinstance(evidence.get("process"), dict) else {}
    identity = evidence.get("identity") if isinstance(evidence.get("identity"), dict) else {}
    occurrence: Dict[str, Any] = {
        "timestamp": _iso(_aware(timestamp) or _aware(getattr(alert, "timestamp", None))),
        "pid": getattr(alert, "pid", None),
        "parent_pid": getattr(alert, "parent_pid", None),
        "parent_process_name": getattr(alert, "parent_process_name", None),
        "process_name": getattr(alert, "process_name", None),
        "process_path": getattr(alert, "process_path", None),
        "command_line": evidence.get("command_line") or proc.get("command_line"),
        "user": (evidence.get("user") or proc.get("user")
                 or identity.get("user")),
        "rule_id": evidence.get("rule_id") or evidence.get("rule_ids"),
        "severity": getattr(alert, "severity", None),
    }
    return {k: v for k, v in occurrence.items() if v not in (None, "", [], {})}


def _merge_evidence(
    existing: Any, alert: Any, occurrence: Dict[str, Any], new_seen: int,
    first_seen: Optional[datetime], last_seen: Optional[datetime],
) -> Dict[str, Any]:
    evidence = deepcopy(getattr(existing, "evidence", None) or {})
    if not isinstance(evidence, dict):
        evidence = {}
    occurrences = list(evidence.get("occurrences") or [])
    if occurrence and len(occurrences) < MAX_STORED_OCCURRENCES:
        occurrences.append(occurrence)
    elif occurrence and occurrences:
        occurrences[-1] = occurrence
    evidence["occurrences"] = occurrences
    evidence["occurrences_count"] = new_seen
    evidence["dedup"] = {
        "key": getattr(existing, "dedup_key", None),
        "seen_count": new_seen,
        "first_seen": _iso(first_seen),
        "last_seen": _iso(last_seen),
        "window_seconds": DEFAULT_DEDUP_WINDOW_SECONDS,
    }
    # Conserva il dettaglio dell'evento più recente senza cancellare il primo.
    for key in ("command_line", "process_identity", "evidence_quality"):
        value = (getattr(alert, "evidence", None) or {}).get(key)
        if value not in (None, "", {}, []):
            evidence.setdefault("first_value_" + key, evidence.get(key))
            evidence[key] = value
    incoming_ids = (getattr(alert, "evidence", None) or {}).get("rule_ids")
    if isinstance(incoming_ids, list) and incoming_ids:
        merged_ids = list(dict.fromkeys(list(evidence.get("rule_ids") or []) + incoming_ids))
        evidence["rule_ids"] = merged_ids
    return evidence


def _severity_rank(value: Any) -> int:
    return SEVERITY_RANK.get(str(value or "").upper(), 0)


async def aggregate_alert(
    db: Any,
    agent_id: Any,
    alert: Any,
    dedup_key: str,
    *,
    occurrence: Optional[Dict[str, Any]] = None,
    timestamp: Optional[datetime] = None,
    window_seconds: int = DEFAULT_DEDUP_WINDOW_SECONDS,
) -> Tuple[Any, bool]:
    """Restituisce ``(alert, aggregato)``.

    Se esiste un alert non risolto con la stessa chiave per lo stesso agente
    nella finestra, lo aggiorna e restituisce ``(existing, True)``. Altrimenti
    restituisce ``(alert, False)`` senza aggiungerlo alla sessione: il caller
    lo aggiunge solo se non bloccato da allowlist/policy.
    """
    now = _aware(timestamp) or datetime.now(timezone.utc)
    alert.seen_count = 1
    alert.first_seen = alert.first_seen or now
    alert.last_seen = alert.last_seen or now
    alert.dedup_key = dedup_key
    cutoff = now - timedelta(seconds=max(60, int(window_seconds or DEFAULT_DEDUP_WINDOW_SECONDS)))
    try:
        stmt = (
            select(AlertModel)
            .where(
                AlertModel.agent_id == agent_id,
                AlertModel.dedup_key == dedup_key,
                AlertModel.is_resolved.is_(False),
                func.coalesce(AlertModel.last_seen, AlertModel.timestamp) >= cutoff,
            )
            .order_by(func.coalesce(AlertModel.last_seen, AlertModel.timestamp).desc())
            .limit(1)
        )
        result = await db.execute(stmt)
        existing = result.scalars().first()
    except Exception:
        return alert, False
    if existing is None or getattr(existing, "id", None) is None:
        return alert, False
    occurrence = occurrence or build_occurrence(alert, timestamp=now)
    old_seen = int(getattr(existing, "seen_count", 1) or 1)
    new_seen = old_seen + 1
    existing.seen_count = new_seen
    first = _aware(existing.first_seen) or _aware(existing.timestamp) or now
    last = _aware(existing.last_seen) or _aware(existing.timestamp) or now
    existing.first_seen = min(first, now)
    existing.last_seen = max(last, now)
    if _severity_rank(alert.severity) > _severity_rank(existing.severity):
        old_severity = existing.severity
        existing.severity = alert.severity
        evidence = deepcopy(existing.evidence or {})
        evidence["severity_escalated_from"] = old_severity
        existing.evidence = evidence
    existing.evidence = _merge_evidence(
        existing, alert, occurrence, new_seen,
        existing.first_seen, existing.last_seen,
    )
    # Se il nuovo alert è più grave, eredita descrizione e mapping del caso peggiore.
    if alert.severity == existing.severity and _severity_rank(alert.severity) >= _severity_rank(existing.severity):
        if alert.description and len(alert.description) > len(existing.description or ""):
            existing.description = alert.description
        for attr in ("mitre_tactic_id", "mitre_technique_id", "mitre_tactic_name", "mitre_technique_name"):
            if getattr(alert, attr, None):
                setattr(existing, attr, getattr(alert, attr))
    try:
        await db.flush()
    except Exception:
        pass
    return existing, True


# Import ritardato per evitare cicli con models -> services.
from app.database.models import Alert as AlertModel  # noqa: E402
