"""Regole di verita' per la chiusura di alert e incidenti.

Un alert non puo' essere chiuso come risolto mentre una remediation
registrata non ha un esito positivo verificato in modo indipendente. Un ACK
dell'agente, un timeout, un target offline, uno stato ``queued``,
``completed`` o ``executed`` non sono un esito verificato: dopo l'ACK serve
una verifica esplicita registrata con attore, motivazione ed evidenza.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Iterable, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import log_audit
from app.core.redaction import redact_text, sanitize_event
from app.database.models import AuditLog, RemediationAction

# Solo una verifica indipendente registrata esplicitamente dimostra che la
# remediation ha avuto l'esito positivo atteso. `ok`/`success` possono essere
# vecchi ACK o risposte di consegna e non sono sufficienti.
VERIFIED_REMEDIATION_STATUSES = frozenset({"verified"})

# L'ACK positivo dell'agente dimostra l'esecuzione del comando, non l'esito
# sul target. Viene normalizzato in `ack_ok` e non consente di chiudere l'alert.
_ACK_POSITIVE_STATUSES = frozenset({"ok", "success", "verified", "completed", "executed"})
_VERIFIABLE_EXECUTION_STATUSES = frozenset({
    "ack_ok", "ok", "success", "failed", "timeout", "offline", "error", "denied",
})
_VERIFIABLE_SUCCESS_STATUSES = frozenset({"ack_ok", "ok", "success"})
MAX_VERIFICATION_EVIDENCE_BYTES = 8192


class RemediationVerificationError(ValueError):
    pass


class RemediationOutcomeStateError(RuntimeError):
    pass


def is_verified_remediation_status(status: Any) -> bool:
    return str(status or "").strip().lower() in VERIFIED_REMEDIATION_STATUSES


def ack_remediation_status(status: Any) -> str:
    """Normalizza l'ACK dell'agente senza mai produrre uno stato verificato."""
    raw = str(status or "unknown").strip().lower()[:20] or "unknown"
    if raw in _ACK_POSITIVE_STATUSES:
        return "ack_ok"
    return raw


def _clean_verification_evidence(evidence: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if evidence is None:
        return None
    if not isinstance(evidence, dict):
        raise RemediationVerificationError("evidence must be an object")
    clean = sanitize_event(evidence)
    encoded = json.dumps(clean, ensure_ascii=False, default=str)
    if len(encoded.encode("utf-8")) > MAX_VERIFICATION_EVIDENCE_BYTES:
        raise RemediationVerificationError(
            f"evidence too large (max {MAX_VERIFICATION_EVIDENCE_BYTES} bytes)"
        )
    return clean


def _append_outcome_marker(
    existing: Optional[str], *, outcome: str, actor_username: str, verified_at: str,
    reason: str, evidence_sha256: Optional[str],
) -> str:
    marker = (
        f"[outcome={outcome} by={actor_username[:80]} at={verified_at}"
        f" reason={reason[:200]}"
        + (f" evidence_sha256={evidence_sha256}" if evidence_sha256 else "")
        + "]"
    )
    if len(marker) >= 2000:
        return marker[:2000]
    base = (existing or "").strip()
    if not base:
        return marker
    room = 2000 - len(marker) - 3
    if room <= 0:
        return marker
    return f"{base[:room]} | {marker}"


async def record_remediation_outcome(
    db: AsyncSession,
    remediation: RemediationAction,
    outcome: str,
    reason: str,
    user: Any,
    evidence: Optional[dict[str, Any]] = None,
    ip_address: Optional[str] = None,
) -> dict[str, Any]:
    """Registra una verifica indipendente dell'esito di una remediation.

    Non modifica l'alert: il resolve resta un'azione separata e usa lo stato
    `verified`. Un ACK positivo abilita solo la verifica; fallimenti, timeout,
    offline e comandi non ancora eseguiti non possono diventare `verified`.
    """
    normalized = str(outcome or "").strip().lower()
    if normalized not in ("verified", "failed"):
        raise RemediationVerificationError("outcome must be verified or failed")
    clean_reason = redact_text(str(reason or "").strip(), max_len=500)
    if len(clean_reason) < 3:
        raise RemediationVerificationError("reason is required (min 3 characters)")
    clean_evidence = _clean_verification_evidence(evidence)

    current = str(remediation.status or "").strip().lower()
    actor = {
        "id": getattr(user, "id", None),
        "username": getattr(user, "username", None),
        "role": getattr(user, "role", None),
    }
    verified_at = datetime.now(timezone.utc).isoformat()

    if current == "verified":
        if normalized == "verified":
            return {
                "remediation_id": remediation.id,
                "alert_id": remediation.alert_id,
                "outcome": "verified",
                "status": remediation.status,
                "changed": False,
                "idempotent": True,
            }
        detail = "remediation outcome is already verified; use audit for corrections"
        await log_audit(
            db, action="remediation_outcome_verify_refused", resource="alert",
            resource_id=str(remediation.alert_id),
            details={
                "actor": actor, "remediation_id": remediation.id,
                "alert_id": remediation.alert_id, "agent_id": str(remediation.agent_id),
                "previous_status": remediation.status, "outcome": normalized,
                "reason": detail, "decided_at": verified_at,
            },
            user_id=getattr(user, "id", None), username=getattr(user, "username", None),
            ip_address=ip_address,
        )
        await db.flush()
        raise RemediationOutcomeStateError(detail)

    if normalized == "verified" and current not in _VERIFIABLE_SUCCESS_STATUSES:
        detail = (
            f"Cannot verify outcome: remediation status={remediation.status or 'unknown'}; "
            "positive execution ACK required"
        )
        await log_audit(
            db, action="remediation_outcome_verify_refused", resource="alert",
            resource_id=str(remediation.alert_id),
            details={
                "actor": actor, "remediation_id": remediation.id,
                "alert_id": remediation.alert_id, "agent_id": str(remediation.agent_id),
                "previous_status": remediation.status, "outcome": normalized,
                "reason": detail, "decided_at": verified_at,
            },
            user_id=getattr(user, "id", None), username=getattr(user, "username", None),
            ip_address=ip_address,
        )
        await db.flush()
        raise RemediationOutcomeStateError(detail)

    if normalized == "failed" and current not in _VERIFIABLE_EXECUTION_STATUSES:
        detail = (
            f"Cannot record failed outcome: remediation status={remediation.status or 'unknown'}; "
            "execution ACK required"
        )
        await log_audit(
            db, action="remediation_outcome_verify_refused", resource="alert",
            resource_id=str(remediation.alert_id),
            details={
                "actor": actor, "remediation_id": remediation.id,
                "alert_id": remediation.alert_id, "agent_id": str(remediation.agent_id),
                "previous_status": remediation.status, "outcome": normalized,
                "reason": detail, "decided_at": verified_at,
            },
            user_id=getattr(user, "id", None), username=getattr(user, "username", None),
            ip_address=ip_address,
        )
        await db.flush()
        raise RemediationOutcomeStateError(detail)

    evidence_hash = None
    if clean_evidence is not None:
        evidence_hash = hashlib.sha256(
            json.dumps(clean_evidence, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
        ).hexdigest()[:16]
    previous_status = remediation.status
    remediation.status = normalized
    remediation.details = _append_outcome_marker(
        remediation.details, outcome=normalized,
        actor_username=str(getattr(user, "username", None) or "unknown"),
        verified_at=verified_at, reason=clean_reason,
        evidence_sha256=evidence_hash,
    )
    await db.flush()
    await log_audit(
        db, action=f"remediation_outcome_{normalized}", resource="alert",
        resource_id=str(remediation.alert_id),
        details={
            "actor": actor, "remediation_id": remediation.id,
            "alert_id": remediation.alert_id, "agent_id": str(remediation.agent_id),
            "action": remediation.action, "target": remediation.target,
            "previous_status": previous_status, "status": remediation.status,
            "outcome": normalized, "reason": clean_reason,
            "evidence": clean_evidence, "evidence_sha256": evidence_hash,
            "decided_at": verified_at,
        },
        user_id=getattr(user, "id", None), username=getattr(user, "username", None),
        ip_address=ip_address,
    )
    return {
        "remediation_id": remediation.id,
        "alert_id": remediation.alert_id,
        "outcome": normalized,
        "status": remediation.status,
        "previous_status": previous_status,
        "reason": clean_reason,
        "actor": actor,
        "evidence": clean_evidence,
        "evidence_sha256": evidence_hash,
        "decided_at": verified_at,
        "changed": True,
        "idempotent": False,
    }


async def remediation_evidence(
    db: AsyncSession, alert_ids: Iterable[int]
) -> list[dict[str, Any]]:
    """Restituisce tutte le remediation registrate per gli alert indicati."""
    ids = sorted({int(alert_id) for alert_id in alert_ids if alert_id is not None})
    if not ids:
        return []
    rows = (await db.execute(
        select(RemediationAction)
        .where(RemediationAction.alert_id.in_(ids))
        .order_by(RemediationAction.alert_id.asc(), RemediationAction.id.asc())
    )).scalars().all()
    return [
        {
            "id": row.id,
            "alert_id": row.alert_id,
            "action": row.action,
            "status": row.status,
            "verified": is_verified_remediation_status(row.status),
        }
        for row in rows
    ]


def remediation_blockers(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [record for record in records if not record.get("verified")]


def remediation_blocker_summary(
    blockers: Iterable[dict[str, Any]], limit: int = 5
) -> str:
    items = list(blockers)
    parts = [
        f"alert={item['alert_id']} action={item['action']} "
        f"id={item['id']} status={item['status']}"
        for item in items[:limit]
    ]
    if len(items) > limit:
        parts.append(f"+{len(items) - limit} more")
    return "; ".join(parts)


# ── disposition del singolo alert ───────────────────────────────────────────
DISPOSITIONS = frozenset({"true_positive", "false_positive", "inconclusive"})
DISPOSITION_ACTION = "alert_disposition"
MAX_DISPOSITION_EVIDENCE_BYTES = 8192


class DispositionConflict(Exception):
    def __init__(self, current_revision: int):
        super().__init__(f"disposition revision conflict (current={current_revision})")
        self.current_revision = current_revision


class DispositionValidationError(ValueError):
    pass


def normalize_disposition(value: Any) -> str:
    normalized = str(value or "").strip().lower().replace(" ", "_").replace("-", "_")
    if normalized not in DISPOSITIONS:
        raise DispositionValidationError(
            "disposition must be one of: true_positive, false_positive, inconclusive"
        )
    return normalized


def _record_from_row(row: AuditLog) -> Optional[dict[str, Any]]:
    if not row:
        return None
    details = row.details if isinstance(row.details, dict) else {}
    try:
        alert_id = int(row.resource_id)
    except (TypeError, ValueError):
        alert_id = None
    return {
        "alert_id": alert_id,
        "disposition": details.get("disposition"),
        "previous_disposition": details.get("previous_disposition"),
        "revision": int(details.get("revision") or 0),
        "reason": details.get("reason"),
        "evidence": details.get("evidence"),
        "actor": details.get("actor") or {
            "id": row.user_id, "username": row.username, "role": None,
        },
        "decided_at": details.get("decided_at")
        or (row.created_at.isoformat() if row.created_at else None),
        "correction": bool(details.get("correction")),
    }


async def latest_disposition(
    db: AsyncSession, alert_id: int
) -> Optional[dict[str, Any]]:
    """Ultima disposition registrata per l'alert, derivata dall'audit append-only."""
    row = (await db.execute(
        select(AuditLog)
        .where(AuditLog.action == DISPOSITION_ACTION,
               AuditLog.resource == "alert",
               AuditLog.resource_id == str(alert_id))
        .order_by(AuditLog.id.desc())
        .limit(1)
    )).scalars().first()
    return _record_from_row(row) if row else None


async def latest_dispositions(
    db: AsyncSession, alert_ids: Iterable[int]
) -> dict[int, dict[str, Any]]:
    """Ultima disposition per più alert in due query (nessun N+1)."""
    ids = sorted({str(int(i)) for i in alert_ids if i is not None})
    if not ids:
        return {}
    latest_ids = (
        select(func.max(AuditLog.id).label("max_id"))
        .where(AuditLog.action == DISPOSITION_ACTION,
               AuditLog.resource == "alert",
               AuditLog.resource_id.in_(ids))
        .group_by(AuditLog.resource_id)
        .subquery()
    )
    rows = (await db.execute(
        select(AuditLog).where(AuditLog.id.in_(select(latest_ids.c.max_id)))
    )).scalars().all()
    out: dict[int, dict[str, Any]] = {}
    for row in rows:
        record = _record_from_row(row)
        if record and record.get("alert_id") is not None:
            out[int(record["alert_id"])] = record
    return out


def _clean_evidence(evidence: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if evidence is None:
        return None
    if not isinstance(evidence, dict):
        raise DispositionValidationError("evidence must be an object")
    clean = sanitize_event(evidence)
    encoded = json.dumps(clean, ensure_ascii=False, default=str)
    if len(encoded.encode("utf-8")) > MAX_DISPOSITION_EVIDENCE_BYTES:
        raise DispositionValidationError(
            f"evidence too large (max {MAX_DISPOSITION_EVIDENCE_BYTES} bytes)"
        )
    return clean


async def record_disposition(
    db: AsyncSession,
    alert: Any,
    disposition: str,
    reason: str,
    user: Any,
    evidence: Optional[dict[str, Any]] = None,
    expected_revision: Optional[int] = None,
    ip_address: Optional[str] = None,
) -> dict[str, Any]:
    """Classifica un singolo alert senza modificare regole o creare suppressioni.

    La revisione cresce a ogni modifica. Un replay identico dello stesso attore
    è idempotente (non crea una nuova voce di audit). Una revisione attesa
    diversa da quella corrente produce DispositionConflict (409 a livello API).
    """
    normalized = normalize_disposition(disposition)
    clean_reason = redact_text(str(reason or "").strip(), max_len=2000)
    if len(clean_reason) < 3:
        raise DispositionValidationError("reason is required (min 3 characters)")
    clean_evidence = _clean_evidence(evidence)

    latest = await latest_disposition(db, alert.id)
    current_revision = int(latest["revision"]) if latest else 0
    if expected_revision is not None and int(expected_revision) != current_revision:
        raise DispositionConflict(current_revision)

    actor = {
        "id": getattr(user, "id", None),
        "username": getattr(user, "username", None),
        "role": getattr(user, "role", None),
    }
    if (latest and latest["disposition"] == normalized
            and latest.get("reason") == clean_reason
            and (latest.get("evidence") or None) == (clean_evidence or None)
            and (latest.get("actor") or {}).get("username") == actor["username"]):
        return {**latest, "changed": False, "idempotent": True}

    revision = current_revision + 1
    decided_at = datetime.now(timezone.utc).isoformat()
    details = {
        "alert_id": alert.id,
        "disposition": normalized,
        "previous_disposition": latest["disposition"] if latest else None,
        "revision": revision,
        "reason": clean_reason,
        "evidence": clean_evidence,
        "actor": actor,
        "decided_at": decided_at,
        "correction": bool(latest and latest["disposition"] != normalized),
        "effect": "none",
        "suppression_created": False,
        "rule_changed": False,
        "resolved_changed": False,
    }
    await log_audit(
        db, action=DISPOSITION_ACTION, resource="alert",
        resource_id=str(alert.id), details=details,
        user_id=actor["id"], username=actor["username"],
        ip_address=ip_address,
    )
    record = {
        "alert_id": alert.id,
        "disposition": normalized,
        "previous_disposition": details["previous_disposition"],
        "revision": revision,
        "reason": clean_reason,
        "evidence": clean_evidence,
        "actor": actor,
        "decided_at": decided_at,
        "correction": details["correction"],
        "changed": True,
        "idempotent": False,
    }
    return record
