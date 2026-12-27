"""Regole di verita' per la chiusura di alert e incidenti.

Un alert non puo' essere chiuso come risolto mentre una remediation
registrata non ha un esito positivo verificato in modo indipendente. Un ACK
dell'agente, un timeout, un target offline, uno stato ``queued``,
``completed`` o ``executed`` non sono un esito verificato: dopo l'ACK serve
una verifica esplicita registrata con attore, motivazione ed evidenza.

Dal 2026-12-27 l'endpoint ``/verify`` registra una **attestazione umana**
(``operator_attested``) con evidenza obbligatoria legata al target e fresca.
Lo stato ``verified`` resta riservato a una futura verifica tecnica
indipendente del dispositivo; l'attestazione non viene mai presentata come
verifica tecnica del device.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from typing import Any, Iterable, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import log_audit
from app.core.redaction import redact_text, sanitize_event
from app.database.models import Agent, AuditLog, RemediationAction
from app.services.fleet import ONLINE, agent_status

# Stato tecnico riservato a una futura verifica indipendente del dispositivo.
# Solo questo stato e l'attestazione umana esplicita sbloccano il resolve;
# l'attestazione non viene mai chiamata "verifica tecnica".
VERIFIED_REMEDIATION_STATUSES = frozenset({"verified"})
ATTESTED_REMEDIATION_STATUSES = frozenset({"operator_attested"})
RESOLUTION_SATISFIED_STATUSES = VERIFIED_REMEDIATION_STATUSES | ATTESTED_REMEDIATION_STATUSES
ATTESTATION_VERIFICATION_BASIS = "operator_attestation"
TECHNICAL_VERIFICATION_BASIS = "independent_technical"

# L'ACK positivo dell'agente dimostra l'esecuzione del comando, non l'esito
# sul target. Viene normalizzato in `ack_ok` e non consente di chiudere l'alert.
_ACK_POSITIVE_STATUSES = frozenset({"ok", "success", "verified", "completed", "executed"})
_VERIFIABLE_EXECUTION_STATUSES = frozenset({
    "ack_ok", "ok", "success", "failed", "timeout", "offline", "error", "denied",
})
_VERIFIABLE_SUCCESS_STATUSES = frozenset({"ack_ok", "ok", "success"})
MAX_VERIFICATION_EVIDENCE_BYTES = 8192
MAX_ATTESTATION_EVIDENCE_AGE_SECONDS = 900
MAX_ATTESTATION_CLOCK_SKEW_SECONDS = 120
REQUIRED_ATTESTATION_EVIDENCE_FIELDS = ("target", "observed_state", "method", "observed_at")
_OUTCOME_MARKER_RE = re.compile(
    r"\[outcome=(?P<outcome>\S+) by=(?P<by>\S+) at=(?P<at>\S+).*?"
    r"(?:evidence_sha256=(?P<hash>[0-9a-f]+))?\]"
)


class RemediationVerificationError(ValueError):
    pass


class RemediationOutcomeStateError(RuntimeError):
    pass


def is_verified_remediation_status(status: Any) -> bool:
    return str(status or "").strip().lower() in VERIFIED_REMEDIATION_STATUSES


def is_attested_remediation_status(status: Any) -> bool:
    return str(status or "").strip().lower() in ATTESTED_REMEDIATION_STATUSES


def is_resolution_satisfied_status(status: Any) -> bool:
    return str(status or "").strip().lower() in RESOLUTION_SATISFIED_STATUSES


def remediation_verification_basis(status: Any) -> Optional[str]:
    normalized = str(status or "").strip().lower()
    if normalized == "verified":
        return TECHNICAL_VERIFICATION_BASIS
    if normalized == "operator_attested":
        return ATTESTATION_VERIFICATION_BASIS
    return None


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


def _evidence_hash(evidence: Optional[dict[str, Any]]) -> Optional[str]:
    if evidence is None:
        return None
    return hashlib.sha256(
        json.dumps(evidence, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()[:16]


def _parse_observed_at(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise RemediationVerificationError("evidence.observed_at must be an ISO-8601 timestamp")
    raw = value.strip()
    if raw.endswith("Z") or raw.endswith("z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise RemediationVerificationError("evidence.observed_at must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise RemediationVerificationError("evidence.observed_at must include a timezone offset")
    return parsed.astimezone(timezone.utc)


def _validate_attestation_evidence(
    clean_evidence: Optional[dict[str, Any]],
    remediation: RemediationAction,
    now: datetime,
) -> None:
    if not isinstance(clean_evidence, dict):
        raise RemediationVerificationError("evidence is required for operator attestation")
    for field in REQUIRED_ATTESTATION_EVIDENCE_FIELDS:
        value = clean_evidence.get(field)
        if not isinstance(value, str) or not value.strip():
            raise RemediationVerificationError(
                f"evidence.{field} is required for operator attestation"
            )
    remediation_target = str(remediation.target or "").strip()
    if not remediation_target:
        raise RemediationVerificationError("remediation has no target to bind evidence")
    evidence_target = str(clean_evidence.get("target") or "").strip()
    if evidence_target.casefold() != remediation_target.casefold():
        raise RemediationVerificationError(
            "evidence.target does not match remediation target"
        )
    # Binding opzionale ma verificato quando il client lo fornisce.
    optional_bindings = (
        ("agent_id", str(remediation.agent_id)),
        ("alert_id", str(remediation.alert_id)),
        ("remediation_id", str(remediation.id)),
    )
    for field, expected in optional_bindings:
        provided = clean_evidence.get(field)
        if provided not in (None, "") and str(provided).strip() != expected:
            raise RemediationVerificationError(
                f"evidence.{field} does not match remediation"
            )
    observed_at = _parse_observed_at(clean_evidence.get("observed_at"))
    if observed_at > now + timedelta(seconds=MAX_ATTESTATION_CLOCK_SKEW_SECONDS):
        raise RemediationVerificationError("evidence.observed_at is in the future")
    if now - observed_at > timedelta(seconds=MAX_ATTESTATION_EVIDENCE_AGE_SECONDS):
        raise RemediationVerificationError(
            f"evidence.observed_at is stale (max {MAX_ATTESTATION_EVIDENCE_AGE_SECONDS} seconds old)"
        )
    executed_at = remediation.executed_at
    if executed_at is not None:
        if executed_at.tzinfo is None:
            executed_at = executed_at.replace(tzinfo=timezone.utc)
        if observed_at < executed_at - timedelta(seconds=MAX_ATTESTATION_CLOCK_SKEW_SECONDS):
            raise RemediationVerificationError("evidence.observed_at predates remediation execution")


def _append_outcome_marker(
    existing: Optional[str], *, outcome: str, actor_username: str, verified_at: str,
    reason: str, evidence_sha256: Optional[str], basis: Optional[str] = None,
) -> str:
    marker = (
        f"[outcome={outcome} by={actor_username[:80]} at={verified_at}"
        f" reason={reason[:200]}"
        + (f" basis={basis}" if basis else "")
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


def _last_outcome_marker(details: Optional[str]) -> Optional[re.Match[str]]:
    if not details:
        return None
    matches = list(_OUTCOME_MARKER_RE.finditer(details))
    return matches[-1] if matches else None


async def record_remediation_outcome(
    db: AsyncSession,
    remediation: RemediationAction,
    outcome: str,
    reason: str,
    user: Any,
    evidence: Optional[dict[str, Any]] = None,
    ip_address: Optional[str] = None,
) -> dict[str, Any]:
    """Registra un'attestazione umana (o un fallimento) dell'esito.

    Non modifica l'alert: il resolve resta un'azione separata. Dopo un ACK
    positivo ``/verify`` puo' registrare solo ``operator_attested``, mai
    ``verified``: e' un'attestazione dell'operatore con evidenza obbligatoria
    legata a target/agent/alert e freshness. ``verified`` resta riservato a una
    futura verifica tecnica indipendente del dispositivo.
    """
    raw_outcome = str(outcome or "").strip().lower()
    # `verified` e' accettato come alias legacy della richiesta, ma non produce
    # mai lo stato `verified`: la risposta e l'audit dicono operator_attested.
    if raw_outcome in ("verified", "attested", "operator_attested"):
        normalized = "operator_attested"
    elif raw_outcome == "failed":
        normalized = "failed"
    else:
        raise RemediationVerificationError(
            "outcome must be attested, operator_attested or failed"
        )
    clean_reason = redact_text(str(reason or "").strip(), max_len=500)
    if len(clean_reason) < 3:
        raise RemediationVerificationError("reason is required (min 3 characters)")
    clean_evidence = _clean_verification_evidence(evidence)
    evidence_hash = _evidence_hash(clean_evidence)

    current = str(remediation.status or "").strip().lower()
    actor = {
        "id": getattr(user, "id", None),
        "username": getattr(user, "username", None),
        "role": getattr(user, "role", None),
    }
    actor_username = str(getattr(user, "username", None) or "unknown")
    decided_at = datetime.now(timezone.utc)
    decided_at_iso = decided_at.isoformat()
    agent_last_seen = (await db.execute(
        select(Agent.last_seen).where(Agent.agent_id == remediation.agent_id)
    )).scalar_one_or_none()
    target_agent_status = agent_status(agent_last_seen, now=decided_at)

    async def refuse(detail: str, *, status_error: bool = True, code: str = "invalid_attestation") -> None:
        await log_audit(
            db, action="remediation_outcome_verify_refused", resource="alert",
            resource_id=str(remediation.alert_id),
            details={
                "actor": actor, "remediation_id": remediation.id,
                "alert_id": remediation.alert_id, "agent_id": str(remediation.agent_id),
                "action": remediation.action, "target": remediation.target,
                "previous_status": remediation.status, "outcome": normalized,
                "verification_basis": (
                    ATTESTATION_VERIFICATION_BASIS
                    if normalized == "operator_attested" else None
                ),
                "agent_status": target_agent_status,
                "reason": detail, "code": code, "decided_at": decided_at_iso,
            },
            user_id=getattr(user, "id", None), username=getattr(user, "username", None),
            ip_address=ip_address,
        )
        await db.flush()
        if status_error:
            raise RemediationOutcomeStateError(detail)
        raise RemediationVerificationError(detail)

    async def idempotent(existing_status: str) -> dict[str, Any]:
        return {
            "remediation_id": remediation.id,
            "alert_id": remediation.alert_id,
            "outcome": existing_status,
            "status": remediation.status,
            "verification_basis": remediation_verification_basis(remediation.status),
            "agent_status": target_agent_status,
            "changed": False,
            "idempotent": True,
        }

    # Stati terminali: niente sovrascritture silenziose. Solo un replay
    # identico (stesso attore e stessa evidenza) e' idempotente; una richiesta
    # diversa o concorrente viene rifiutata e auditata.
    if current in ("operator_attested", "verified", "failed"):
        if current == "operator_attested" and normalized == "operator_attested":
            _validate_attestation_evidence(clean_evidence, remediation, decided_at)
            marker = _last_outcome_marker(remediation.details)
            same_actor = bool(marker and marker.group("by") == actor_username[:80])
            same_evidence = bool(marker and marker.group("hash") == evidence_hash)
            if same_actor and same_evidence:
                return await idempotent(current)
            await refuse(
                "remediation already operator-attested; different actor/evidence must use audit corrections",
                code="already_attested",
            )
        if current == "failed" and normalized == "failed":
            marker = _last_outcome_marker(remediation.details)
            same_actor = bool(marker and marker.group("by") == actor_username[:80])
            same_evidence = bool(marker and marker.group("hash") == evidence_hash)
            if same_actor and same_evidence:
                return await idempotent(current)
            await refuse(
                "remediation failure already recorded; different actor/evidence must use audit corrections",
                code="already_failed",
            )
        if current == "verified":
            detail = "remediation is already technically verified; use audit for corrections"
        else:
            detail = "remediation outcome is already terminal; use audit for corrections"
        await refuse(detail, code=f"terminal_{current}")

    if normalized == "operator_attested" and current not in _VERIFIABLE_SUCCESS_STATUSES:
        detail = (
            f"Cannot attest outcome: remediation status={remediation.status or 'unknown'}; "
            "positive execution ACK required"
        )
        await refuse(detail, code="ack_required")

    if normalized == "failed" and current not in _VERIFIABLE_EXECUTION_STATUSES:
        detail = (
            f"Cannot record failed outcome: remediation status={remediation.status or 'unknown'}; "
            "execution ACK required"
        )
        await refuse(detail, code="ack_required")

    if normalized == "operator_attested":
        try:
            _validate_attestation_evidence(clean_evidence, remediation, decided_at)
        except RemediationVerificationError as exc:
            await refuse(str(exc), status_error=False, code="invalid_evidence")
        if target_agent_status != ONLINE:
            await refuse(
                f"Cannot attest success while target agent is {target_agent_status}; "
                "target offline/stale is not success",
                code="target_not_online",
            )

    # È possibile registrare un fallimento anche da uno stato già failed?
    # No: gli stati terminali sono gestiti sopra. Da qui current e' eseguibile.
    previous_status = remediation.status
    remediation.status = normalized
    remediation.details = _append_outcome_marker(
        remediation.details, outcome=normalized,
        actor_username=actor_username,
        verified_at=decided_at_iso, reason=clean_reason,
        evidence_sha256=evidence_hash,
        basis=(ATTESTATION_VERIFICATION_BASIS if normalized == "operator_attested" else None),
    )
    await db.flush()
    audit_action = (
        "remediation_outcome_attested"
        if normalized == "operator_attested" else "remediation_outcome_failed"
    )
    await log_audit(
        db, action=audit_action, resource="alert",
        resource_id=str(remediation.alert_id),
        details={
            "actor": actor, "remediation_id": remediation.id,
            "alert_id": remediation.alert_id, "agent_id": str(remediation.agent_id),
            "action": remediation.action, "target": remediation.target,
            "previous_status": previous_status, "status": remediation.status,
            "outcome": normalized,
            "verification_basis": (
                ATTESTATION_VERIFICATION_BASIS if normalized == "operator_attested" else None
            ),
            "evidence_target": (
                clean_evidence.get("target") if isinstance(clean_evidence, dict) else None
            ),
            "agent_status": target_agent_status,
            "reason": clean_reason,
            "evidence": clean_evidence, "evidence_sha256": evidence_hash,
            "decided_at": decided_at_iso,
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
        "verification_basis": (
            ATTESTATION_VERIFICATION_BASIS if normalized == "operator_attested" else None
        ),
        "agent_status": target_agent_status,
        "reason": clean_reason,
        "actor": actor,
        "evidence": clean_evidence,
        "evidence_sha256": evidence_hash,
        "decided_at": decided_at_iso,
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
            "target": row.target,
            "status": row.status,
            "verified": is_verified_remediation_status(row.status),
            "attested": is_attested_remediation_status(row.status),
            "resolution_satisfied": is_resolution_satisfied_status(row.status),
            "verification_basis": remediation_verification_basis(row.status),
        }
        for row in rows
    ]


def remediation_blockers(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [record for record in records if not record.get("resolution_satisfied")]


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
