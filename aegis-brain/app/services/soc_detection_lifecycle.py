"""Detection proposal lifecycle: draft -> reviewed -> approved -> inactive.

Approval requires an admin actor and a validated corpus backtest report. Each
transition records the rule version diff and an audit event in the API. This
module never creates, edits or activates a detection rule.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import SocDetectionProposal, SocDetectionProposalTransition
from app.services import soc_entities

PROPOSAL_STATUSES = frozenset({"draft", "reviewed", "approved", "inactive"})
PROPOSAL_TRANSITIONS = {
    "draft": frozenset({"reviewed"}),
    "reviewed": frozenset({"approved"}),
    "approved": frozenset({"inactive"}),
    "inactive": frozenset(),
}
APPROVAL_ROLES = frozenset({"admin"})
MAX_REPORT_BYTES = 16384
MAX_COUNT = 1_000_000_000
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return soc_entities.iso(value)


def _validate_count(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"backtest_report.{field} must be an integer")
    if not 0 <= value <= MAX_COUNT:
        raise ValueError(f"backtest_report.{field} must be between 0 and {MAX_COUNT}")
    return value


def validate_backtest_report(report: Any) -> Dict[str, Any]:
    """Validate and normalize a corpus backtest report (bounded, JSON-safe)."""
    if not isinstance(report, dict):
        raise ValueError("backtest_report must be an object")
    allowed = {"corpus", "corpus_sha256", "rule_version", "tp", "fp", "fn", "tn", "notes"}
    extra = set(report) - allowed
    if extra:
        raise ValueError(f"backtest_report has unsupported keys: {', '.join(sorted(extra))}")
    missing = [key for key in ("corpus", "corpus_sha256", "rule_version", "tp", "fp", "fn", "tn")
               if key not in report]
    if missing:
        raise ValueError(f"backtest_report missing required fields: {', '.join(missing)}")
    corpus = report["corpus"]
    if not isinstance(corpus, str) or not 1 <= len(corpus.strip()) <= 255:
        raise ValueError("backtest_report.corpus must be 1..255 characters")
    sha = report["corpus_sha256"]
    if not isinstance(sha, str) or not _SHA256_RE.match(sha.strip().lower()):
        raise ValueError("backtest_report.corpus_sha256 must be a 64-character hex SHA-256")
    rule_version = report["rule_version"]
    if isinstance(rule_version, bool) or not isinstance(rule_version, (str, int)):
        raise ValueError("backtest_report.rule_version must be a string or integer")
    version_text = str(rule_version).strip()
    if not 1 <= len(version_text) <= 64:
        raise ValueError("backtest_report.rule_version must be 1..64 characters")
    tp = _validate_count(report["tp"], "tp")
    fp = _validate_count(report["fp"], "fp")
    fn = _validate_count(report["fn"], "fn")
    tn = _validate_count(report["tn"], "tn")
    samples = tp + fp + fn + tn
    if samples <= 0:
        raise ValueError("backtest_report must contain at least one labelled sample")
    notes = report.get("notes")
    if notes is not None:
        if not isinstance(notes, str) or len(notes) > 2000:
            raise ValueError("backtest_report.notes must be a string of at most 2000 characters")
        notes = notes.strip() or None
    normalized = {
        "corpus": corpus.strip(),
        "corpus_sha256": sha.strip().lower(),
        "rule_version": version_text,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "samples": samples,
        "precision": round(tp / (tp + fp), 4) if (tp + fp) else 0.0,
        "recall": round(tp / (tp + fn), 4) if (tp + fn) else 0.0,
        "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else 0.0,
        "notes": notes,
    }
    try:
        encoded = json.dumps(normalized, ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"backtest_report must be JSON-serializable: {exc}") from exc
    if len(encoded) > MAX_REPORT_BYTES:
        raise ValueError(f"backtest_report too large (max {MAX_REPORT_BYTES} bytes)")
    return normalized


def build_rule_diff(proposal: SocDetectionProposal, backtest_rule_version: str) -> Dict[str, Any]:
    """Deterministic rule version diff for the proposal snapshot (no live rule)."""
    proposed = {
        "title": proposal.title,
        "severity": proposal.severity,
        "target_field": proposal.target_field,
        "pattern": proposal.pattern,
        "conditions": proposal.conditions or [],
    }
    return {
        "before": None,
        "after": proposed,
        "changed_fields": sorted(proposed),
        "proposal_rule_version": "proposal-v1",
        "backtest_rule_version": backtest_rule_version,
        "rule_created": False,
        "rule_activated": False,
        "note": "Snapshot diff only; approval does not create or activate a detection rule.",
    }


def serialize_transition(item: SocDetectionProposalTransition) -> Dict[str, Any]:
    return {
        "id": item.id,
        "proposal_id": item.proposal_id,
        "from_status": item.from_status,
        "to_status": item.to_status,
        "actor_id": item.actor_id,
        "note": item.note,
        "backtest_report": item.backtest_report,
        "rule_diff": item.rule_diff,
        "created_at": _iso(item.created_at),
    }


async def list_transitions(
    db: AsyncSession, proposal_id: int,
) -> List[SocDetectionProposalTransition]:
    rows = (await db.execute(
        select(SocDetectionProposalTransition)
        .where(SocDetectionProposalTransition.proposal_id == proposal_id)
        .order_by(SocDetectionProposalTransition.id.asc())
    )).scalars().all()
    return list(rows)


async def transition_proposal(
    db: AsyncSession, *, proposal: SocDetectionProposal, to_status: str,
    actor: Any = None, note: Optional[str] = None,
    backtest_report: Optional[Dict[str, Any]] = None,
) -> SocDetectionProposalTransition:
    target = (to_status or "").strip().lower() if isinstance(to_status, str) else ""
    if target not in PROPOSAL_STATUSES:
        raise ValueError(f"to_status must be one of {', '.join(sorted(PROPOSAL_STATUSES))}")
    current = (proposal.status or "draft").strip().lower()
    if target == current:
        raise ValueError(f"proposal is already {current}")
    if target not in PROPOSAL_TRANSITIONS.get(current, frozenset()):
        raise ValueError(f"invalid proposal transition {current} -> {target}")
    if note is not None:
        if not isinstance(note, str):
            raise ValueError("note must be a string")
        if len(note) > 4000:
            raise ValueError("note too long (max 4000)")
        note = note.strip() or None
    role = (getattr(actor, "role", None) or "").lower() if actor is not None else ""
    if target == "approved" and role not in APPROVAL_ROLES:
        raise PermissionError("only an admin can approve a detection proposal")
    normalized_report: Optional[Dict[str, Any]] = None
    rule_diff: Optional[Dict[str, Any]] = None
    if target == "approved":
        if backtest_report is None:
            raise ValueError("backtest_report is required to approve a detection proposal")
        normalized_report = validate_backtest_report(backtest_report)
        rule_diff = build_rule_diff(proposal, normalized_report["rule_version"])
    elif backtest_report is not None:
        raise ValueError("backtest_report is accepted only for the approved transition")
    previous = proposal.status
    proposal.status = target
    proposal.updated_at = _now()
    row = SocDetectionProposalTransition(
        proposal_id=proposal.id,
        from_status=previous,
        to_status=target,
        actor_id=getattr(actor, "id", None),
        note=note,
        backtest_report=normalized_report,
        rule_diff=rule_diff,
    )
    db.add(row)
    await db.flush()
    await db.refresh(row)
    return row
