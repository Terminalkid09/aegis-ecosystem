"""SentinelX API: automatic rules, recent verdicts and draft block proposals."""
from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import log_audit
from app.core.deps import get_current_user, require_perm
from app.database.connection import get_db
from app.services import sentinelx, sentinelx_rule_proposals

router = APIRouter(tags=["SentinelX"])


def _osint_status(providers: Dict[str, bool], health: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    blocked = sorted(name for name, item in health.items() if item.get("badge") == "blocked")
    degraded = sorted(name for name, item in health.items() if item.get("badge") == "degraded")
    unverified = sorted(name for name, item in health.items() if item.get("badge") == "unverified")
    if not any(providers.values()):
        return {
            "mode": "lab-only",
            "badge": "LAB-ONLY",
            "degraded": True,
            "blocked": blocked,
            "degraded_providers": degraded,
            "unverified": unverified,
            "note": (
                "LAB-ONLY: no keyed OSINT provider is configured; enrichment uses cached/local "
                "reports only. This is not full live provider coverage and supports no production claim."
            ),
        }
    if blocked or degraded or unverified:
        return {
            "mode": "degraded",
            "badge": "DEGRADED",
            "degraded": True,
            "blocked": blocked,
            "degraded_providers": degraded,
            "unverified": unverified,
            "note": (
                "DEGRADED: at least one OSINT provider is blocked, failing or unverified; "
                "verdicts from partial coverage must not be shown as complete."
            ),
        }
    return {
        "mode": "live",
        "badge": "OK",
        "degraded": False,
        "blocked": [],
        "degraded_providers": [],
        "unverified": [],
        "note": "OK: configured providers have usable recorded responses.",
    }


@router.get("/rules")
async def get_sentinelx_rules(
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
):
    providers = await sentinelx.provider_status(db)
    health = await sentinelx.provider_health(db)
    return {
        "rules": await sentinelx.load_rules(db),
        "providers": providers,
        "provider_health": health,
        "osint_status": _osint_status(providers, health),
    }


@router.patch("/rules/{rule_id}")
async def update_sentinelx_rule(
    rule_id: str,
    payload: Dict[str, Any] = Body(...),
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    try:
        updated = await sentinelx.update_rule_config(
            db, rule_id, payload, updated_by=getattr(user, "id", None), commit=False,
        )
    except KeyError:
        raise HTTPException(status_code=404, detail="SentinelX rule not found")
    except sentinelx.SentinelXError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    await log_audit(
        db, action="sentinelx.rule_update", resource="sentinelx_rule",
        resource_id=rule_id, details={"changed": payload},
        user_id=getattr(user, "id", None), username=getattr(user, "username", None),
        ip_address=request.client.host if request and request.client else None,
    )
    await db.commit()
    return updated


@router.get("/verdicts")
async def get_sentinelx_verdicts(
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
):
    return {"items": await sentinelx.list_recent_verdicts(db, limit=limit)}


@router.get("/proposals")
async def get_sentinelx_proposals(
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
):
    return {"items": await sentinelx.list_proposals(db, limit=limit)}


class RuleProposalApproval(BaseModel):
    activate: bool = False
    reason: Optional[str] = Field(default=None, max_length=500)


@router.get("/rule-proposals")
async def get_sentinelx_rule_proposals(
    status: Optional[str] = Query(None, pattern="^(proposed|approved|rejected)$"),
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
):
    """List SentinelX custom-rule proposals with their validation evidence."""
    return await sentinelx_rule_proposals.list_rule_proposals(db, status=status)


@router.post("/rule-proposals/scan")
async def scan_sentinelx_rule_proposals(
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    """Generate and persist broad, negative-validated rule proposals."""
    payload = await sentinelx_rule_proposals.scan_rule_proposals(db, commit=False)
    await log_audit(
        db, action="sentinelx.rule_proposals_scan",
        resource="sentinelx_rule_proposal", resource_id="scan",
        details={
            "proposals": len(payload.get("items") or []),
            "stats": payload.get("stats") or {},
            "rejections_sample": (payload.get("rejections") or [])[:10],
        },
        user_id=getattr(user, "id", None), username=getattr(user, "username", None),
        ip_address=request.client.host if request and request.client else None,
    )
    await db.commit()
    return payload


@router.post("/rule-proposals/{proposal_id}/approve")
async def approve_sentinelx_rule_proposal(
    proposal_id: str,
    payload: RuleProposalApproval,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    """Approve a validated proposal and create an inactive CustomRule by default."""
    try:
        item, rule = await sentinelx_rule_proposals.approve_rule_proposal(
            db, proposal_id,
            actor_id=getattr(user, "id", None),
            actor_username=getattr(user, "username", None) or "unknown",
            activate=payload.activate,
            reason=payload.reason,
            commit=False,
        )
    except KeyError:
        raise HTTPException(status_code=404, detail="Rule proposal not found")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if rule is not None:
        await log_audit(
            db, action="sentinelx.rule_proposal_approved",
            resource="sentinelx_rule_proposal", resource_id=proposal_id,
            details={
                "rule_id": rule.id, "name": rule.name,
                "is_active": bool(rule.is_active),
                "target_field": rule.target_field, "pattern": rule.pattern,
                "conditions": rule.conditions,
                "reason": payload.reason,
                "validation": item.get("validation") or {},
                "support": item.get("support") or {},
            },
            user_id=getattr(user, "id", None), username=getattr(user, "username", None),
            ip_address=request.client.host if request and request.client else None,
        )
        await db.commit()
    return {
        "proposal": item,
        "created": rule is not None,
        "rule": {
            "id": rule.id, "name": rule.name,
            "target_field": rule.target_field, "pattern": rule.pattern,
            "severity": rule.severity, "is_active": bool(rule.is_active),
            "conditions": rule.conditions,
        } if rule is not None else None,
    }


@router.get("/jobs")
async def get_sentinelx_jobs(
    limit: int = Query(50, ge=1, le=200),
    _user=Depends(get_current_user),
):
    """Read-only state of durable OSINT enrichment jobs (no secrets)."""
    return await sentinelx.list_enrichment_jobs(limit=limit)
