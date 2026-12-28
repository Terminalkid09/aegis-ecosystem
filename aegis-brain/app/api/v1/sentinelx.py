"""SentinelX API: automatic rules, recent verdicts and draft block proposals."""
from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import log_audit
from app.core.deps import get_current_user, require_perm
from app.database.connection import get_db
from app.services import sentinelx

router = APIRouter(tags=["SentinelX"])


@router.get("/rules")
async def get_sentinelx_rules(
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
):
    return {
        "rules": await sentinelx.load_rules(db),
        "providers": await sentinelx.provider_status(db),
        "provider_health": await sentinelx.provider_health(db),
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
