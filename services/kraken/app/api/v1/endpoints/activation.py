"""Admin-only activation control for optional Kraken lab components."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints.deps import get_current_admin, require_permission
from app.core.rbac import role_of
from app.db.session import get_db
from app.services.activation import (
    ActivationUnavailable,
    get_activation_status,
    set_activation_mode as set_controller_mode,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/activation", tags=["Activation"])


class ActivationRequest(BaseModel):
    mode: Literal["off", "sensors", "lab"]


@router.get("")
async def activation_status(_user=Depends(require_permission("ops:read"))):
    return await get_activation_status()


@router.post("")
async def activation_set(
    payload: ActivationRequest,
    admin=Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    try:
        result = await set_controller_mode(payload.mode)
    except ActivationUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="activation.set",
        target_type="activation", target_id="controller", detail={"mode": payload.mode},
    )
    await db.commit()
    return result
