"""Admin-only activation control for optional Kraken lab components."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.api.v1.endpoints.deps import get_current_admin, get_current_user
from app.services.activation import (
    ActivationUnavailable,
    get_activation_status,
    set_activation_mode as set_controller_mode,
)

router = APIRouter(prefix="/activation", tags=["Activation"])


class ActivationRequest(BaseModel):
    mode: Literal["off", "sensors", "lab"]


@router.get("")
async def activation_status(_user=Depends(get_current_user)):
    return await get_activation_status()


@router.post("")
async def activation_set(payload: ActivationRequest, _admin=Depends(get_current_admin)):
    try:
        return await set_controller_mode(payload.mode)
    except ActivationUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc))
