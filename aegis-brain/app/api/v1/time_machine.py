from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.deps import get_current_user
from app.database.connection import get_db
from app.services.time_machine import (
    DEFAULT_WINDOW_MINUTES,
    MAX_LIMIT,
    MAX_WINDOW_MINUTES,
    build_time_machine,
)

router = APIRouter(tags=["Time Machine"])


@router.get("")
async def get_time_machine(
    at: Optional[datetime] = Query(
        None,
        description="Closed window end in ISO-8601 (UTC recommended); defaults to now.",
    ),
    minutes: int = Query(
        DEFAULT_WINDOW_MINUTES, ge=1, le=MAX_WINDOW_MINUTES,
        description="Minutes kept immediately before 'at'.",
    ),
    limit: int = Query(200, ge=1, le=MAX_LIMIT),
    sources: Optional[str] = Query(
        None,
        description="Comma-separated subset of siem,deception,alert,incident,telemetry",
        max_length=128,
    ),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    try:
        return await build_time_machine(
            db, at=at, minutes=minutes, limit=limit, sources=sources,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
