"""WS-H API: /api/v1/honeytoken files, distribution, inventory, incidents."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.deps import get_current_user, require_roles
from app.database.connection import get_db
from app.models.honeytoken import HoneytokenFile, HoneytokenIncident
from app.services.honeytoken import service
from app.services.honeytoken.service import HoneytokenError, HoneytokenNotFound

router = APIRouter(tags=["Honeytokens"])


class GenerateIn(BaseModel):
    profile: str = "linux"
    mode: str = "defense"


class DistributeIn(BaseModel):
    canary_ids: Optional[List[str]] = None


class InventoryIn(BaseModel):
    entries: List[Dict[str, Any]] = Field(default_factory=list)
    mechanism: Optional[str] = None


def _iso(dt):
    return dt.isoformat() if dt else None


def _file_out(row: HoneytokenFile) -> Dict[str, Any]:
    return {
        "canary_id": row.canary_id,
        "agent_id": row.agent_id,
        "path": row.path,
        "kind": row.kind,
        "mode": getattr(row, "mode", "defense"),
        "sha256": row.sha256,
        "decoy_username": row.decoy_username,
        "state": row.state,
        "mechanism": row.mechanism,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


def _incident_out(row: HoneytokenIncident) -> Dict[str, Any]:
    return {
        "id": row.id,
        "canary_id": row.canary_id,
        "agent_id": row.agent_id,
        "alert_id": row.alert_id,
        "severity": row.severity,
        "scanner": bool(row.scanner),
        "decoy_path": row.decoy_path,
        "access_mechanism": row.access_mechanism,
        "access_process": row.access_process,
        "proposal": row.proposal,
        "containment_status": row.containment_status,
        "containment_attempted": bool(row.containment_attempted),
        "policy_rule_id": row.policy_rule_id,
        "created_at": _iso(row.created_at),
    }


def _http_error(exc: Exception) -> HTTPException:
    msg = str(exc)
    if isinstance(exc, HoneytokenNotFound) or "not found" in msg:
        return HTTPException(status_code=404, detail=msg)
    if "queue full" in msg:
        return HTTPException(status_code=409, detail=msg)
    if "queue unavailable" in msg:
        return HTTPException(status_code=503, detail=msg)
    return HTTPException(status_code=422, detail=msg)


@router.get("/files")
async def list_files(
    agent_id: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
):
    rows = await service.list_files(db, agent_id=agent_id, state=state)
    return [_file_out(r) for r in rows]


@router.post("/agents/{agent_id}/generate", status_code=201)
async def generate_files(
    agent_id: str,
    payload: GenerateIn,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    try:
        rows = await service.generate_set(
            db, agent_id, payload.profile, user.username, mode=payload.mode
        )
    except HoneytokenError as exc:
        raise _http_error(exc)
    return [_file_out(r) for r in rows]


@router.post("/agents/{agent_id}/distribute")
async def distribute_files(
    agent_id: str,
    payload: DistributeIn,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    try:
        result = await service.distribute_files(
            db, agent_id, canary_ids=payload.canary_ids, actor=user.username
        )
    except HoneytokenError as exc:
        raise _http_error(exc)
    return result


@router.post("/agents/{agent_id}/inventory")
async def request_inventory(
    agent_id: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    try:
        return await service.request_inventory(db, agent_id, user.username)
    except HoneytokenError as exc:
        raise _http_error(exc)


@router.post("/agents/{agent_id}/inventory/report")
async def report_inventory(
    agent_id: str,
    payload: InventoryIn,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    """Synchronous inventory reconciliation (same code the agent ACK uses)."""
    try:
        await service._get_agent(db, agent_id)
        rows = await service.apply_inventory(
            db, agent_id, payload.entries, mechanism=payload.mechanism
        )
    except HoneytokenError as exc:
        raise _http_error(exc)
    return {"agent_id": str(agent_id), "files": [_file_out(r) for r in rows]}


@router.post("/files/{canary_id}/retire")
async def retire_file(
    canary_id: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    try:
        row = await service.retire_file(db, canary_id, user.username)
    except HoneytokenError as exc:
        raise _http_error(exc)
    return _file_out(row)


@router.get("/incidents")
async def list_incidents(
    agent_id: Optional[str] = Query(None),
    canary_id: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
):
    rows = await service.list_incidents(db, agent_id=agent_id, canary_id=canary_id)
    return [_incident_out(r) for r in rows]


@router.post("/incidents/{incident_id}/contain")
async def contain_incident(
    incident_id: int,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    try:
        row = await service.manual_contain(db, incident_id, user.username)
    except HoneytokenError as exc:
        raise _http_error(exc)
    return _incident_out(row)
