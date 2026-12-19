"""WS-N N5 API: /api/v1/policy rules, approval, dry-run, apply, rollback, capture."""
from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_deps import get_current_agent
from app.core.config import settings
from app.core.deps import get_current_user, require_roles
from app.database.connection import get_db
from app.models.policy import PolicyCaptureSession, PolicyRule
from app.services.policy import service
from app.services.policy.constants import PolicyError, PolicyStateError

router = APIRouter(tags=["Network Policy"])


class PolicyRuleCreate(BaseModel):
    action: str = ""
    selector: str = ""
    value: Any = None
    match: Any = None
    ttl_s: Any = None
    scope: str = "ingress"
    reason: str = ""
    incident_id: Optional[str] = None
    ticket_ref: Optional[str] = None
    provider: str = ""
    target_type: Optional[str] = None
    target: Optional[str] = None
    force_shared_ip: bool = False


class CaptureCreate(BaseModel):
    agent_id: str
    iface: str = "any"
    reason: str = ""
    duration_s: int = 60
    max_bytes: int = 10 * 1024 * 1024
    max_packets: int = 100000


def _iso(dt):
    return dt.isoformat() if dt else None


def _rule_out(rule: PolicyRule) -> Dict[str, Any]:
    return {
        "id": rule.id, "created_by": rule.created_by,
        "created_at": _iso(rule.created_at), "updated_at": _iso(rule.updated_at),
        "action": rule.action, "selector": rule.selector, "value": rule.value,
        "match": rule.match or {}, "ttl_s": rule.ttl_s, "scope": rule.scope,
        "reason": rule.reason, "incident_id": rule.incident_id,
        "ticket_ref": rule.ticket_ref, "state": rule.state,
        "provider": rule.provider, "target_type": rule.target_type,
        "target": rule.target, "force_shared_ip": bool(rule.force_shared_ip),
        "nonce": rule.nonce, "approved_by": rule.approved_by,
        "approved_at": _iso(rule.approved_at), "applied_at": _iso(rule.applied_at),
        "expires_at": _iso(rule.expires_at),
        "rollback_token": rule.rollback_token,
        "pending_target_state": rule.pending_target_state,
        "last_error": rule.last_error,
    }


def _capture_out(s: PolicyCaptureSession) -> Dict[str, Any]:
    return {
        "id": s.id, "agent_id": s.agent_id, "iface": s.iface, "actor": s.actor,
        "reason": s.reason, "duration_s": s.duration_s, "max_bytes": s.max_bytes,
        "max_packets": s.max_packets, "state": s.state, "detail": s.detail,
        "file_sha256": s.file_sha256, "file_bytes": s.file_bytes,
        "created_by": s.created_by, "created_at": _iso(s.created_at),
        "updated_at": _iso(s.updated_at), "completed_at": _iso(s.completed_at),
    }


def _http_error(exc: Exception) -> HTTPException:
    if isinstance(exc, PolicyError):
        return HTTPException(status_code=422, detail=str(exc))
    if isinstance(exc, PolicyStateError):
        msg = str(exc)
        status = 404 if "not found" in msg else 409
        return HTTPException(status_code=status, detail=msg)
    return HTTPException(status_code=400, detail=str(exc))


@router.get("/rules")
async def list_rules(
    state: Optional[str] = Query(None), provider: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    q = select(PolicyRule).order_by(PolicyRule.created_at.desc())
    if state:
        q = q.where(PolicyRule.state == state)
    if provider:
        q = q.where(PolicyRule.provider == provider)
    rows = (await db.execute(q)).scalars().all()
    return [_rule_out(r) for r in rows]


@router.post("/rules", status_code=201)
async def create_rule(
    payload: PolicyRuleCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    try:
        rule = await service.create_rule(db, payload.model_dump(), user.username)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _rule_out(rule)


@router.get("/rules/{rule_id}")
async def get_rule(
    rule_id: str, db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    rule = await db.get(PolicyRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"policy rule not found: {rule_id}")
    return _rule_out(rule)


@router.post("/rules/{rule_id}/approve")
async def approve_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin")),
):
    try:
        rule = await service.approve_rule(db, rule_id, user.username)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _rule_out(rule)


@router.post("/rules/{rule_id}/dry-run")
async def dry_run_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    _user=Depends(require_roles("admin", "analyst")),
):
    try:
        return await service.dry_run_rule(db, rule_id)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)


@router.post("/rules/{rule_id}/apply")
async def apply_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin")),
):
    try:
        rule = await service.apply_rule(db, rule_id, user.username)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _rule_out(rule)


@router.post("/rules/{rule_id}/rollback")
async def rollback_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin")),
):
    try:
        rule = await service.rollback_rule(db, rule_id, user.username)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _rule_out(rule)


@router.get("/rules/{rule_id}/devices")
async def rule_devices(
    rule_id: str, db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    try:
        return await service.list_rule_devices(db, rule_id)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)


@router.post("/capture/sessions", status_code=201)
async def create_capture(
    payload: CaptureCreate, db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    try:
        session = await service.create_capture_session(db, payload.model_dump(), user.username)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _capture_out(session)


@router.post("/capture/sessions/{session_id}/stop")
async def stop_capture(
    session_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin", "analyst")),
):
    try:
        session = await service.stop_capture_session(db, session_id, user.username)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _capture_out(session)


@router.get("/capture/sessions")
async def list_captures(
    agent_id: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
):
    stmt = (
        select(PolicyCaptureSession)
        .order_by(PolicyCaptureSession.created_at.desc())
        .limit(limit)
    )
    if agent_id:
        stmt = stmt.where(PolicyCaptureSession.agent_id == agent_id)
    if state:
        stmt = stmt.where(PolicyCaptureSession.state == state)
    rows = (await db.execute(stmt)).scalars().all()
    return [_capture_out(s) for s in rows]


@router.get("/capture/sessions/{session_id}")
async def get_capture(
    session_id: str, db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    session = await db.get(PolicyCaptureSession, session_id)
    if session is None:
        raise HTTPException(status_code=404, detail=f"capture session not found: {session_id}")
    return _capture_out(session)


@router.post("/capture/sessions/{session_id}/upload")
async def upload_capture(
    session_id: str,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    agent=Depends(get_current_agent),
):
    max_bytes = int(getattr(settings, "POLICY_CAPTURE_MAX_BYTES", 52428800))
    content = await file.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise HTTPException(status_code=413, detail="capture upload exceeds max_bytes cap")
    try:
        session = await service.accept_capture_upload(
            db, session_id, agent.agent_id, file.filename or "capture.pcap", content,
        )
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _capture_out(session)
