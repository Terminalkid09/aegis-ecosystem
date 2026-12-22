"""Two-person, Ed25519-signed Brain re-point for Go agents.

Flow:
  1. Admin A creates a pending request for one agent, the target Brain API URL
     and (optionally) the target Brain's manifest public key.
  2. A different admin B approves it with an explicit URL confirmation. The
     Brain signs the canonical REPOINT_BRAIN payload with its manifest Ed25519
     key and queues the command to the agent through the normal authenticated
     command queue.
  3. The agent verifies the signature with its pinned manifest public key,
     stages `repoint.pending.json`, acks, and on restart re-enrolls on the
     target Brain using a host-bound single-use enrollment token supplied by
     MDM/operations. See docs/AGENT_REPOINT.md.
"""
from __future__ import annotations

import base64
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
from urllib.parse import urlsplit, urlunsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import log_audit
from app.core.config import settings
from app.core.deps import require_roles
from app.database.connection import get_db
from app.database.models import Agent, AgentRepointRequest, RevokedCert
from app.services import pki as _pki

router = APIRouter(tags=["Agent Repoint"])

APPROVAL_TTL = timedelta(minutes=30)
COMMAND_TTL = timedelta(minutes=60)
ACTIVE_STATUSES = ("pending", "approved", "queued")
REPOINT_PREFIX = "aegis-repoint-v1"
REPOINT_ACTION = "REPOINT_BRAIN"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def _fmt(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_brain_api_url(raw: str) -> str:
    """Canonical https API base: origin -> /api/v1; no query/userinfo/fragment."""
    value = (raw or "").strip()
    if not value or any(ch in value for ch in ("\r", "\n", "\x00")) or any(ch.isspace() for ch in value):
        raise ValueError("Brain URL is empty or contains whitespace")
    parts = urlsplit(value)
    if parts.scheme.lower() != "https":
        raise ValueError("Brain URL must use https://")
    if not parts.hostname:
        raise ValueError("Brain URL host is missing")
    if parts.username or parts.password:
        raise ValueError("Brain URL must not contain credentials")
    if parts.query or parts.fragment:
        raise ValueError("Brain URL must not contain a query or fragment")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError(f"Brain URL port is invalid: {exc}") from exc
    path = (parts.path or "").rstrip("/")
    if not path:
        path = "/api/v1"
    elif path != "/api/v1" and not path.endswith("/api/v1"):
        raise ValueError("Brain URL path must be /api/v1 or end with /api/v1")
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, "", ""))


def _current_brain_url() -> str:
    try:
        return normalize_brain_api_url(settings.PUBLIC_BASE_URL)
    except ValueError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"PUBLIC_BASE_URL is not a valid https Brain URL: {exc}",
        ) from exc


def _validate_pubkey(raw: Optional[str]) -> Optional[str]:
    value = (raw or "").strip()
    if not value:
        return None
    try:
        decoded = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="new_manifest_pubkey must be base64") from exc
    if len(decoded) != 32:
        raise HTTPException(status_code=422, detail="new_manifest_pubkey must be a 32-byte Ed25519 public key")
    return value


def build_repoint_message(
    *,
    request_id: int,
    agent_id: str,
    hostname: str,
    current_brain_url: str,
    new_brain_url: str,
    new_manifest_pubkey: str,
    issued_at: datetime,
    expires_at: datetime,
    nonce: str,
) -> str:
    """Canonical signed text. Must match aegis-agent/internal/repoint/repoint.go."""
    fields = [
        ("action", REPOINT_ACTION),
        ("request_id", str(int(request_id))),
        ("agent_id", agent_id),
        ("hostname", hostname or ""),
        ("current_brain_url", current_brain_url),
        ("new_brain_url", new_brain_url),
        ("new_manifest_pubkey", new_manifest_pubkey or ""),
        ("issued_at", _fmt(issued_at)),
        ("expires_at", _fmt(expires_at)),
        ("nonce", nonce),
    ]
    for name, value in fields:
        if any(ch in value for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"repoint field {name} contains a control character")
    lines = [REPOINT_PREFIX] + [f"{name}={value}" for name, value in fields]
    return "\n".join(lines) + "\n"


def _sign_repoint(message: str) -> str:
    priv_path = os.path.join(settings.PKI_DIR, _pki.MANIFEST_KEY)
    if not os.path.exists(priv_path):
        raise HTTPException(
            status_code=503,
            detail="Manifest Ed25519 private key missing: run PKI bootstrap",
        )
    try:
        key = _pki.load_manifest_private(priv_path)
        return key.sign(message.encode("utf-8")).hex()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Repoint Ed25519 signing failed: {exc}") from exc


def _request_out(row: AgentRepointRequest) -> Dict[str, Any]:
    now = _now()
    expired = bool(
        row.status == "pending"
        and _as_utc(row.expires_at) is not None
        and _as_utc(row.expires_at) <= now
    )
    return {
        "id": row.id,
        "agent_id": row.agent_id,
        "hostname": row.hostname,
        "current_brain_url": row.current_brain_url,
        "new_brain_url": row.new_brain_url,
        "new_manifest_pubkey": row.new_manifest_pubkey,
        "reason": row.reason,
        "status": row.status,
        "expired": expired,
        "requested_by_username": row.requested_by_username,
        "approved_by_username": row.approved_by_username,
        "nonce": row.nonce,
        "signed_payload": row.signed_payload,
        "signature": row.signature,
        "ack_details": row.ack_details,
        "created_at": _iso(row.created_at),
        "expires_at": _iso(row.expires_at),
        "approved_at": _iso(row.approved_at),
        "command_expires_at": _iso(row.command_expires_at),
        "queued_at": _iso(row.queued_at),
        "acked_at": _iso(row.acked_at),
    }


async def _is_revoked(db: AsyncSession, agent_uuid: uuid.UUID) -> bool:
    row = (await db.execute(
        select(RevokedCert.id).where(RevokedCert.agent_id == str(agent_uuid)).limit(1)
    )).scalars().first()
    return row is not None


async def _load_agent(db: AsyncSession, raw_agent_id: str, *, for_update: bool = False) -> Agent:
    try:
        agent_uuid = uuid.UUID(str(raw_agent_id))
    except (ValueError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid agent_id format") from exc
    if for_update:
        agent = (await db.execute(
            select(Agent).where(Agent.agent_id == agent_uuid).with_for_update()
        )).scalars().first()
    else:
        agent = await db.get(Agent, agent_uuid)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    return agent


async def _load_request_for_update(db: AsyncSession, request_id: int) -> AgentRepointRequest:
    """Serialize approve/queue/cancel so two admins cannot race the same request."""
    row = (await db.execute(
        select(AgentRepointRequest)
        .where(AgentRepointRequest.id == request_id)
        .with_for_update()
    )).scalars().first()
    if not row:
        raise HTTPException(status_code=404, detail="Repoint request not found")
    return row


class RepointRequestCreate(BaseModel):
    agent_id: str = Field(..., max_length=64)
    new_brain_url: str = Field(..., max_length=2048)
    new_manifest_pubkey: Optional[str] = Field(default=None, max_length=128)
    reason: Optional[str] = Field(default=None, max_length=500)


class RepointApprove(BaseModel):
    confirm_new_brain_url: str = Field(..., max_length=2048)


@router.get("/repoint/requests")
async def list_repoint_requests(
    agent_id: Optional[str] = Query(None, max_length=64),
    status: Optional[str] = Query(None, max_length=20),
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _admin=Depends(require_roles("admin")),
):
    stmt = select(AgentRepointRequest).order_by(AgentRepointRequest.id.desc()).limit(limit)
    if agent_id:
        stmt = stmt.where(AgentRepointRequest.agent_id == agent_id.strip())
    if status:
        stmt = stmt.where(AgentRepointRequest.status == status.strip().lower())
    rows = (await db.execute(stmt)).scalars().all()
    return {"items": [_request_out(r) for r in rows]}


@router.post("/repoint/requests", status_code=201)
async def create_repoint_request(
    payload: RepointRequestCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin")),
):
    # Lock the agent row so concurrent creates for the same agent serialize and
    # cannot both pass the active-request check.
    agent = await _load_agent(db, payload.agent_id, for_update=True)
    agent_uuid = agent.agent_id
    if await _is_revoked(db, agent_uuid):
        raise HTTPException(status_code=409, detail="Revoked agent cannot be re-pointed")
    current_url = _current_brain_url()
    try:
        new_url = normalize_brain_api_url(payload.new_brain_url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if new_url == current_url:
        raise HTTPException(status_code=422, detail="new_brain_url must differ from the current Brain URL")
    new_pubkey = _validate_pubkey(payload.new_manifest_pubkey)

    now = _now()
    existing = (await db.execute(
        select(AgentRepointRequest).where(
            AgentRepointRequest.agent_id == str(agent_uuid),
            AgentRepointRequest.status.in_(ACTIVE_STATUSES),
        ).order_by(AgentRepointRequest.id.desc())
    )).scalars().all()
    for row in existing:
        if row.status in ("pending", "approved", "queued"):
            if row.status == "pending":
                expires = _as_utc(row.expires_at)
            else:
                expires = _as_utc(row.command_expires_at) or _as_utc(row.expires_at)
            if expires is None or expires > now:
                raise HTTPException(
                    status_code=409,
                    detail=f"Agent already has an active re-point request (id={row.id}, status={row.status})",
                )

    row = AgentRepointRequest(
        agent_id=str(agent_uuid),
        hostname=(agent.hostname or "").strip()[:255] or None,
        current_brain_url=current_url,
        new_brain_url=new_url,
        new_manifest_pubkey=new_pubkey,
        reason=(payload.reason or "").strip()[:500] or None,
        status="pending",
        requested_by=user.id,
        requested_by_username=user.username,
        expires_at=now + APPROVAL_TTL,
    )
    db.add(row)
    await db.flush()
    await log_audit(
        db, action="agent_repoint_request", resource="agent_repoint",
        resource_id=str(row.id),
        details={
            "agent_id": str(agent_uuid), "hostname": agent.hostname,
            "current_brain_url": current_url, "new_brain_url": new_url,
            "new_manifest_pubkey": bool(new_pubkey), "reason": row.reason,
        },
        user_id=user.id, username=user.username,
        ip_address=request.client.host if request and request.client else None,
    )
    await db.commit()
    await db.refresh(row)
    return _request_out(row)


async def _enqueue_repoint(row: AgentRepointRequest) -> bool:
    from app.services.telemetry_service import send_command_to_agent
    command = {
        "command": REPOINT_ACTION,
        "request_id": row.id,
        "repoint_payload": row.signed_payload,
        "repoint_sig": row.signature,
    }
    try:
        await send_command_to_agent(row.agent_id, command)
        return True
    except Exception:
        return False


@router.post("/repoint/requests/{request_id}/approve")
async def approve_repoint_request(
    request_id: int,
    payload: RepointApprove,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin")),
):
    row = await _load_request_for_update(db, request_id)
    if row.status != "pending":
        raise HTTPException(status_code=409, detail=f"Repoint request is not pending (status={row.status})")
    now = _now()
    if _as_utc(row.expires_at) <= now:
        raise HTTPException(status_code=409, detail="Repoint request expired; create a new request")
    if row.requested_by is not None and row.requested_by == user.id:
        raise HTTPException(
            status_code=403,
            detail="Two-person approval required: the requester cannot approve this request",
        )
    try:
        confirmed = normalize_brain_api_url(payload.confirm_new_brain_url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if confirmed != row.new_brain_url:
        raise HTTPException(status_code=422, detail="confirm_new_brain_url does not match the requested URL")

    agent = await _load_agent(db, row.agent_id)
    if await _is_revoked(db, agent.agent_id):
        raise HTTPException(status_code=409, detail="Revoked agent cannot be re-pointed")
    current_url = _current_brain_url()
    if current_url != row.current_brain_url:
        raise HTTPException(
            status_code=409,
            detail="Current Brain URL changed since the request; create a new request",
        )

    nonce = secrets.token_hex(16)
    issued_at = now
    expires_at = now + COMMAND_TTL
    try:
        message = build_repoint_message(
            request_id=row.id,
            agent_id=str(agent.agent_id),
            hostname=(agent.hostname or row.hostname or ""),
            current_brain_url=row.current_brain_url,
            new_brain_url=row.new_brain_url,
            new_manifest_pubkey=row.new_manifest_pubkey or "",
            issued_at=issued_at,
            expires_at=expires_at,
            nonce=nonce,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    signature = _sign_repoint(message)

    row.nonce = nonce
    row.signed_payload = message
    row.signature = signature
    row.approved_by = user.id
    row.approved_by_username = user.username
    row.approved_at = issued_at
    row.command_expires_at = expires_at
    row.status = "approved"
    await log_audit(
        db, action="agent_repoint_approve", resource="agent_repoint",
        resource_id=str(row.id),
        details={
            "agent_id": str(agent.agent_id), "hostname": agent.hostname,
            "requested_by": row.requested_by_username,
            "new_brain_url": row.new_brain_url,
            "new_manifest_pubkey": bool(row.new_manifest_pubkey),
            "command_expires_at": _iso(expires_at),
        },
        user_id=user.id, username=user.username,
        ip_address=request.client.host if request and request.client else None,
    )
    queued = await _enqueue_repoint(row)
    if queued:
        row.status = "queued"
        row.queued_at = now
    await log_audit(
        db, action="agent_repoint_queue", resource="agent_repoint",
        resource_id=str(row.id),
        details={"agent_id": str(agent.agent_id), "queued": queued},
        user_id=user.id, username=user.username,
        ip_address=request.client.host if request and request.client else None,
    )
    await db.commit()
    await db.refresh(row)
    content = {
        "queued": queued,
        "request": _request_out(row),
        "command": {
            "command": REPOINT_ACTION,
            "request_id": row.id,
            "repoint_payload": row.signed_payload,
            "repoint_sig": row.signature,
        },
        "note": (
            "Signed repoint queued to the agent. Restart it within the command "
            "expiry after staging a host-bound enrollment token for the target Brain."
            if queued else
            "Queue unavailable: deliver the signed command manually; the Ed25519 "
            "signature remains valid until command_expires_at."
        ),
    }
    return JSONResponse(status_code=200 if queued else 202, content=content)


@router.post("/repoint/requests/{request_id}/queue")
async def queue_repoint_request(
    request_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin")),
):
    row = await _load_request_for_update(db, request_id)
    if row.status != "approved":
        raise HTTPException(status_code=409, detail=f"Repoint request is not awaiting queue (status={row.status})")
    now = _now()
    if not row.signed_payload or not row.signature or not row.command_expires_at:
        raise HTTPException(status_code=409, detail="Repoint request has no signed command")
    if _as_utc(row.command_expires_at) <= now:
        raise HTTPException(status_code=409, detail="Signed repoint command expired; create a new request")
    queued = await _enqueue_repoint(row)
    if queued:
        row.status = "queued"
        row.queued_at = now
    await log_audit(
        db, action="agent_repoint_queue", resource="agent_repoint",
        resource_id=str(row.id),
        details={"agent_id": row.agent_id, "queued": queued, "retry": True},
        user_id=user.id, username=user.username,
        ip_address=request.client.host if request and request.client else None,
    )
    await db.commit()
    await db.refresh(row)
    return {"queued": queued, "request": _request_out(row)}


@router.post("/repoint/requests/{request_id}/cancel")
async def cancel_repoint_request(
    request_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_roles("admin")),
):
    row = await _load_request_for_update(db, request_id)
    if row.status not in ("pending", "approved"):
        raise HTTPException(
            status_code=409,
            detail=(
                f"Cannot cancel re-point request in status={row.status}; a queued command "
                "may already be delivered to the agent"
            ),
        )
    previous = row.status
    row.status = "cancelled"
    await log_audit(
        db, action="agent_repoint_cancel", resource="agent_repoint",
        resource_id=str(row.id),
        details={"agent_id": row.agent_id, "previous_status": previous},
        user_id=user.id, username=user.username,
        ip_address=request.client.host if request and request.client else None,
    )
    await db.commit()
    await db.refresh(row)
    return _request_out(row)
