"""WS-N N5 API: firewall, DNS and capture policy.

Canonical routes are /api/v1/firewall/rules, /api/v1/dns/rules and
/api/v1/capture/sessions. The legacy /api/v1/policy/* routes stay as aliases.
"""
from __future__ import annotations

import uuid
from pathlib import Path
from typing import Annotated, Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Path as ApiPath, Query, Request, Response, UploadFile
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_deps import get_current_agent
from app.core.audit import log_audit
from app.core.config import settings
from app.core.deps import get_current_user, require_perm
from app.database.connection import get_db
from app.database.models import Agent
from app.models.policy import PolicyCaptureSession, PolicyRule
from app.services.policy import service
from app.services.policy.constants import PolicyError, PolicyStateError
from app.services.policy.support import support_matrix

router = APIRouter(tags=["Network Policy"])
firewall_router = APIRouter(tags=["Firewall Policy"])
dns_router = APIRouter(tags=["DNS Policy"])
capture_router = APIRouter(tags=["Packet Capture"])

_DNS_PROVIDER = "dns_sinkhole"
_CAPTURE_ID_PATTERN = r"^[A-Za-z0-9._-]{1,64}$"
_FILTER_PATTERN = r"^[^\x00-\x1f\x7f]*$"


def _has_control(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in value)


def _reject_control(name: str, value: Optional[str]) -> None:
    if value and _has_control(value):
        raise HTTPException(status_code=422, detail=f"{name} contains invalid control characters")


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
    source: str = "live"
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
        "id": s.id, "agent_id": s.agent_id,
        "source": "ring" if s.iface == "ring" else "live", "iface": s.iface, "actor": s.actor,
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


def _family_ok(rule: PolicyRule, family: Optional[str]) -> bool:
    if family is None:
        return True
    if family == "dns":
        return rule.provider == _DNS_PROVIDER
    return rule.provider != _DNS_PROVIDER


async def _with_target_labels(db: AsyncSession, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    uuids = []
    for row in rows:
        if row.get("target_type") == "agent" and row.get("target"):
            try:
                uuids.append(uuid.UUID(str(row["target"])))
            except (ValueError, AttributeError):
                continue
    if not uuids:
        return rows
    res = await db.execute(select(Agent.agent_id, Agent.hostname).where(Agent.agent_id.in_(uuids)))
    labels = {str(aid): hostname for aid, hostname in res.all() if hostname}
    for row in rows:
        if row.get("target_type") == "agent":
            label = labels.get(str(row.get("target")))
            if label:
                row["target_label"] = label
    return rows


async def _list_rules(
    db: AsyncSession, state: Optional[str], provider: Optional[str], family: Optional[str] = None,
) -> List[Dict[str, Any]]:
    _reject_control("state", state)
    _reject_control("provider", provider)
    q = select(PolicyRule).order_by(PolicyRule.created_at.desc())
    if family == "dns":
        q = q.where(PolicyRule.provider == _DNS_PROVIDER)
    elif family == "firewall":
        q = q.where(PolicyRule.provider != _DNS_PROVIDER)
    if state:
        q = q.where(PolicyRule.state == state)
    if provider:
        q = q.where(PolicyRule.provider == provider)
    rows = (await db.execute(q)).scalars().all()
    return await _with_target_labels(db, [_rule_out(r) for r in rows])


async def _create_rule(
    db: AsyncSession, payload: PolicyRuleCreate, actor: str, family: Optional[str] = None,
) -> Dict[str, Any]:
    data = payload.model_dump()
    provider = str(payload.provider or "").strip().lower()
    if family == "dns":
        if provider not in ("", _DNS_PROVIDER):
            raise HTTPException(status_code=422, detail="DNS rules use provider dns_sinkhole")
        data["provider"] = _DNS_PROVIDER
        data["scope"] = "both"
    elif family == "firewall" and provider == _DNS_PROVIDER:
        raise HTTPException(status_code=422, detail="DNS rules must use /api/v1/dns/rules")
    try:
        rule = await service.create_rule(db, data, actor)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _rule_out(rule)


async def _get_rule_or_404(db: AsyncSession, rule_id: str, family: Optional[str] = None) -> PolicyRule:
    if not rule_id or len(rule_id) > 128 or _has_control(rule_id):
        raise HTTPException(status_code=422, detail="invalid policy rule id")
    rule = await db.get(PolicyRule, rule_id)
    if rule is None or not _family_ok(rule, family):
        raise HTTPException(status_code=404, detail=f"policy rule not found: {rule_id}")
    return rule


async def _approve_rule(db: AsyncSession, rule_id: str, actor: str, family: Optional[str] = None) -> Dict[str, Any]:
    await _get_rule_or_404(db, rule_id, family)
    try:
        rule = await service.approve_rule(db, rule_id, actor)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _rule_out(rule)


async def _dry_run_rule(db: AsyncSession, rule_id: str, family: Optional[str] = None) -> Dict[str, Any]:
    await _get_rule_or_404(db, rule_id, family)
    try:
        return await service.dry_run_rule(db, rule_id)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)


async def _apply_rule(db: AsyncSession, rule_id: str, actor: str, family: Optional[str] = None) -> Dict[str, Any]:
    await _get_rule_or_404(db, rule_id, family)
    try:
        rule = await service.apply_rule(db, rule_id, actor)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _rule_out(rule)


async def _rollback_rule(db: AsyncSession, rule_id: str, actor: str, family: Optional[str] = None) -> Dict[str, Any]:
    await _get_rule_or_404(db, rule_id, family)
    try:
        rule = await service.rollback_rule(db, rule_id, actor)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _rule_out(rule)


async def _rule_devices(db: AsyncSession, rule_id: str, family: Optional[str] = None) -> List[Dict[str, Any]]:
    await _get_rule_or_404(db, rule_id, family)
    try:
        rows = await service.list_rule_devices(db, rule_id)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    # Resolve agent UUID device ids to recognizable hostnames.
    uuids = []
    for row in rows:
        try:
            uuids.append(uuid.UUID(str(row.get("device_id"))))
        except (ValueError, AttributeError):
            continue
    labels: Dict[str, Dict[str, Any]] = {}
    if uuids:
        res = await db.execute(
            select(Agent.agent_id, Agent.hostname, Agent.os_type).where(Agent.agent_id.in_(uuids))
        )
        for aid, hostname, os_type in res.all():
            labels[str(aid)] = {
                "device_label": hostname or str(aid),
                "os_type": os_type,
            }
    for row in rows:
        row.update(labels.get(str(row.get("device_id")), {}))
    return rows


# ── legacy /policy aliases ───────────────────────────────────────────────────


@router.get("/providers/support")
async def get_provider_support(_user=Depends(get_current_user)):
    """Static, honest provider/OS/action support matrix (no live probe)."""
    return support_matrix()


@router.get("/rules")
async def list_rules(
    state: Optional[str] = Query(None), provider: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    return await _list_rules(db, state, provider)


@router.post("/rules", status_code=201)
async def create_rule(
    payload: PolicyRuleCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("rules")),
):
    rule = await _create_rule(db, payload, user.username)
    return (await _with_target_labels(db, [rule]))[0]


@router.get("/rules/{rule_id}")
async def get_rule(
    rule_id: str, db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    return (await _with_target_labels(db, [_rule_out(await _get_rule_or_404(db, rule_id))]))[0]


@router.post("/rules/{rule_id}/approve")
async def approve_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    return await _approve_rule(db, rule_id, user.username)


@router.post("/rules/{rule_id}/dry-run")
async def dry_run_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    _user=Depends(require_perm("rules")),
):
    return await _dry_run_rule(db, rule_id)


@router.post("/rules/{rule_id}/apply")
async def apply_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    return await _apply_rule(db, rule_id, user.username)


@router.post("/rules/{rule_id}/rollback")
async def rollback_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    return await _rollback_rule(db, rule_id, user.username)


@router.get("/rules/{rule_id}/devices")
async def rule_devices(
    rule_id: str, db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    return await _rule_devices(db, rule_id)


# ── canonical /firewall routes ──────────────────────────────────────────────


@firewall_router.get("/rules")
async def list_firewall_rules(
    state: Optional[str] = Query(None), provider: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    return await _list_rules(db, state, provider, "firewall")


@firewall_router.post("/rules", status_code=201)
async def create_firewall_rule(
    payload: PolicyRuleCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("rules")),
):
    rule = await _create_rule(db, payload, user.username, "firewall")
    return (await _with_target_labels(db, [rule]))[0]


@firewall_router.get("/rules/{rule_id}")
async def get_firewall_rule(
    rule_id: str, db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    return (await _with_target_labels(db, [_rule_out(await _get_rule_or_404(db, rule_id, "firewall"))]))[0]


@firewall_router.post("/rules/{rule_id}/approve")
async def approve_firewall_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    return await _approve_rule(db, rule_id, user.username, "firewall")


@firewall_router.post("/rules/{rule_id}/dry-run")
async def dry_run_firewall_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    _user=Depends(require_perm("rules")),
):
    return await _dry_run_rule(db, rule_id, "firewall")


@firewall_router.post("/rules/{rule_id}/apply")
async def apply_firewall_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    return await _apply_rule(db, rule_id, user.username, "firewall")


@firewall_router.post("/rules/{rule_id}/rollback")
async def rollback_firewall_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    return await _rollback_rule(db, rule_id, user.username, "firewall")


@firewall_router.get("/rules/{rule_id}/devices")
async def firewall_rule_devices(
    rule_id: str, db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    return await _rule_devices(db, rule_id, "firewall")


@firewall_router.get("/targets")
async def list_firewall_targets(
    db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    rows = (await db.execute(
        select(Agent).order_by(Agent.is_demo, Agent.hostname, Agent.agent_id)
    )).scalars().all()
    agents: List[Dict[str, Any]] = []
    groups = set()
    for agent in rows:
        meta = agent.meta if isinstance(agent.meta, dict) else {}
        group = meta.get("group")
        group_str = str(group) if group else None
        if group_str:
            groups.add(group_str)
        agents.append({
            "agent_id": str(agent.agent_id),
            "hostname": agent.hostname,
            "os_type": agent.os_type,
            "agent_type": agent.agent_type,
            "ip_address": agent.ip_address,
            "last_seen": _iso(agent.last_seen),
            "is_demo": bool(agent.is_demo),
            "group": group_str,
        })
    return {"agents": agents, "groups": sorted(groups)}


# ── canonical /dns routes ───────────────────────────────────────────────────


@dns_router.get("/rules")
async def list_dns_rules(
    state: Optional[str] = Query(None), provider: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    return await _list_rules(db, state, provider, "dns")


@dns_router.post("/rules", status_code=201)
async def create_dns_rule(
    payload: PolicyRuleCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("rules")),
):
    return await _create_rule(db, payload, user.username, "dns")


@dns_router.get("/rules/{rule_id}")
async def get_dns_rule(
    rule_id: str, db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    return (await _with_target_labels(db, [_rule_out(await _get_rule_or_404(db, rule_id, "dns"))]))[0]


@dns_router.post("/rules/{rule_id}/approve")
async def approve_dns_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    return await _approve_rule(db, rule_id, user.username, "dns")


@dns_router.post("/rules/{rule_id}/dry-run")
async def dry_run_dns_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    _user=Depends(require_perm("rules")),
):
    return await _dry_run_rule(db, rule_id, "dns")


@dns_router.post("/rules/{rule_id}/apply")
async def apply_dns_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    return await _apply_rule(db, rule_id, user.username, "dns")


@dns_router.post("/rules/{rule_id}/rollback")
async def rollback_dns_rule(
    rule_id: str, db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("manage")),
):
    return await _rollback_rule(db, rule_id, user.username, "dns")


@dns_router.get("/rules/{rule_id}/devices")
async def dns_rule_devices(
    rule_id: str, db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    return await _rule_devices(db, rule_id, "dns")


# ── capture sessions (legacy /policy/capture aliases + canonical /capture) ──


@router.post("/capture/sessions", status_code=201)
@capture_router.post("/sessions", status_code=201)
async def create_capture(
    payload: CaptureCreate, request: Request, db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("triage")),
):
    try:
        session = await service.create_capture_session(db, payload.model_dump(), user.username)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    await log_audit(
        db,
        action="capture.request",
        resource="policy_capture_session",
        resource_id=session.id,
        details={
            "agent_id": session.agent_id,
            "source": "ring" if session.iface == "ring" else "live",
            "iface": session.iface,
            "duration_s": session.duration_s,
            "max_bytes": session.max_bytes,
            "max_packets": session.max_packets,
            "reason": session.reason,
        },
        user_id=getattr(user, "id", None),
        username=getattr(user, "username", None),
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    await db.commit()
    return _capture_out(session)


@router.post("/capture/sessions/{session_id}/stop")
@capture_router.post("/sessions/{session_id}/stop")
async def stop_capture(
    session_id: Annotated[str, ApiPath(pattern=_CAPTURE_ID_PATTERN)], db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("triage")),
):
    try:
        session = await service.stop_capture_session(db, session_id, user.username)
    except (PolicyError, PolicyStateError) as exc:
        raise _http_error(exc)
    return _capture_out(session)


@router.get("/capture/sessions")
@capture_router.get("/sessions")
async def list_captures(
    agent_id: Optional[str] = Query(None, max_length=64, pattern=_FILTER_PATTERN),
    state: Optional[str] = Query(None, max_length=32, pattern=_FILTER_PATTERN),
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
@capture_router.get("/sessions/{session_id}")
async def get_capture(
    session_id: Annotated[str, ApiPath(pattern=_CAPTURE_ID_PATTERN)], db: AsyncSession = Depends(get_db), _user=Depends(get_current_user),
):
    session = await db.get(PolicyCaptureSession, session_id)
    if session is None:
        raise HTTPException(status_code=404, detail=f"capture session not found: {session_id}")
    return _capture_out(session)


@router.post("/capture/sessions/{session_id}/upload")
@capture_router.post("/sessions/{session_id}/upload")
async def upload_capture(
    session_id: Annotated[str, ApiPath(pattern=_CAPTURE_ID_PATTERN)], request: Request,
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
    await log_audit(
        db,
        action="capture.upload",
        resource="policy_capture_session",
        resource_id=session.id,
        details={
            "agent_id": str(agent.agent_id),
            "source": "ring" if session.iface == "ring" else "live",
            "file_bytes": session.file_bytes,
            "file_sha256": session.file_sha256,
        },
        username=f"agent:{agent.agent_id}",
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    await db.commit()
    return _capture_out(session)


def _capture_file_response(session: PolicyCaptureSession) -> Response:
    """Serve a bounded pcap in memory, like deploy artifacts.

    Starlette FileResponse under the app's BaseHTTPMiddleware can drop the
    response body; capture files are capped at POLICY_CAPTURE_MAX_BYTES (50 MiB).
    """
    if not session.file_path:
        raise HTTPException(status_code=404, detail=f"capture file not found: {session.id}")
    path = Path(session.file_path).resolve()
    cap_dir = Path(getattr(settings, "POLICY_CAPTURE_DIR", "/app/artifacts/captures")).resolve()
    try:
        path.relative_to(cap_dir)
    except ValueError:
        raise HTTPException(status_code=404, detail=f"capture file not found: {session.id}") from None
    if not path.is_file():
        raise HTTPException(status_code=404, detail=f"capture file not found: {session.id}")
    return Response(
        content=path.read_bytes(),
        media_type="application/vnd.tcpdump.pcap",
        headers={"Content-Disposition": f'attachment; filename="{session.id}.pcap"'},
    )


async def _download_capture(
    db: AsyncSession, session_id: str, request: Request, user,
) -> Response:
    session = await db.get(PolicyCaptureSession, session_id)
    if session is None:
        raise HTTPException(status_code=404, detail=f"capture session not found: {session_id}")
    response = _capture_file_response(session)
    await log_audit(
        db,
        action="capture.download",
        resource="policy_capture_session",
        resource_id=session.id,
        details={
            "agent_id": session.agent_id,
            "source": "ring" if session.iface == "ring" else "live",
            "file_sha256": session.file_sha256,
            "file_bytes": session.file_bytes,
        },
        user_id=getattr(user, "id", None),
        username=getattr(user, "username", None),
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    await db.commit()
    return response


@router.get("/capture/sessions/{session_id}/download")
@capture_router.get("/sessions/{session_id}/download")
async def download_capture(
    session_id: Annotated[str, ApiPath(pattern=_CAPTURE_ID_PATTERN)], request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_perm("triage")),
):
    return await _download_capture(db, session_id, request, user)
