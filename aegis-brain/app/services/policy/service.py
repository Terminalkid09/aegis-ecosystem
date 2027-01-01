"""WS-N policy service: store, approval, dry-run, apply, rollback, TTL expiry.

State changes go through ``_transition`` which writes a ``PolicyTransition``
row (actor, before, after, provider response) in the same transaction.
"""
from __future__ import annotations

import hashlib
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import redis.asyncio as redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.redis_utils import get_redis_url
from app.database.models import Agent
from app.models.policy import (
    PolicyCaptureSession, PolicyRule, PolicyRuleDevice, PolicyTransition, utc_now,
)
from app.services.command_queue import enqueue_command
from app.services.policy.aegis_agent import (
    expected_ruleset_hash,
)
from app.services.policy.constants import (
    ERR_UNKNOWN_TARGET, TRANSITIONS, PolicyError, PolicyStateError,
)
from app.services.policy.providers import ProviderResult, RuleView, get_provider
from app.services.policy.validation import validate_rule

_POLICY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_DETAIL_POLICY_RE = re.compile(r"policy_id=([A-Za-z0-9._-]+)")
_DETAIL_STATE_RE = re.compile(r"state=([a-z_]+)")
_DETAIL_HASH_RE = re.compile(r"ruleset_hash=([0-9a-fA-F]*)")
_DETAIL_CAPTURE_SESSION_RE = re.compile(r"\bsession=([A-Za-z0-9._-]+)")


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _metric(name: str, labels: str = "", value: int = 1):
    try:
        from app.core.metrics import inc
        inc(name, value, labels)
    except Exception:
        pass


def _gauge(name: str, value: float):
    try:
        from app.core.metrics import set_gauge
        set_gauge(name, value)
    except Exception:
        pass


def _transition(
    db: AsyncSession, rule: PolicyRule, to_state: str, actor: str,
    detail: Optional[str] = None, provider_response: Optional[Dict[str, Any]] = None,
) -> None:
    current = rule.state
    if current != to_state and to_state not in TRANSITIONS.get(current, set()):
        raise PolicyStateError(f"invalid transition {current} -> {to_state}")
    row = PolicyTransition(
        rule_id=rule.id, from_state=current, to_state=to_state, actor=actor,
        detail=(detail or "")[:4000] or None, provider_response=provider_response,
        created_at=utc_now(),
    )
    rule.state = to_state
    rule.updated_at = utc_now()
    db.add(row)
    _metric("aegis_policy_transitions_total", f'to="{to_state}"')


async def _get_rule(db: AsyncSession, rule_id: str) -> PolicyRule:
    rule = await db.get(PolicyRule, rule_id)
    if rule is None:
        raise PolicyStateError(f"policy rule not found: {rule_id}")
    return rule


async def resolve_target_agents(db: AsyncSession, rule_or_type: Any, target: Optional[str] = None) -> List[Agent]:
    if isinstance(rule_or_type, PolicyRule):
        target_type, target = rule_or_type.target_type, rule_or_type.target
    else:
        target_type = rule_or_type
    if not target_type or not target:
        raise PolicyError(ERR_UNKNOWN_TARGET % (target_type, target))
    res = await db.execute(select(Agent))
    agents = list(res.scalars().all())
    if target_type == "agent":
        try:
            wanted = uuid.UUID(str(target))
        except (ValueError, AttributeError):
            wanted = None
        matches = [
            a for a in agents
            if (wanted is not None and a.agent_id == wanted)
            or str(a.agent_id) == str(target)
            or (a.hostname or "").lower() == str(target).lower()
        ]
    elif target_type == "group":
        matches = [a for a in agents if (a.meta or {}).get("group") == target]
    else:
        matches = []
    if not matches:
        raise PolicyError(ERR_UNKNOWN_TARGET % (target_type, target))
    return matches


async def create_rule(
    db: AsyncSession, payload: Dict[str, Any], actor: str, *, commit: bool = True,
) -> PolicyRule:
    normalized = validate_rule(payload)
    rule_id = "pol_" + uuid.uuid4().hex[:20]
    rule = PolicyRule(
        id=rule_id, created_by=actor, state="proposed",
        nonce=uuid.uuid4().hex, **normalized,
    )
    if rule.provider == "aegis_agent":
        await resolve_target_agents(db, rule)
    db.add(rule)
    await db.flush()
    db.add(PolicyTransition(
        rule_id=rule.id, from_state=None, to_state="proposed", actor=actor,
        detail="rule created", provider_response=None, created_at=utc_now(),
    ))
    _metric("aegis_policy_transitions_total", 'to="proposed"')
    if commit:
        await db.commit()
        await db.refresh(rule)
    else:
        await db.flush()
    return rule


async def approve_rule(db: AsyncSession, rule_id: str, actor: str) -> PolicyRule:
    rule = await _get_rule(db, rule_id)
    if rule.state != "proposed":
        raise PolicyStateError(f"cannot approve rule in state {rule.state}")
    rule.approved_by = actor
    rule.approved_at = utc_now()
    _transition(db, rule, "approved", actor, "rule approved")
    await db.commit()
    await db.refresh(rule)
    return rule


async def dry_run_rule(db: AsyncSession, rule_id: str) -> Dict[str, Any]:
    rule = await _get_rule(db, rule_id)
    view = RuleView.from_any(rule)
    provider = get_provider(rule.provider)
    try:
        if rule.provider == "aegis_agent":
            agents = await resolve_target_agents(db, rule)
            devices = [(str(a.agent_id), a.os_type) for a in agents]
            text = provider.dry_run(view, devices)
        else:
            text = provider.dry_run(view)
    except PolicyError as exc:
        raise PolicyError(str(exc)) from None
    return {"rule_id": rule.id, "provider": rule.provider, "dry_run": text}


async def _upsert_device(
    db: AsyncSession, rule_id: str, device_id: str, status: str, *,
    detail: Optional[str] = None, command: Optional[str] = None,
    nonce: Optional[str] = None, ruleset_hash: Optional[str] = None,
    confirmed: bool = False,
) -> PolicyRuleDevice:
    res = await db.execute(select(PolicyRuleDevice).where(
        PolicyRuleDevice.rule_id == rule_id, PolicyRuleDevice.device_id == device_id,
    ))
    row = res.scalars().first()
    if row is None:
        row = PolicyRuleDevice(rule_id=rule_id, device_id=device_id)
        db.add(row)
    row.status = status
    row.detail = (detail or "")[:4000] or None
    if command is not None:
        row.command = command
    if nonce is not None:
        row.nonce = nonce
    if ruleset_hash is not None:
        row.applied_ruleset_hash = ruleset_hash
    row.updated_at = utc_now()
    if confirmed:
        row.confirmed_at = utc_now()
    return row


async def _devices_for_rule(db: AsyncSession, rule_id: str) -> List[PolicyRuleDevice]:
    res = await db.execute(select(PolicyRuleDevice).where(PolicyRuleDevice.rule_id == rule_id))
    return list(res.scalars().all())


def _device_row_from_result(r: Dict[str, Any], rule_id: str) -> Dict[str, Any]:
    return {
        "device_id": r.get("device_id", ""),
        "status": r.get("status", "failed"),
        "detail": r.get("detail", ""),
        "command": r.get("command"),
        "nonce": r.get("nonce"),
        "ruleset_hash": r.get("ruleset_hash"),
    }


async def apply_rule(db: AsyncSession, rule_id: str, actor: str) -> PolicyRule:
    rule = await _get_rule(db, rule_id)
    if rule.state not in ("approved", "failed"):
        raise PolicyStateError(f"cannot apply rule in state {rule.state}: approve first")
    view = RuleView.from_any(rule)
    now = utc_now()
    # Rollback token exists before any external call (N3/N7 invariant).
    if not rule.rollback_token:
        rule.rollback_token = f"aegis:{rule.id}"
    rule.expires_at = now + timedelta(seconds=rule.ttl_s)
    rule.pending_target_state = None
    _transition(db, rule, "delivering", actor, "apply requested")
    await db.flush()
    provider = get_provider(rule.provider)
    try:
        if rule.provider == "aegis_agent":
            agents = await resolve_target_agents(db, rule)
            devices = [(str(a.agent_id), a.os_type) for a in agents]
            result: ProviderResult = await provider.apply(view, devices)
        else:
            result = await provider.apply(view)
    except PolicyError as exc:
        rule.last_error = str(exc)
        _transition(db, rule, "failed", actor, str(exc))
        await db.commit()
        raise
    except Exception as exc:  # provider bug/unexpected: fail closed, token valid
        result = ProviderResult("failed", f"provider error: {exc}")
    if result.rollback_token:
        rule.rollback_token = result.rollback_token

    if rule.provider == "aegis_agent":
        for item in result.devices:
            await _upsert_device(
                db, rule.id, item["device_id"], item["status"],
                detail=item.get("detail"), command=item.get("command"),
                nonce=item.get("nonce"),
            )
        await db.flush()
        rows = await _devices_for_rule(db, rule.id)
        failed_rows = [row for row in rows if row.status == "failed"]
        if result.state == "pending" and not failed_rows:
            rule.last_error = None
            await db.commit()
            await db.refresh(rule)
            return rule
        rule.last_error = (
            failed_rows[0].detail if failed_rows else result.detail
        ) or "device failed to apply rule"
        _transition(db, rule, "failed", actor, rule.last_error, {"provider": rule.provider, "detail": rule.last_error})
        await db.commit()
        await db.refresh(rule)
        return rule

    device_id = {
        "nftables": "brain-host",
        "dns_sinkhole": "dnsmasq",
    }.get(rule.provider, rule.provider)
    if result.state == "applied":
        rule.applied_at = utc_now()
        rule.last_error = None
        await _upsert_device(
            db, rule.id, device_id, "applied", detail=result.detail,
            ruleset_hash=result.ruleset_hash, confirmed=True,
        )
        _transition(
            db, rule, "applied", actor, result.detail,
            {"provider": rule.provider, "ruleset_hash": result.ruleset_hash, "detail": result.detail},
        )
    else:
        rule.last_error = result.detail
        await _upsert_device(db, rule.id, device_id, "failed", detail=result.detail)
        _transition(
            db, rule, "failed", actor, result.detail,
            {"provider": rule.provider, "detail": result.detail},
        )
    await db.commit()
    await db.refresh(rule)
    return rule


async def rollback_rule(db: AsyncSession, rule_id: str, actor: str) -> PolicyRule:
    rule = await _get_rule(db, rule_id)
    if rule.state not in ("applied", "failed", "pending_rollback", "delivering"):
        raise PolicyStateError(f"cannot rollback rule in state {rule.state}")
    view = RuleView.from_any(rule)
    provider = get_provider(rule.provider)
    rule.pending_target_state = "rolled_back"
    try:
        if rule.provider == "aegis_agent":
            agents = await resolve_target_agents(db, rule)
            devices = [(str(a.agent_id), a.os_type) for a in agents]
            existing_rows = await _devices_for_rule(db, rule.id)
            if existing_rows and all(row.status == "expired" for row in existing_rows):
                rule.last_error = None
                rule.pending_target_state = None
                if rule.state != "rolled_back":
                    _transition(db, rule, "rolled_back", actor, "all target devices already confirmed")
                await db.commit()
                await db.refresh(rule)
                return rule
            if rule.state == "pending_rollback":
                expired_ids = {row.device_id for row in existing_rows if row.status == "expired"}
                if expired_ids:
                    devices = [d for d in devices if d[0] not in expired_ids]
            result: ProviderResult = await provider.rollback(view, devices)
        else:
            result = await provider.rollback(view)
    except PolicyError as exc:
        raise PolicyError(str(exc)) from None
    if rule.provider == "aegis_agent":
        for item in result.devices:
            await _upsert_device(
                db, rule.id, item["device_id"], item["status"],
                detail=item.get("detail"), command=item.get("command"),
                nonce=item.get("nonce"),
            )
        if result.state == "pending_rollback":
            rule.last_error = result.detail
            if rule.state != "pending_rollback":
                _transition(db, rule, "pending_rollback", actor, result.detail)
            else:
                db.add(PolicyTransition(
                    rule_id=rule.id, from_state="pending_rollback", to_state="pending_rollback",
                    actor=actor, detail=result.detail, created_at=utc_now(),
                ))
            await db.commit()
            await db.refresh(rule)
            return rule
        # A rollback that could not even be queued stays pending_rollback so
        # the retry path can deliver it later.
        rule.last_error = result.detail
        if rule.state != "pending_rollback":
            _transition(db, rule, "pending_rollback", actor, result.detail)
        await db.commit()
        await db.refresh(rule)
        return rule

    device_rows = await _devices_for_rule(db, rule.id)
    if result.state == "rolled_back":
        for row in device_rows:
            row.status = "expired"
            row.updated_at = utc_now()
        rule.last_error = None
        _transition(db, rule, "rolled_back", actor, result.detail,
                    {"provider": rule.provider, "detail": result.detail})
        await db.commit()
        await db.refresh(rule)
        return rule
    rule.last_error = result.detail
    for row in device_rows:
        row.status = "pending_rollback"
        row.detail = result.detail[:4000]
        row.updated_at = utc_now()
    if rule.state != "pending_rollback":
        _transition(db, rule, "pending_rollback", actor, result.detail)
    await db.commit()
    await db.refresh(rule)
    return rule


async def expire_due_rules(db: AsyncSession, now: Optional[datetime] = None, actor: str = "policy-expiry") -> int:
    """Move due rules to expired, rolling back through their provider first.

    A provider failure or a queued (offline) agent puts the rule in
    ``pending_rollback``; it is retried on the next run and is never reported
    as expired until the provider/device confirms.
    """
    now = _aware(now) or utc_now()
    res = await db.execute(select(PolicyRule).where(
        PolicyRule.state.in_(("applied", "delivering", "failed", "pending_rollback")),
        PolicyRule.expires_at.is_not(None),
    ))
    due = [r for r in res.scalars().all() if _aware(r.expires_at) and _aware(r.expires_at) <= now]
    processed = 0
    for rule in due:
        processed += 1
        rule.pending_target_state = "expired"
        provider = get_provider(rule.provider)
        view = RuleView.from_any(rule)
        if rule.provider == "aegis_agent":
            try:
                agents = await resolve_target_agents(db, rule)
                devices = [(str(a.agent_id), a.os_type) for a in agents]
            except PolicyError:
                devices = []
            rows = await _devices_for_rule(db, rule.id)
            if rule.state == "pending_rollback":
                # Pending_rollback rows are already queued and wait for the
                # device ack. Retry only targets whose delivery failed, or a
                # rule that has no device row yet.
                failed_ids = {row.device_id for row in rows if row.status == "failed"}
                if rows and not failed_ids:
                    await db.flush()
                    continue
                if failed_ids:
                    devices = [d for d in devices if d[0] in failed_ids]
            result = await provider.rollback(view, devices) if devices else ProviderResult(
                "failed", "no target device available for rollback", devices=[]
            )
            for item in result.devices:
                await _upsert_device(
                    db, rule.id, item["device_id"], item["status"],
                    detail="expiry: " + str(item.get("detail") or ""),
                    command=item.get("command"), nonce=item.get("nonce"),
                )
            rule.last_error = "expiry rollback queued" if result.state == "pending_rollback" else (
                "expiry rollback pending: " + result.detail
            )
            if rule.state != "pending_rollback":
                _transition(db, rule, "pending_rollback", actor, rule.last_error)
            continue
        try:
            result = await provider.rollback(view)
        except Exception as exc:
            result = ProviderResult("failed", f"provider error: {exc}")
        device_rows = await _devices_for_rule(db, rule.id)
        if result.state == "rolled_back":
            for row in device_rows:
                row.status = "expired"
                row.updated_at = utc_now()
            rule.last_error = None
            _transition(db, rule, "expired", actor, result.detail,
                        {"provider": rule.provider, "detail": result.detail})
            _metric("aegis_policy_rules_expired_total", f'provider="{rule.provider}"')
        else:
            for row in device_rows:
                row.status = "pending_rollback"
                row.detail = result.detail[:4000]
                row.updated_at = utc_now()
            rule.last_error = result.detail
            if rule.state != "pending_rollback":
                _transition(db, rule, "pending_rollback", actor, result.detail)
    if due:
        await db.commit()
    res2 = await db.execute(select(PolicyRule).where(PolicyRule.state == "pending_rollback"))
    _gauge("aegis_policy_rules_pending_rollback", float(len(res2.scalars().all())))
    return processed


async def list_rule_devices(db: AsyncSession, rule_id: str) -> List[Dict[str, Any]]:
    rule = await _get_rule(db, rule_id)
    rows = await _devices_for_rule(db, rule_id)
    if rows:
        return [{
            "device_id": r.device_id, "status": r.status,
            "applied_ruleset_hash": r.applied_ruleset_hash,
            "detail": r.detail, "command": r.command,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
            "confirmed_at": r.confirmed_at.isoformat() if r.confirmed_at else None,
        } for r in rows]
    status = {
        "applied": "applied", "expired": "expired", "rolled_back": "expired",
        "failed": "failed", "pending_rollback": "pending_rollback",
    }.get(rule.state, "pending")
    return [{
        "device_id": rule.provider if rule.provider == "aegis_agent" else (
            "brain-host" if rule.provider == "nftables" else (
                "dnsmasq" if rule.provider == "dns_sinkhole" else rule.provider
            )
        ),
        "status": status, "applied_ruleset_hash": None,
        "detail": rule.last_error or rule.state, "command": None,
        "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
        "confirmed_at": None,
    }]


async def handle_agent_ack(
    db: AsyncSession, agent_id: Any, command: str, status: str, details: Optional[str],
) -> bool:
    """Apply one command ack to ``policy_rule_devices`` / ``policy_rules``.

    Returns True when a policy device row was found and updated.
    """
    cmd = (command or "").upper()
    if cmd not in ("POLICY_APPLY", "POLICY_ROLLBACK", "POLICY_STATE"):
        return False
    text = details or ""
    m_pid = _DETAIL_POLICY_RE.search(text)
    m_state = _DETAIL_STATE_RE.search(text)
    m_hash = _DETAIL_HASH_RE.search(text)
    reported_state = m_state.group(1) if m_state else ""
    reported_hash = m_hash.group(1) if m_hash else ""
    res = await db.execute(select(PolicyRuleDevice).where(
        PolicyRuleDevice.device_id == str(agent_id),
        PolicyRuleDevice.command == cmd,
        PolicyRuleDevice.status.in_(("pending", "pending_rollback")),
    ))
    rows = list(res.scalars().all())
    if m_pid:
        rows = [r for r in rows if r.rule_id == m_pid.group(1)]
    if not rows:
        return False
    agent = None
    try:
        agent = await db.get(Agent, agent_id if isinstance(agent_id, uuid.UUID) else uuid.UUID(str(agent_id)))
    except Exception:
        agent = None
    changed = False
    for row in rows:
        rule = await db.get(PolicyRule, row.rule_id)
        if rule is None:
            continue
        changed = True
        now = utc_now()
        if cmd == "POLICY_APPLY":
            ok = status == "ok" and reported_state == "applied" and bool(reported_hash)
            if ok:
                view = RuleView.from_any(rule)
                os_type = getattr(agent, "os_type", None)
                expected = expected_ruleset_hash(view, os_type)
                if not expected:
                    ok = False
                    row.status = "failed"
                    row.detail = (
                        "ruleset hash cannot be verified: unsupported or unknown "
                        f"device OS {os_type!r}"
                    )
                    row.updated_at = now
                elif reported_hash != expected:
                    ok = False
                    row.status = "failed"
                    row.detail = f"ruleset hash mismatch: expected {expected}, device reported {reported_hash}"
                    row.updated_at = now
                else:
                    row.status = "applied"
                    row.applied_ruleset_hash = reported_hash
                    row.detail = text[:4000] or None
                    row.confirmed_at = now
                    row.updated_at = now
            else:
                row.status = "failed"
                row.detail = (text or f"device reported state={reported_state or 'unknown'}")[:4000]
                row.updated_at = now
            await db.flush()
            all_rows = await _devices_for_rule(db, rule.id)
            pending = any(r.status == "pending" for r in all_rows)
            failed = [r for r in all_rows if r.status == "failed"]
            applied = [r for r in all_rows if r.status == "applied"]
            if failed:
                rule.last_error = failed[0].detail or "device failed to apply rule"
                if rule.state == "delivering":
                    _transition(db, rule, "failed", "agent-ack", rule.last_error)
            elif not pending and applied:
                rule.applied_at = rule.applied_at or now
                rule.last_error = None
                if rule.state == "delivering":
                    _transition(db, rule, "applied", "agent-ack", f"{len(applied)} device(s) confirmed")
        elif cmd == "POLICY_ROLLBACK":
            if status == "ok" and reported_state in ("applied", "pending"):
                row.status = "expired"
                row.detail = text[:4000] or "rollback confirmed"
                row.updated_at = now
                row.confirmed_at = now
                await db.flush()
                all_rows = await _devices_for_rule(db, rule.id)
                waiting = [
                    r for r in all_rows if r.status in ("pending", "pending_rollback")
                ]
                failed_rows = [r for r in all_rows if r.status == "failed"]
                if failed_rows:
                    rule.last_error = failed_rows[0].detail or "rollback failed on target device"
                elif waiting:
                    rule.last_error = f"rollback pending on {len(waiting)} device(s)"
                else:
                    target = rule.pending_target_state or "rolled_back"
                    if target not in ("expired", "rolled_back"):
                        target = "rolled_back"
                    if rule.state != target and target not in TRANSITIONS.get(rule.state, set()):
                        rule.last_error = f"cannot confirm rollback: invalid transition {rule.state} -> {target}"
                    else:
                        rule.pending_target_state = None
                        rule.last_error = None
                        if rule.state != target:
                            _transition(db, rule, target, "agent-ack", f"rollback confirmed by {agent_id}")
            else:
                row.status = "failed"
                row.detail = (text or "rollback failed on device")[:4000]
                row.updated_at = now
                rule.last_error = row.detail
        else:  # POLICY_STATE
            if status == "ok" and reported_state:
                row.status = reported_state if reported_state in (
                    "applied", "failed", "pending", "pending_rollback", "expired",
                ) else row.status
                if reported_hash:
                    row.applied_ruleset_hash = reported_hash
                row.detail = text[:4000] or None
                row.updated_at = now
    if changed:
        await db.commit()
    return changed


async def handle_capture_ack(
    db: AsyncSession, agent_id: Any, command: str, status: str, details: Optional[str],
) -> bool:
    """Mark a capture session failed when the agent reports a failed command.

    The agent prefixes the failed detail with ``session=<id>`` so the ACK can
    be tied to the session without another delivery lookup. Successful ACKs
    do not change state: upload completion is confirmed by the upload endpoint.
    """
    cmd = (command or "").upper()
    if cmd not in ("CAPTURE_START", "CAPTURE_STOP", "CAPTURE_RING_UPLOAD"):
        return False
    if (status or "").strip().lower() != "failed":
        return False
    text = (details or "").replace("\x00", "")
    match = _DETAIL_CAPTURE_SESSION_RE.search(text)
    if not match:
        return False
    session = await db.get(PolicyCaptureSession, match.group(1))
    if session is None or session.agent_id != str(agent_id):
        return False
    if session.state in ("completed", "failed"):
        return False
    session.state = "failed"
    session.detail = text[:4000]
    session.updated_at = utc_now()
    await db.commit()
    return True


# ── N5 capture sessions ─────────────────────────────────────────────────────

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}


async def _queue_capture(agent_id: str, command: Dict[str, Any]) -> Tuple[bool, str]:
    client = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        result = await enqueue_command(client, agent_id, command)
    except Exception as exc:
        return False, f"command queue unavailable: {exc}"
    finally:
        try:
            await client.aclose()
        except Exception:
            pass
    if not result.get("queued"):
        return False, f"command queue full ({result.get('depth')}/{result.get('limit')})"
    return True, "queued"


async def create_capture_session(db: AsyncSession, payload: Dict[str, Any], actor: str) -> PolicyCaptureSession:
    agent_id = str(payload.get("agent_id") or "")
    try:
        wanted = uuid.UUID(agent_id)
    except ValueError:
        raise PolicyError("agent_id must be a valid agent UUID") from None
    agent = await db.get(Agent, wanted)
    if agent is None:
        raise PolicyError("unknown agent for capture session")
    source = str(payload.get("source") or "live").strip().lower()
    if source not in ("live", "ring"):
        raise PolicyError("source must be live or ring")
    iface = str(payload.get("iface") or "any").strip()[:64] or "any"
    reason = str(payload.get("reason") or "").strip()
    if "\x00" in iface or "\x00" in reason:
        raise PolicyError("capture fields contain invalid control characters")
    if len(reason) < 8:
        raise PolicyError("reason is required (min 8 characters)")
    if len(reason) > 2000:
        raise PolicyError("reason must be at most 2000 characters")

    def _limit(key: str, default: int) -> int:
        # Only a missing/empty value takes the default: an explicit 0 or
        # negative limit must reach the bounds check instead of being
        # silently replaced by the default (0 is falsy in `or`).
        raw = payload.get(key)
        if raw is None or raw == "":
            return default
        return int(raw)

    try:
        duration = _limit("duration_s", 60)
        max_bytes = _limit("max_bytes", 10 * 1024 * 1024)
        max_packets = _limit("max_packets", 100000)
    except (TypeError, ValueError):
        raise PolicyError("capture limits must be integers") from None
    if source == "ring":
        iface = "ring"
        duration = 0
        max_packets = 0
        if not (1 <= max_bytes <= int(getattr(settings, "POLICY_CAPTURE_MAX_BYTES", 52428800))):
            raise PolicyError("max_bytes outside allowed bounds")
    else:
        if not (1 <= duration <= 300):
            raise PolicyError("duration_s must be between 1 and 300")
        if not (1 <= max_bytes <= int(getattr(settings, "POLICY_CAPTURE_MAX_BYTES", 52428800))):
            raise PolicyError("max_bytes outside allowed bounds")
        if not (1 <= max_packets <= 500000):
            raise PolicyError("max_packets must be between 1 and 500000")
    session = PolicyCaptureSession(
        id="cap_" + uuid.uuid4().hex[:20], agent_id=str(agent.agent_id), iface=iface,
        actor=actor, reason=reason, duration_s=duration, max_bytes=max_bytes,
        max_packets=max_packets, state="requested", created_by=actor,
    )
    if source == "ring":
        command = {
            "command": "CAPTURE_RING_UPLOAD", "session_id": session.id,
            "actor": actor, "reason": reason, "max_bytes": max_bytes,
        }
    else:
        command = {
            "command": "CAPTURE_START", "session_id": session.id, "iface": iface,
            "actor": actor, "reason": reason, "duration_seconds": duration,
            "max_bytes": max_bytes, "max_packets": max_packets,
        }
    ok, detail = await _queue_capture(str(agent.agent_id), command)
    if not ok:
        raise PolicyStateError(detail)
    db.add(session)
    await db.commit()
    await db.refresh(session)
    return session


async def stop_capture_session(db: AsyncSession, session_id: str, actor: str) -> PolicyCaptureSession:
    session = await db.get(PolicyCaptureSession, session_id)
    if session is None:
        raise PolicyStateError(f"capture session not found: {session_id}")
    if session.iface == "ring":
        raise PolicyStateError("ring capture sessions are uploaded on demand and cannot be stopped")
    if session.state in ("completed", "stopped", "failed"):
        raise PolicyStateError(f"capture session is already {session.state}")
    ok, detail = await _queue_capture(session.agent_id, {
        "command": "CAPTURE_STOP", "session_id": session.id, "actor": actor,
        "reason": session.reason,
    })
    if not ok:
        raise PolicyStateError(detail)
    session.state = "stopping"
    session.updated_at = utc_now()
    await db.commit()
    await db.refresh(session)
    return session


async def accept_capture_upload(
    db: AsyncSession, session_id: str, agent_id: Any, filename: str, content: bytes,
) -> PolicyCaptureSession:
    session = await db.get(PolicyCaptureSession, session_id)
    if session is None:
        raise PolicyStateError(f"capture session not found: {session_id}")
    if session.agent_id != str(agent_id):
        raise PolicyStateError("capture session does not belong to this agent")
    if session.state == "completed":
        raise PolicyStateError("capture session already completed")
    if session.state == "failed":
        raise PolicyStateError("capture session already failed")
    max_global = int(getattr(settings, "POLICY_CAPTURE_MAX_BYTES", 52428800))
    if len(content) == 0:
        raise PolicyError("capture upload is empty")
    if len(content) > max_global or len(content) > int(session.max_bytes):
        raise PolicyError("capture upload exceeds max_bytes cap")
    if content[:4] not in _PCAP_MAGICS:
        raise PolicyError("upload is not a pcap file (bad magic)")
    cap_dir = Path(getattr(settings, "POLICY_CAPTURE_DIR", "/app/artifacts/captures"))
    cap_dir.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", filename or f"{session.id}.pcap")
    if not safe_name.endswith((".pcap", ".pcapng")):
        safe_name += ".pcap"
    if session.iface == "ring" and not safe_name.startswith("ring-"):
        raise PolicyError("ring capture upload must be a ring-*.pcap segment")
    if len(safe_name) > 128:
        raise PolicyError("capture filename too long (max 128 characters)")
    dest = cap_dir / f"{session.id}-{safe_name}"
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    tmp.write_bytes(content)
    os.replace(tmp, dest)
    session.file_path = str(dest)
    session.file_bytes = len(content)
    session.file_sha256 = hashlib.sha256(content).hexdigest()
    session.state = "completed"
    session.detail = f"uploaded as {safe_name}"
    session.completed_at = utc_now()
    session.updated_at = utc_now()
    await db.commit()
    await db.refresh(session)
    return session
