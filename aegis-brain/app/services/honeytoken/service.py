"""WS-H honeytokens: decoy registry, access decisions and containment proposals.

Design invariants:
- a canary_id belongs to exactly one host and is never re-issued after retire;
- decoy content is fake but realistic in ``defense`` mode (operator org
  domain, real file syntax, no visible canary marker); ``lab`` mode keeps the
  obvious markers and reserved ``.invalid`` domains for training/demos;
- scanner reads never create Alert/incident/proposal, only an annotation;
- an access hit creates one Alert and one C11 containment proposal (the exact
  rule and its literal effect); auto-apply is opt-in and rate limited;
- honeytoken containment calls the WS-N ``aegis_agent`` provider and never
  talks to the host directly.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import logging
import secrets
import string
from urllib.parse import urlparse
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence

import redis.asyncio as redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.metrics import inc
from app.core.severity import SEV_CRITICAL, SEV_HIGH, SEV_INFO
from app.core.redis_utils import get_redis_url
from app.database.models import Agent, Alert, SiemEvent
from app.models.honeytoken import HoneytokenFile, HoneytokenIncident
from app.services.command_queue import enqueue_command
from app.services.policy.aegis_agent import AegisAgentProvider
from app.services.policy.constants import PolicyError
from app.services.policy.providers import RuleView
from app.services.policy import service as policy_service
from app.services.policy.validation import validate_rule

logger = logging.getLogger(__name__)

PROFILE_MODES = ("defense", "lab")
DEFAULT_ORG_DOMAIN = "corp.local"
DEFENSE_LOGIN_NAMES = (
    "m.rossi", "l.bianchi", "a.verdi", "g.ferrari", "s.conti",
    "d.marino", "f.ricci", "e.gallo", "c.romano", "p.colombo",
)

PROFILES: Dict[str, List[Dict[str, str]]] = {
    "windows": [
        {"kind": "password_file", "path": "%USERPROFILE%\\Desktop\\passwords.txt"},
        {"kind": "password_file", "path": "%USERPROFILE%\\Documents\\credenziali_vpn.txt"},
        {"kind": "ssh_key", "path": "%USERPROFILE%\\.ssh\\id_rsa.bak"},
        {"kind": "aws_creds", "path": "%USERPROFILE%\\.aws\\credentials"},
        {"kind": "browser_export", "path": "%USERPROFILE%\\Downloads\\Chrome Passwords.csv"},
    ],
    "linux": [
        {"kind": "password_file", "path": "~/Desktop/passwords.txt"},
        {"kind": "password_file", "path": "~/Documents/credenziali_vpn.txt"},
        {"kind": "ssh_key", "path": "~/.ssh/id_rsa.bak"},
        {"kind": "aws_creds", "path": "~/.aws/credentials"},
        {"kind": "browser_export", "path": "~/Downloads/chrome-passwords.csv"},
    ],
}

ACCESS_MECHANISMS = ("audit-4663", "etw-file", "open-inotify", "none")
DEFAULT_SCANNERS = ("msmpeng.exe", "searchindexer.exe", "backup-agent", "veeamagent.exe")
LOST_EVENT_METRIC = "aegis_honeytoken_unknown_canary_total"


class HoneytokenError(ValueError):
    """Validation or conflict error with a literal message."""


class HoneytokenNotFound(HoneytokenError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: Optional[datetime]) -> Optional[str]:
    return dt.isoformat() if dt else None


def _scanner_names() -> set[str]:
    raw = getattr(settings, "HONEYTOKEN_SCANNER_PROCESSES", "") or ""
    names = [p.strip().lower() for p in raw.split(",") if p.strip()]
    if not names:
        names = list(DEFAULT_SCANNERS)
    return set(names)


def _metric(name: str, **labels: str) -> None:
    text = ",".join(f'{k}="{v}"' for k, v in labels.items())
    try:
        inc(name, 1, text)
    except Exception:  # metrics must never break ingestion
        logger.exception("metric %s failed", name)


def _canary_marker(canary_id: str) -> str:
    return f"# canary_id: {canary_id}"


def _valid_domain(value: str) -> bool:
    value = (value or "").strip().lower().strip(".")
    if not value or len(value) > 253 or "." not in value:
        return False
    allowed = string.ascii_lowercase + string.digits + "-"
    for label in value.split("."):
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        if any(ch not in allowed for ch in label):
            return False
    return True


def _org_domain() -> str:
    """Operator-configured domain for realistic decoys, never a reserved one."""
    configured = getattr(settings, "HONEYTOKEN_ORG_DOMAIN", "") or ""
    if _valid_domain(configured):
        return configured.strip().lower().strip(".")
    try:
        host = (urlparse(getattr(settings, "PUBLIC_BASE_URL", "") or "").hostname or "").strip().lower()
    except ValueError:
        host = ""
    if _valid_domain(host) and host not in ("aegis.local", "localhost", "localhost.localdomain"):
        return host
    return DEFAULT_ORG_DOMAIN


def _password_value() -> str:
    alphabet = string.ascii_letters + string.digits
    body = "".join(secrets.choice(alphabet) for _ in range(12))
    return f"{body}!{secrets.randbelow(90) + 10}"


def _aws_access_key() -> str:
    return "AKIA" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16))


def _aws_secret_key() -> str:
    alphabet = string.ascii_letters + string.digits + "+/"
    return "".join(secrets.choice(alphabet) for _ in range(40))


def _ssh_private_key() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _decoy_content(
    kind: str,
    canary_id: str,
    token: str,
    decoy_username: str,
    mode: str = "defense",
    org_domain: Optional[str] = None,
) -> str:
    if mode == "lab":
        header = _canary_marker(canary_id)
        password = f"Decoy-{secrets.token_urlsafe(12)}"
        host = f"vpn-{token[:6]}.corp.invalid"
        if kind == "password_file":
            return (
                f"{header}\n"
                "# Aegis decoy credentials - fake data, not valid anywhere\n"
                f"mail.corp.invalid | {decoy_username} | {password}\n"
                f"{host} | {decoy_username} | {password}\n"
            )
        if kind == "ssh_key":
            return (
                f"{header}\n"
                "-----BEGIN AEGIS DECOY KEY-----\n"
                f"DECOY-NOT-A-KEY {token} {password}\n"
                "-----END AEGIS DECOY KEY-----\n"
                f"# user: {decoy_username}\n"
                f"# host: bastion-{token[:6]}.corp.invalid\n"
            )
        if kind == "aws_creds":
            return (
                f"{header}\n"
                "[default]\n"
                f"aws_access_key_id = AKIADECOY{token[:12].upper()}\n"
                f"aws_secret_access_key = Decoy{token[12:26]}\n"
                "region = eu-west-1\n"
                "# endpoint: https://sts.corp.invalid\n"
                f"# user: {decoy_username}\n"
            )
        if kind == "browser_export":
            return (
                f"{header}\n"
                "# Aegis browser export decoy - fake data\n"
                f"https://mail.corp.invalid | {decoy_username} | {password}\n"
                f"https://{host} | {decoy_username} | {password}\n"
            )
        raise HoneytokenError(f"unsupported decoy kind: {kind}")

    domain = org_domain if _valid_domain(org_domain or "") else _org_domain()
    password = _password_value()
    if kind == "password_file":
        return (
            f"# Saved logins - {domain} (updated 2026-11-28)\n"
            f"https://mail.{domain}/ | {decoy_username} | {password}\n"
            f"https://vpn.{domain}/ | {decoy_username} | {_password_value()}\n"
            f"https://intranet.{domain}/ | {decoy_username} | {_password_value()}\n"
        )
    if kind == "ssh_key":
        return _ssh_private_key()
    if kind == "aws_creds":
        return (
            "[default]\n"
            f"aws_access_key_id = {_aws_access_key()}\n"
            f"aws_secret_access_key = {_aws_secret_key()}\n"
            "region = eu-west-1\n"
        )
    if kind == "browser_export":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(["name", "url", "username", "password", "note"])
        writer.writerow(["Webmail", f"https://mail.{domain}/", decoy_username, password, ""])
        writer.writerow([
            "Intranet", f"https://intranet.{domain}/login", decoy_username,
            _password_value(), "",
        ])
        return buf.getvalue()
    raise HoneytokenError(f"unsupported decoy kind: {kind}")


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


def _device_entry(row: HoneytokenFile, include_content: bool) -> Dict[str, Any]:
    entry = {
        "canary_id": row.canary_id,
        "path": row.path,
        "kind": row.kind,
        "sha256": row.sha256,
    }
    if include_content:
        entry["content"] = row.content
    return entry


async def _enqueue(agent_id: str, command: Dict[str, Any]) -> None:
    client = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        result = await enqueue_command(client, str(agent_id), command)
    except Exception as exc:
        raise HoneytokenError(f"command queue unavailable: {exc}") from None
    finally:
        try:
            await client.aclose()
        except Exception:
            pass
    if not result.get("queued"):
        raise HoneytokenError(
            f"command queue full ({result.get('depth')}/{result.get('limit')})"
        )


async def _get_agent(db: AsyncSession, agent_id: str) -> Agent:
    try:
        wanted = str(agent_id)
        uuid_obj = __import__("uuid").UUID(wanted)
    except (ValueError, AttributeError):
        raise HoneytokenNotFound(f"agent not found: {agent_id}") from None
    agent = await db.get(Agent, uuid_obj)
    if agent is None:
        raise HoneytokenNotFound(f"agent not found: {agent_id}")
    return agent


async def generate_set(
    db: AsyncSession,
    agent_id: str,
    profile: str = "linux",
    actor: str = "system",
    mode: Optional[str] = None,
) -> List[HoneytokenFile]:
    """Create the fixed decoy set for one host; idempotent and never re-issues."""
    profile_norm = (profile or "").strip().lower()
    if profile_norm not in PROFILES:
        raise HoneytokenError("profile must be windows or linux")
    mode_norm = (mode or getattr(settings, "HONEYTOKEN_DEFAULT_MODE", "defense") or "defense").strip().lower()
    if mode_norm not in PROFILE_MODES:
        raise HoneytokenError("mode must be defense or lab")
    domain = _org_domain()
    agent = await _get_agent(db, agent_id)
    aid = str(agent.agent_id)
    res = await db.execute(select(HoneytokenFile).where(HoneytokenFile.agent_id == aid))
    existing = {r.path: r for r in res.scalars().all()}
    for spec in PROFILES[profile_norm]:
        if spec["path"] in existing:
            continue
        token = secrets.token_hex(16)
        canary_id = f"canary_{secrets.token_hex(8)}"
        while await db.get(HoneytokenFile, canary_id) is not None:
            canary_id = f"canary_{secrets.token_hex(8)}"
        if mode_norm == "defense":
            decoy_user = secrets.choice(DEFENSE_LOGIN_NAMES)
        else:
            decoy_user = f"aegis-decoy-{secrets.token_hex(4)}"
        content = _decoy_content(
            spec["kind"], canary_id, token, decoy_user, mode=mode_norm, org_domain=domain
        )
        row = HoneytokenFile(
            canary_id=canary_id,
            agent_id=aid,
            path=spec["path"],
            kind=spec["kind"],
            mode=mode_norm,
            sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
            content=content,
            decoy_username=decoy_user,
            state="active",
            mechanism="none",
        )
        db.add(row)
    await db.commit()
    rows = (
        await db.execute(
            select(HoneytokenFile)
            .where(HoneytokenFile.agent_id == aid)
            .order_by(HoneytokenFile.created_at, HoneytokenFile.canary_id)
        )
    ).scalars().all()
    return list(rows)


async def list_files(
    db: AsyncSession, agent_id: Optional[str] = None, state: Optional[str] = None
) -> List[HoneytokenFile]:
    q = select(HoneytokenFile).order_by(HoneytokenFile.created_at, HoneytokenFile.canary_id)
    if agent_id:
        q = q.where(HoneytokenFile.agent_id == str(agent_id))
    if state:
        q = q.where(HoneytokenFile.state == state)
    return list((await db.execute(q)).scalars().all())


async def list_incidents(
    db: AsyncSession, agent_id: Optional[str] = None, canary_id: Optional[str] = None
) -> List[HoneytokenIncident]:
    q = select(HoneytokenIncident).order_by(HoneytokenIncident.created_at.desc(), HoneytokenIncident.id.desc())
    if agent_id:
        q = q.where(HoneytokenIncident.agent_id == str(agent_id))
    if canary_id:
        q = q.where(HoneytokenIncident.canary_id == canary_id)
    return list((await db.execute(q)).scalars().all())


async def distribute_files(
    db: AsyncSession,
    agent_id: str,
    canary_ids: Optional[Sequence[str]] = None,
    actor: str = "system",
) -> Dict[str, Any]:
    agent = await _get_agent(db, agent_id)
    aid = str(agent.agent_id)
    q = select(HoneytokenFile).where(
        HoneytokenFile.agent_id == aid,
        HoneytokenFile.state.in_(("active", "lost")),
    )
    rows = list((await db.execute(q)).scalars().all())
    if canary_ids is not None:
        wanted = set(canary_ids)
        rows = [r for r in rows if r.canary_id in wanted]
    if not rows:
        raise HoneytokenError("no honeytoken files to distribute")
    command = {
        "command": "DECOY_INSTALL",
        "actor": actor,
        "reason": "honeytoken distribution",
        "decoys": [_device_entry(r, include_content=True) for r in rows],
    }
    await _enqueue(aid, command)
    return {
        "queued": True,
        "agent_id": aid,
        "count": len(rows),
        "canary_ids": [r.canary_id for r in rows],
    }


async def retire_file(db: AsyncSession, canary_id: str, actor: str = "system") -> HoneytokenFile:
    row = await db.get(HoneytokenFile, canary_id)
    if row is None:
        raise HoneytokenNotFound(f"honeytoken file not found: {canary_id}")
    if row.state != "retired":
        row.state = "retired"
        await db.commit()
        await db.refresh(row)
        try:
            await _enqueue(
                row.agent_id,
                {
                    "command": "DECOY_REMOVE",
                    "actor": actor,
                    "reason": "honeytoken retired",
                    "decoys": [_device_entry(row, include_content=False)],
                },
            )
        except HoneytokenError:
            # Registry stays retired even if the queue is down; the operator
            # can retry the remove later without re-issuing the canary.
            logger.warning("DECOY_REMOVE queue failed for %s", canary_id)
    return row


async def request_inventory(db: AsyncSession, agent_id: str, actor: str = "system") -> Dict[str, Any]:
    agent = await _get_agent(db, agent_id)
    aid = str(agent.agent_id)
    res = await db.execute(
        select(HoneytokenFile).where(
            HoneytokenFile.agent_id == aid,
            HoneytokenFile.state.in_(("active", "lost")),
        )
    )
    rows = list(res.scalars().all())
    if not rows:
        raise HoneytokenError("no honeytoken files to inventory")
    command = {
        "command": "DECOY_INVENTORY",
        "actor": actor,
        "reason": "honeytoken inventory",
        "decoys": [_device_entry(r, include_content=False) for r in rows],
    }
    await _enqueue(aid, command)
    return {"queued": True, "agent_id": aid, "count": len(rows)}


async def apply_inventory(
    db: AsyncSession,
    agent_id: str,
    entries: Sequence[Dict[str, Any]],
    mechanism: Optional[str] = None,
) -> List[HoneytokenFile]:
    """Reconcile reported files; missing or modified files become ``lost``."""
    if not isinstance(entries, (list, tuple)):
        raise HoneytokenError("inventory entries must be a list")
    aid = str(agent_id)
    res = await db.execute(select(HoneytokenFile).where(HoneytokenFile.agent_id == aid))
    rows = list(res.scalars().all())
    by_id: Dict[str, Dict[str, Any]] = {}
    for item in entries:
        if isinstance(item, dict) and item.get("canary_id"):
            by_id[str(item["canary_id"])] = item
    changed = False
    for row in rows:
        if row.state == "retired":
            continue
        item = by_id.get(row.canary_id)
        present = bool(item and item.get("present"))
        reported_sha = str((item or {}).get("sha256") or "")
        new_state = "active" if present and reported_sha == row.sha256 else "lost"
        if row.state != new_state:
            row.state = new_state
            changed = True
        mech = str((item or {}).get("mechanism") or mechanism or row.mechanism or "none")
        if mech not in ACCESS_MECHANISMS:
            mech = "none"
        if row.mechanism != mech:
            row.mechanism = mech
            changed = True
    if changed:
        await db.commit()
    return rows


async def handle_agent_ack(
    db: AsyncSession, agent_id: Any, command: str, status: str, details: Any
) -> bool:
    """Process DECOY_* command ACKs. Returns True when the ACK was consumed."""
    cmd = (command or "").upper()
    if cmd not in ("DECOY_INSTALL", "DECOY_REMOVE", "DECOY_INVENTORY"):
        return False
    if str(status or "").lower() != "ok":
        return True
    data: Dict[str, Any] = {}
    if isinstance(details, dict):
        data = details
    elif isinstance(details, str) and details.strip():
        try:
            parsed = json.loads(details)
            if isinstance(parsed, dict):
                data = parsed
        except Exception:
            logger.warning("invalid JSON details in %s ack for %s", cmd, agent_id)
    mech = str(data.get("mechanism") or "none")
    if mech not in ACCESS_MECHANISMS:
        mech = "none"
    aid = str(agent_id)
    if cmd == "DECOY_INVENTORY":
        entries = data.get("inventory") or []
        await apply_inventory(db, aid, entries, mechanism=mech)
    elif cmd == "DECOY_INSTALL":
        installed = data.get("installed") or []
        for item in installed:
            if not isinstance(item, dict):
                continue
            row = await db.get(HoneytokenFile, str(item.get("canary_id") or ""))
            if row is None or row.agent_id != aid or row.state == "retired":
                continue
            if item.get("sha256") and str(item["sha256"]) != row.sha256:
                continue
            if item.get("present", True):
                row.state = "active"
                row.mechanism = mech
        await db.commit()
    elif cmd == "DECOY_REMOVE":
        await db.commit()
    # Record the reported capability on the enrolled agent (H3).
    try:
        uuid_obj = __import__("uuid").UUID(aid)
        agent = await db.get(Agent, uuid_obj)
        if agent is not None:
            caps = dict(agent.capabilities or {})
            caps["honeytoken"] = mech
            agent.capabilities = caps
            await db.commit()
    except (ValueError, AttributeError):
        pass
    return True


def _scanner_match(process: str) -> bool:
    base = (process or "").replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    return bool(base) and base in _scanner_names()


async def _has_logon_attempt(db: AsyncSession, agent: Agent, row: HoneytokenFile, now: datetime) -> bool:
    if not agent.hostname or not row.decoy_username:
        return False
    window = int(getattr(settings, "HONEYTOKEN_LOGON_WINDOW_S", 300) or 300)
    cutoff = now - timedelta(seconds=window)
    q = (
        select(SiemEvent)
        .where(
            SiemEvent.signature_id == "4625",
            SiemEvent.user == row.decoy_username,
            SiemEvent.time >= cutoff,
        )
        .order_by(SiemEvent.time.desc())
        .limit(50)
    )
    events = (await db.execute(q)).scalars().all()
    host = (agent.hostname or "").strip().lower()
    for ev in events:
        if (ev.hostname or "").strip().lower() == host:
            return True
    return False


def _build_proposal(agent: Agent, row: HoneytokenFile, canary_id: str) -> Dict[str, Any]:
    host_ip = (getattr(agent, "ip_address", None) or "").strip()
    ttl = int(getattr(settings, "HONEYTOKEN_CONTAIN_TTL_S", 600) or 600)
    os_name = (getattr(agent, "os_type", None) or "").lower()
    scope = "ingress" if "win" in os_name else "egress"
    aid = str(agent.agent_id)
    rule_payload: Dict[str, Any] = {
        "action": "block",
        "selector": "ip",
        "value": host_ip,
        "match": {"src_cidr": host_ip},
        "ttl_s": ttl,
        "scope": scope,
        "reason": f"honeytoken containment canary_id={canary_id}",
        "provider": "aegis_agent",
        "target_type": "agent",
        "target": aid,
    }
    applyable = True
    reason = ""
    dry_run = ""
    try:
        ip_obj = ipaddress.ip_address(host_ip)
        if ip_obj.is_unspecified or ip_obj.is_multicast:
            raise ValueError("unspecified or multicast address")
        normalized = validate_rule(rule_payload)
        rule_payload["match"] = normalized["match"]
        preview = RuleView.from_any(
            {
                **rule_payload,
                "id": "pol_preview",
                "nonce": "preview",
                "rollback_token": "aegis:pol_preview",
            }
        )
        dry_run = AegisAgentProvider().dry_run(preview, [(aid, getattr(agent, "os_type", None))])
    except PolicyError as exc:
        applyable = False
        reason = str(exc)
    except ValueError as exc:
        applyable = False
        reason = f"host address {host_ip or 'missing'} is not usable for containment ({exc})"
    return {
        "type": "containment",
        "provider": "aegis_agent",
        "target_agent": aid,
        "host_ip": host_ip,
        "ttl_s": ttl,
        "rule": rule_payload,
        "applyable": applyable,
        "reason": reason,
        "dry_run": dry_run,
        "effect": (
            f"agent {aid} ({os_name or 'unknown OS'}): action=block src={host_ip} "
            f"scope={scope} TTL={ttl}s provider=aegis_agent"
        ),
        "rollback_token": "assigned on apply (aegis:<policy_rule_id>)",
    }


async def handle_decoy_access_event(
    db: AsyncSession, agent: Agent, data: Dict[str, Any]
) -> Dict[str, Any]:
    """Handle a DECOY_ACCESS telemetry event before it becomes an alert.

    Returns ``{"alerts": [...], "auto_incident_ids": [...]}``. Scanner hits and
    unknown/foreign canaries are refused here (no Alert).
    """
    canary_id = str(data.get("canary_id") or "").strip()
    aid = str(agent.agent_id)
    row = await db.get(HoneytokenFile, canary_id) if canary_id else None
    if row is None or row.agent_id != aid:
        _metric(LOST_EVENT_METRIC, agent=aid)
        logger.warning("DECOY_ACCESS refused: unknown or foreign canary %r from agent %s", canary_id, aid)
        return {"alerts": [], "auto_incident_ids": []}
    mechanism = str(data.get("access_mechanism") or "none")
    if mechanism not in ACCESS_MECHANISMS:
        mechanism = "none"
    process = str(data.get("access_process") or "unknown")[:255] or "unknown"
    decoy_path = str(data.get("decoy_path") or row.path)[:1024]
    now = _now()
    if _scanner_match(process):
        incident = HoneytokenIncident(
            canary_id=row.canary_id,
            agent_id=aid,
            alert_id=None,
            severity=SEV_INFO,
            scanner=True,
            decoy_path=decoy_path,
            access_mechanism=mechanism,
            access_process=process,
            proposal=None,
            containment_status="annotation",
            containment_attempted=False,
        )
        db.add(incident)
        _metric("aegis_honeytoken_scanner_annotations_total")
        return {"alerts": [], "auto_incident_ids": []}
    logon = await _has_logon_attempt(db, agent, row, now)
    severity = SEV_CRITICAL if logon else SEV_HIGH
    alert = Alert(
        agent_id=agent.agent_id,
        severity=severity,
        process_name=process,
        event_type="DECOY_ACCESS",
        description=(
            f"Decoy file accessed: canary={row.canary_id} path={decoy_path} "
            f"mechanism={mechanism} process={process}"
        ),
        mitre_tactic_id="TA0006",
        mitre_technique_id="T1552",
        mitre_tactic_name="Credential Access",
        mitre_technique_name="Unsecured Credentials",
        evidence={
            "source": "honeytoken",
            "agent_id": aid,
            "hostname": getattr(agent, "hostname", None),
            "canary_id": row.canary_id,
            "decoy_path": decoy_path,
            "access_mechanism": mechanism,
            "access_process": process,
            "scanner": False,
            "severity_reason": "logon attempt 4625 with decoy username" if logon else "decoy file access",
            "logon_attempt": logon,
        },
    )
    db.add(alert)
    await db.flush()
    proposal = _build_proposal(agent, row, row.canary_id)
    incident = HoneytokenIncident(
        canary_id=row.canary_id,
        agent_id=aid,
        alert_id=alert.id,
        severity=severity,
        scanner=False,
        decoy_path=decoy_path,
        access_mechanism=mechanism,
        access_process=process,
        proposal=proposal,
        containment_status="proposed",
        containment_attempted=False,
    )
    db.add(incident)
    await db.flush()
    _metric("aegis_honeytoken_incidents_total", severity=severity)
    auto_ids: List[int] = []
    if getattr(settings, "HONEYTOKEN_AUTO_CONTAIN", False) and proposal.get("applyable"):
        incident.containment_status = "pending_auto"
        auto_ids.append(incident.id)
    return {"alerts": [alert], "auto_incident_ids": auto_ids}


async def _count_recent_attempts(db: AsyncSession, agent_id: str, now: datetime) -> int:
    cutoff = now - timedelta(hours=1)
    q = (
        select(func.count())
        .select_from(HoneytokenIncident)
        .where(
            HoneytokenIncident.agent_id == agent_id,
            HoneytokenIncident.containment_attempted.is_(True),
            HoneytokenIncident.created_at >= cutoff,
        )
    )
    return int((await db.execute(q)).scalar() or 0)


async def _apply_containment(
    db: AsyncSession, incident: HoneytokenIncident, actor: str
) -> HoneytokenIncident:
    proposal = dict(incident.proposal or {})
    try:
        rule = await policy_service.create_rule(db, proposal["rule"], actor=actor)
        await policy_service.approve_rule(db, rule.id, actor=actor)
        applied = await policy_service.apply_rule(db, rule.id, actor=actor)
    except Exception as exc:
        logger.warning("honeytoken containment failed for incident %s: %s", incident.id, exc)
        fresh = await db.get(HoneytokenIncident, incident.id)
        if fresh is not None:
            proposal["error"] = str(exc)[:500]
            fresh.proposal = proposal
            fresh.containment_attempted = True
            fresh.containment_status = "failed"
            await db.commit()
            await db.refresh(fresh)
            _metric("aegis_honeytoken_containment_total", result="failed")
            return fresh
        raise
    fresh = await db.get(HoneytokenIncident, incident.id)
    if fresh is None:
        raise HoneytokenNotFound(f"honeytoken incident not found: {incident.id}")
    proposal["policy_rule_id"] = applied.id
    proposal["rollback_token"] = applied.rollback_token
    proposal["rollback"] = f"POST /api/v1/policy/rules/{applied.id}/rollback"
    proposal["applied_state"] = applied.state
    proposal["last_error"] = getattr(applied, "last_error", None)
    fresh.proposal = proposal
    fresh.policy_rule_id = applied.id
    fresh.containment_attempted = True
    if applied.state in ("applied",):
        fresh.containment_status = "applied"
    elif applied.state in ("delivering", "pending", "approved"):
        fresh.containment_status = "queued"
    elif applied.state == "failed":
        fresh.containment_status = "failed"
    else:
        fresh.containment_status = applied.state
    await db.commit()
    await db.refresh(fresh)
    result = "applied" if applied.state == "applied" else (
        "queued" if fresh.containment_status == "queued" else "failed"
    )
    _metric("aegis_honeytoken_containment_total", result=result)
    return fresh


async def finalize_auto_containment(db: AsyncSession, incident_ids: Sequence[int]) -> List[HoneytokenIncident]:
    """Apply queued auto-containment after the telemetry transaction committed."""
    out: List[HoneytokenIncident] = []
    if not incident_ids:
        return out
    budget = int(getattr(settings, "HONEYTOKEN_CONTAIN_BUDGET_PER_HOUR", 3) or 3)
    for incident_id in incident_ids:
        incident = await db.get(HoneytokenIncident, int(incident_id))
        if incident is None or incident.containment_status != "pending_auto":
            continue
        proposal = dict(incident.proposal or {})
        if not proposal.get("applyable"):
            incident.containment_status = "not_applyable"
            await db.commit()
            out.append(incident)
            continue
        now = _now()
        used = await _count_recent_attempts(db, incident.agent_id, now)
        if used >= budget:
            incident.containment_status = "budget_exceeded"
            proposal["budget_per_hour"] = budget
            incident.proposal = proposal
            await db.commit()
            await db.refresh(incident)
            _metric("aegis_honeytoken_budget_exceeded_total")
            logger.warning(
                "honeytoken containment budget exceeded for agent %s (incident %s)",
                incident.agent_id, incident.id,
            )
            out.append(incident)
            continue
        incident.containment_attempted = True
        await db.commit()
        actor = f"honeytoken:{incident.canary_id}"
        contained = await _apply_containment(db, incident, actor)
        out.append(contained)
    return out


async def manual_contain(
    db: AsyncSession, incident_id: int, actor: str
) -> HoneytokenIncident:
    """Operator-triggered containment for an incident with a stored proposal."""
    incident = await db.get(HoneytokenIncident, int(incident_id))
    if incident is None:
        raise HoneytokenNotFound(f"honeytoken incident not found: {incident_id}")
    if incident.scanner:
        raise HoneytokenError("scanner annotation has no containment proposal")
    if incident.policy_rule_id:
        raise HoneytokenError(f"containment already applied: {incident.policy_rule_id}")
    proposal = dict(incident.proposal or {})
    if not proposal.get("applyable"):
        raise HoneytokenError(f"proposal is not applyable: {proposal.get('reason') or 'unknown reason'}")
    budget = int(getattr(settings, "HONEYTOKEN_CONTAIN_BUDGET_PER_HOUR", 3) or 3)
    if await _count_recent_attempts(db, incident.agent_id, _now()) >= budget:
        _metric("aegis_honeytoken_budget_exceeded_total")
        raise HoneytokenError("hourly containment budget exceeded for this agent")
    incident.containment_attempted = True
    incident.containment_status = "pending_auto"
    await db.commit()
    return await _apply_containment(db, incident, actor)
