from typing import Optional, Dict, Any, List
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import datetime, timezone
from app.database.models import Playbook, PlaybookAction, PlaybookExecution, Alert, RemediationAction
from app.core.logging import get_logger
import redis.asyncio as redis
from app.core.config import settings
from app.services.command_queue import (
    enqueue_command,
    bind_delivery_remediation,
    lookup_delivery_remediation,
)
from app.core.audit import log_audit
import uuid

logger = get_logger(__name__)
rc = redis.from_url(settings.REDIS_URL, decode_responses=True)

# M5 Fase 6: ogni automazione dichiara precondizioni operative.
# risk: low|medium|high|critical — approver: ruolo minimo per l'esecuzione
# live — reversible: True se l'effetto si annulla senza danni.
ACTION_RISK = {
    "webhook": {"risk": "low", "approver": "analyst", "reversible": True,
                "preconditions": "reachable https URL"},
    "verify": {"risk": "low", "approver": "analyst", "reversible": True,
               "preconditions": "PID present in the alert"},
    "collect_ioc": {"risk": "low", "approver": "analyst", "reversible": True,
                    "preconditions": "PID present in the alert"},
    "kill_process": {"risk": "high", "approver": "analyst", "reversible": False,
                     "preconditions": "PID present, high confidence"},
    "kill_process_tree": {"risk": "high", "approver": "analyst", "reversible": False,
                          "preconditions": "PID present, high confidence"},
    "quarantine_binary": {"risk": "medium", "approver": "analyst", "reversible": True,
                          "preconditions": "PID present, readable binary",
                          "rollback": "restore from quarantine/ + ACL"},
    "remove_persistence": {"risk": "high", "approver": "analyst", "reversible": False,
                           "preconditions": "persistence evidence present"},
    "dns_sinkhole": {"risk": "medium", "approver": "analyst", "reversible": True,
                      "preconditions": "confirmed malicious domain",
                      "rollback": "remove hosts entry"},
    "block_ip": {"risk": "high", "approver": "analyst", "reversible": True,
                 "preconditions": "IP not in the allowlist",
                 "rollback": "remove firewall rule"},
    "block_ip_temporal": {"risk": "medium", "approver": "analyst", "reversible": True,
                          "preconditions": "IP not in the allowlist",
                          "rollback": "automatic expiry"},
    "isolate_host": {"risk": "critical", "approver": "analyst", "reversible": True,
                     "preconditions": "explicit approval, non-critical host",
                     "rollback": "DEISOLATE_HOST"},
    "deisolate_host": {"risk": "low", "approver": "analyst", "reversible": True,
                       "preconditions": "host is isolated"},
    "release_host": {"risk": "low", "approver": "analyst", "reversible": True,
                     "preconditions": "host is isolated"},
    "update_agent": {"risk": "medium", "approver": "analyst", "reversible": True,
                     "preconditions": "signed artifact published",
                     "rollback": "UPDATE_AGENT to the previous version"},
    "eradicate": {"risk": "critical", "approver": "analyst", "reversible": False,
                  "preconditions": "chain COLLECT→QUARANTINE→KILL→REMOVE→VERIFY"},
}


def describe_action(action_type: str) -> Dict[str, Any]:
    """Metadati rischio puri (testabili senza DB). Sconosciuto = critical."""
    meta = ACTION_RISK.get((action_type or "").lower())
    if meta is None:
        return {"risk": "critical", "approver": "admin", "reversible": False,
                "preconditions": "tipo azione sconosciuto: revisione manuale"}
    return dict(meta)


AUTONOMY_LEVELS = ("recommended", "auto")
_AUTO_ALLOWED_RISKS = frozenset({"low", "medium"})


class PlaybookApprovalError(Exception):
    """Base per gli errori del gate di approvazione playbook."""


class PlaybookApprovalPermissionError(PlaybookApprovalError):
    """L'attore non ha il ruolo richiesto per approvare/rifiutare."""


class PlaybookApprovalStateError(PlaybookApprovalError):
    """La decisione non e' valida nello stato corrente (es. gia' approvato)."""


def normalize_autonomy(value: Any) -> str:
    normalized = str(value or "recommended").strip().lower()
    if normalized not in AUTONOMY_LEVELS:
        raise ValueError("autonomy must be one of: recommended, auto")
    return normalized


def evaluate_action_autonomy(action_type: str, autonomy: Any = "recommended") -> Dict[str, Any]:
    """Decisione pura per un'azione: default raccomandato, auto solo con opt-in.

    - default/recommended: nessuna esecuzione automatica, serve approvazione;
    - auto: esegue senza approvazione solo se il tipo azione e' noto, il rischio
      e' low/medium e l'azione e' reversibile; altrimenti fail-closed con
      approvazione obbligatoria;
    - azione sconosciuta: risk critical, approver admin, mai auto.
    """
    try:
        requested = normalize_autonomy(autonomy)
    except ValueError:
        # Un valore corrotto nel DB non deve mai ampliare l'autonomia.
        requested = "recommended"
    meta = describe_action(action_type)
    known = (action_type or "").strip().lower() in ACTION_RISK
    auto_eligible = bool(
        known
        and meta.get("risk") in _AUTO_ALLOWED_RISKS
        and meta.get("reversible") is True
    )
    if requested == "auto" and auto_eligible:
        decision = "allow_auto"
        reason = "explicit_opt_in_reversible_circumscribed"
    elif requested == "auto":
        decision = "require_approval"
        reason = "action_not_auto_eligible"
    else:
        decision = "require_approval"
        reason = "default_recommended"
    return {
        **meta,
        "autonomy": requested,
        "auto_eligible": auto_eligible,
        "decision": decision,
        "reason": reason,
    }


def _required_approver(actions_meta: list[Dict[str, Any]]) -> str:
    return "admin" if any(a.get("approver") == "admin" for a in actions_meta) else "analyst"


def _actor_allowed(role: str, required: str) -> bool:
    role = (role or "").strip().lower()
    if role == "admin":
        return True
    return role == "analyst" and required != "admin"


def _action_meta(pa: Any) -> Dict[str, Any]:
    gate = evaluate_action_autonomy(pa.action_type, getattr(pa, "autonomy", "recommended"))
    return {
        "id": getattr(pa, "id", None),
        "action_type": pa.action_type,
        "target": getattr(pa, "target", ""),
        "params": getattr(pa, "params", None),
        "order": getattr(pa, "order", 0),
        **gate,
    }


def _audit_action_summary(meta: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": meta.get("id"),
        "action_type": meta.get("action_type"),
        "target": meta.get("target"),
        "risk": meta.get("risk"),
        "reversible": meta.get("reversible"),
        "approver": meta.get("approver"),
        "autonomy": meta.get("autonomy"),
        "decision": meta.get("decision"),
        "reason": meta.get("reason"),
    }


async def check_and_execute_playbooks(
    db: AsyncSession,
    alert: Alert,
    triggered_by: Optional[int] = None,
    dry_run: bool = False,
):
    result = await db.execute(
        select(Playbook).where(Playbook.is_active == True)
    )
    playbooks = result.scalars().all()

    for playbook in playbooks:
        if not _matches_trigger(playbook, alert):
            continue

        if dry_run:
            # Dry-run: calcola le azioni che SCATTEREBBERO, zero effetti
            # (niente comandi, niente cooldown, niente remediation).
            actions_q = await db.execute(
                select(PlaybookAction)
                .where(PlaybookAction.playbook_id == playbook.id)
                .order_by(PlaybookAction.order)
            )
            would = [_action_meta(pa) for pa in actions_q.scalars().all()]
            execution = PlaybookExecution(
                playbook_id=playbook.id,
                alert_id=alert.id,
                triggered_by=triggered_by,
                status="dry_run",
                result={"dry_run": True, "actions": would},
            )
            db.add(execution)
            await db.flush()
            execution.completed_at = datetime.now(timezone.utc)
            continue

        # Idempotenza per (playbook, alert) — Audit L1.
        # Prima c'era solo un cooldown per-agente di 60s: lo stesso alert non
        # risolto ri-attivava il playbook a ogni ciclo di telemetria una volta
        # scaduto il cooldown, rieseguendo contenimento (kill/isolate/eradicate)
        # su un incidente già gestito. Ora le azioni si eseguono UNA volta per
        # alert, entro una finestra configurabile.
        idem_key = f"playbook:exec:{playbook.id}:{alert.id}"
        try:
            claimed = await rc.set(idem_key, "1", ex=settings.PLAYBOOK_IDEMPOTENCY_TTL_S, nx=True)
        except Exception as exc:
            # Fail-closed sull'automazione: meglio zero esecuzioni che
            # contenimento ripetuto su un host di produzione.
            logger.error("Playbook %s: idempotency store unavailable (%s), skip", playbook.id, exc)
            continue
        if not claimed:
            logger.info("Playbook %s già eseguito per alert %s — skip (idempotente)",
                        playbook.id, alert.id)
            continue

        # Cooldown per-agente: anti-burst quando arrivano più alert NUOVI
        # insieme (non è più la difesa contro le riesecuzioni).
        cooldown_key = f"playbook:cooldown:{playbook.id}:{alert.agent_id}"
        try:
            if await rc.get(cooldown_key):
                logger.info(f"Playbook {playbook.id} for agent {alert.agent_id} is in cooldown. Skipping.")
                continue
            from app.core.redis_utils import set_with_expiry
            await set_with_expiry(rc, cooldown_key, "1", 60)
        except Exception:
            # Cooldown non disponibile: l'idempotenza sopra resta la garanzia
            # forte, quindi si procede (fail-open qui, fail-closed là).
            pass

        actions_q = await db.execute(
            select(PlaybookAction)
            .where(PlaybookAction.playbook_id == playbook.id)
            .order_by(PlaybookAction.order)
        )
        actions = actions_q.scalars().all()
        actions_meta = [_action_meta(pa) for pa in actions]
        needs_approval = any(a["decision"] != "allow_auto" for a in actions_meta)

        if needs_approval:
            reasons = sorted({a["reason"] for a in actions_meta if a["decision"] != "allow_auto"})
            required_approver = _required_approver(actions_meta)
            approval = {
                "decision": "pending",
                "required_approver": required_approver,
                "requested_by": {"id": triggered_by, "username": "system" if triggered_by is None else f"user:{triggered_by}"},
                "requested_at": datetime.now(timezone.utc).isoformat(),
            }
            execution = PlaybookExecution(
                playbook_id=playbook.id,
                alert_id=alert.id,
                triggered_by=triggered_by,
                status="pending_approval",
                result={
                    "decision": "pending",
                    "approval": approval,
                    "reason": reasons[0] if len(reasons) == 1 else "mixed_reasons",
                    "actions": actions_meta,
                },
            )
            db.add(execution)
            await db.flush()
            await log_audit(
                db, action="playbook_approval", resource="playbook_execution",
                resource_id=str(execution.id),
                details={
                    "event": "requested",
                    "decision": "pending",
                    "playbook_id": playbook.id,
                    "alert_id": alert.id,
                    "required_approver": required_approver,
                    "reason": reasons,
                    "actions": [_audit_action_summary(a) for a in actions_meta],
                },
                user_id=triggered_by,
                username="system" if triggered_by is None else f"user:{triggered_by}",
            )
            continue

        actor = {"id": triggered_by, "username": "system" if triggered_by is None else f"user:{triggered_by}", "role": "system"}
        execution = PlaybookExecution(
            playbook_id=playbook.id,
            alert_id=alert.id,
            triggered_by=triggered_by,
            status="running",
        )
        db.add(execution)
        await db.flush()
        await _execute_playbook_actions(
            db, execution, alert, actions, actor=actor,
            decision="auto_opt_in", approval=None,
        )

    await db.commit()


async def _execute_playbook_actions(
    db: AsyncSession,
    execution: PlaybookExecution,
    alert: Alert,
    actions: list[Any],
    *,
    actor: Dict[str, Any],
    decision: str,
    approval: Optional[Dict[str, Any]],
) -> PlaybookExecution:
    """Esegue le azioni di un'esecuzione gia' autorizzata (auto opt-in o approvata)."""
    actions_result = []
    try:
        for pa in actions:
            result = await _execute_action(db, pa, alert)
            gate = evaluate_action_autonomy(pa.action_type, getattr(pa, "autonomy", "recommended"))
            action_result = {
                **result,
                "action_type": pa.action_type,
                "target": getattr(pa, "target", ""),
                "risk": gate.get("risk"),
                "reversible": gate.get("reversible"),
            }
            actions_result.append(action_result)

            # `eradicate` e' una catena di comandi distinti: ognuno ha un
            # proprio delivery_id e una propria riga di remediation, cosi'
            # un ACK ok su COLLECT_IOC non puo' verificare anche KILL o
            # REMOVE ancora pendenti/falliti. Il resolve resta bloccato
            # finche' TUTTE le righe non hanno un esito verificato.
            chain = result.get("chain") if isinstance(result.get("chain"), list) else None
            if chain:
                for sub in chain:
                    if not isinstance(sub, dict):
                        continue
                    cmd_name = str(sub.get("command") or "unknown").upper()
                    sub_action = _COMMAND_TO_REMEDIATION_ACTION.get(cmd_name, cmd_name.lower())
                    rem = RemediationAction(
                        alert_id=alert.id,
                        agent_id=alert.agent_id,
                        action=sub_action[:50],
                        target=pa.target or "",
                        status=str(sub.get("status") or "failed")[:20],
                        details=str(sub.get("output") or "")[:2000],
                    )
                    db.add(rem)
                    await _bind_delivery_tracking(db, rc, rem, alert, sub.get("delivery_id"))
            else:
                rem = RemediationAction(
                    alert_id=alert.id,
                    agent_id=alert.agent_id,
                    action=pa.action_type,
                    target=pa.target,
                    status=result.get("status", "failed"),
                    details=result.get("output", ""),
                )
                db.add(rem)
                await _bind_delivery_tracking(db, rc, rem, alert, result.get("delivery_id"))

        execution.status = "failed" if any(
            a.get("status") == "failed" for a in actions_result
        ) else "completed"
        payload = {"decision": decision, "actor": actor, "actions": actions_result}
        if approval is not None:
            payload["approval"] = approval
        execution.result = payload
    except Exception as e:
        execution.status = "failed"
        execution.result = {"decision": decision, "actor": actor, "error": str(e)}
        if approval is not None:
            execution.result["approval"] = approval
        logger.error(f"Playbook {execution.playbook_id} execution failed: {e}")
    finally:
        execution.completed_at = datetime.now(timezone.utc)

    try:
        await log_audit(
            db, action="playbook_action_result", resource="playbook_execution",
            resource_id=str(getattr(execution, "id", "")),
            details={
                "execution_id": getattr(execution, "id", None),
                "playbook_id": execution.playbook_id,
                "alert_id": execution.alert_id,
                "decision": decision,
                "actor": actor,
                "status": execution.status,
                "results": [
                    {
                        "action_type": r.get("action_type"),
                        "target": r.get("target"),
                        "risk": r.get("risk"),
                        "reversible": r.get("reversible"),
                        "status": r.get("status"),
                        "command": r.get("command"),
                        "delivery_id": r.get("delivery_id"),
                    }
                    for r in actions_result
                ],
                "error": str(execution.result.get("error"))[:500] if isinstance(execution.result, dict) and execution.result.get("error") else None,
            },
            user_id=actor.get("id"),
            username=actor.get("username"),
        )
    except Exception as exc:
        logger.warning("Playbook result audit failed: %s", type(exc).__name__)
    return execution


async def decide_playbook_execution(
    db: AsyncSession,
    execution_id: int,
    decision: str,
    *,
    actor_id: Optional[int],
    actor_username: str,
    actor_role: str,
    reason: Optional[str] = None,
    execution: Optional[PlaybookExecution] = None,
    alert: Optional[Alert] = None,
) -> PlaybookExecution:
    """Approva o rifiuta una richiesta playbook in attesa; idempotente."""
    decision = (decision or "").strip().lower()
    if decision not in ("approved", "rejected"):
        raise ValueError("decision must be approved or rejected")
    if execution is None:
        execution = await db.get(PlaybookExecution, execution_id, with_for_update=True)
    if execution is None:
        raise LookupError("playbook execution not found")

    result = dict(execution.result or {})
    approval = dict(result.get("approval") or {})
    prior = approval.get("decision")
    actions_meta = result.get("actions") if isinstance(result.get("actions"), list) else []
    required = approval.get("required_approver") or _required_approver(actions_meta)
    # Il controllo del ruolo precede anche i ritorni idempotenti: un attore
    # non autorizzato non deve ricevere 200 ne' osservare l'execution.
    if not _actor_allowed(actor_role, required):
        raise PlaybookApprovalPermissionError(
            f"approval requires role {required} or admin"
        )
    if decision == "rejected" and execution.status == "rejected" and prior == "rejected":
        return execution
    if decision == "approved" and prior == "approved" and execution.status in ("running", "completed", "failed"):
        return execution
    if execution.status != "pending_approval" or prior != "pending":
        raise PlaybookApprovalStateError(f"execution is {execution.status}; no pending approval")

    now = datetime.now(timezone.utc)
    actor = {"id": actor_id, "username": actor_username, "role": (actor_role or "").lower()}
    approval.update({
        "decision": decision,
        "actor": actor,
        "decided_at": now.isoformat(),
        "reason": (reason or "")[:500] or None,
    })
    result["approval"] = approval
    result["decision"] = decision
    execution.result = result

    if decision == "rejected":
        execution.status = "rejected"
        execution.completed_at = now
        await log_audit(
            db, action="playbook_approval", resource="playbook_execution",
            resource_id=str(execution.id),
            details={
                "event": "decided", "decision": "rejected", "actor": actor,
                "reason": approval.get("reason"), "playbook_id": execution.playbook_id,
                "alert_id": execution.alert_id, "execution_id": execution.id,
                "actions": [_audit_action_summary(a) for a in actions_meta],
            },
            user_id=actor_id, username=actor_username,
        )
        await db.commit()
        return execution

    if alert is None:
        alert = await db.get(Alert, execution.alert_id)
    if alert is None:
        raise LookupError("alert not found")
    actions_q = await db.execute(
        select(PlaybookAction)
        .where(PlaybookAction.playbook_id == execution.playbook_id)
        .order_by(PlaybookAction.order)
    )
    actions = actions_q.scalars().all()
    execution.status = "running"
    await db.flush()
    await log_audit(
        db, action="playbook_approval", resource="playbook_execution",
        resource_id=str(execution.id),
        details={
            "event": "decided", "decision": "approved", "actor": actor,
            "reason": approval.get("reason"), "playbook_id": execution.playbook_id,
            "alert_id": execution.alert_id, "execution_id": execution.id,
            "actions": [_audit_action_summary(a) for a in actions_meta],
        },
        user_id=actor_id, username=actor_username,
    )
    await _execute_playbook_actions(
        db, execution, alert, actions, actor=actor,
        decision="approved", approval=approval,
    )
    await db.commit()
    return execution


def _matches_trigger(playbook: Playbook, alert: Alert) -> bool:
    if playbook.trigger_severity and playbook.trigger_severity.upper() != alert.severity.upper():
        return False
    if playbook.trigger_event_type and playbook.trigger_event_type != alert.event_type:
        return False
    if playbook.trigger_process_name and playbook.trigger_process_name.lower() not in (alert.process_name or "").lower():
        return False
    return True


async def _execute_action(
    db: AsyncSession,
    action: PlaybookAction,
    alert: Alert,
) -> Dict[str, Any]:
    action_type = action.action_type
    target = action.target
    params = action.params or {}

    # AEGIS-SEC-003 / D7: l'azione `script` e' stata rimossa. Il controllo
    # resta per le righe storiche scritte a mano nel DB, ma non esiste piu'
    # alcun percorso verso subprocess o shell sul server Brain.
    normalized_action = (action_type or "").lower()
    if normalized_action == "script":
        return {"status": "blocked",
                "output": "script actions were removed in 4.1; use a named action"}

    from app.services.system_processes import protected_action_block
    protection_block = protected_action_block(alert, normalized_action)
    if protection_block:
        return {"status": "blocked", "output": protection_block}

    if action_type == "webhook":
        import httpx
        try:
            payload = {
                "alert_id": alert.id,
                "severity": alert.severity,
                "process_name": alert.process_name,
                "description": alert.description,
                **params,
            }
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.post(target, json=payload)
                # Il webhook e' un'azione di notifica: un HTTP 2xx dimostra
                # che il provider ha accettato la richiesta, non l'esito sul
                # target. Serve una verifica indipendente per `verified`.
                return {"status": "ack_ok" if resp.is_success else "failed", "output": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"status": "failed", "output": str(e)}

    elif action_type == "block_ip":
        return await _send_agent_command(alert.agent_id, {
            "command": "BLOCK_IP",
            "ip": target,
            "alert_id": alert.id,
        })

    elif action_type in ("kill_process", "kill_process_tree"):
        if alert.pid:
            cmd = "KILL_PROCESS_TREE" if action_type == "kill_process_tree" else "KILL_PROCESS"
            return await _send_agent_command(alert.agent_id, {
                "command": cmd,
                "pid": alert.pid,
                "process_name": alert.process_name,
                "alert_id": alert.id,
            })
        return {"status": "failed", "output": "No PID available"}

    elif action_type == "block_ip_temporal":
        return await _send_agent_command(alert.agent_id, {
            "command": "BLOCK_IP_TEMPORAL",
            "ip": target,
            "duration_seconds": int(params.get("duration_seconds", 3600)),
            "alert_id": alert.id,
        })

    elif action_type == "isolate_host":
        return await _send_agent_command(alert.agent_id, {
            "command": "ISOLATE_HOST",
            "alert_id": alert.id,
        })

    elif action_type in ("deisolate_host", "release_host"):
        return await _send_agent_command(alert.agent_id, {
            "command": "DEISOLATE_HOST",
            "alert_id": alert.id,
        })

    elif action_type == "update_agent":
        # Un solo artefatto: l'agente unificato. params.version sceglie la release.
        from app.api.v1.deploy import (
            ManifestUnavailable, artifact_name_for, build_manifest,
            build_update_command, sha256_file, sign_manifest_bundle,
        )
        from app.core.config import settings as _settings
        from app.services import pki as _pki
        from pathlib import Path as _Path
        version = str(params.get("version", "latest"))
        atype = "unified"
        fname = artifact_name_for(atype, version)
        path = _Path(_settings.ARTIFACT_DIR) / fname
        if not path.is_file():
            return {"status": "failed", "output": f"Artifact {fname} not published"}
        digest = sha256_file(path)
        try:
            bundle = sign_manifest_bundle(
                build_manifest([{"name": fname, "sha256": digest}]))
        except ManifestUnavailable as exc:
            return {"status": "failed", "output": str(exc)}
        cmd = build_update_command(
            atype, version, _settings.PUBLIC_BASE_URL, digest,
            _pki.canonical_manifest_bytes(bundle["manifest"]).decode("utf-8"),
            bundle["ed25519"],
        )
        cmd["alert_id"] = alert.id
        return await _send_agent_command(alert.agent_id, cmd)

    elif action_type == "quarantine_binary":
        if alert.pid:
            return await _send_agent_command(alert.agent_id, {
                "command": "QUARANTINE_BINARY",
                "pid": alert.pid,
                "process_name": alert.process_name,
                "alert_id": alert.id,
            })
        return {"status": "failed", "output": "No PID available"}

    elif action_type == "remove_persistence":
        return await _send_agent_command(alert.agent_id, {
            "command": "REMOVE_PERSISTENCE",
            "process_name": alert.process_name,
            "alert_id": alert.id,
        })

    elif action_type == "verify":
        if alert.pid:
            return await _send_agent_command(alert.agent_id, {
                "command": "VERIFY",
                "pid": alert.pid,
                "alert_id": alert.id,
            })
        return {"status": "failed", "output": "No PID available"}

    elif action_type == "dns_sinkhole":
        return await _send_agent_command(alert.agent_id, {
            "command": "DNS_SINKHOLE",
            "domain": target,
            "alert_id": alert.id,
        })

    elif action_type == "collect_ioc":
        if alert.pid:
            return await _send_agent_command(alert.agent_id, {
                "command": "COLLECT_IOC",
                "pid": alert.pid,
                "process_name": alert.process_name,
                "alert_id": alert.id,
            })
        return {"status": "failed", "output": "No PID available"}

    elif action_type == "eradicate":
        results = []
        if alert.pid:
            results.append(await _send_agent_command(alert.agent_id, {
                "command": "COLLECT_IOC", "pid": alert.pid,
                "process_name": alert.process_name, "alert_id": alert.id,
            }))
        if alert.pid:
            results.append(await _send_agent_command(alert.agent_id, {
                "command": "QUARANTINE_BINARY", "pid": alert.pid,
                "process_name": alert.process_name, "alert_id": alert.id,
            }))
        if alert.pid:
            results.append(await _send_agent_command(alert.agent_id, {
                "command": "KILL_PROCESS_TREE", "pid": alert.pid,
                "process_name": alert.process_name, "alert_id": alert.id,
            }))
        results.append(await _send_agent_command(alert.agent_id, {
            "command": "REMOVE_PERSISTENCE",
            "process_name": alert.process_name, "alert_id": alert.id,
        }))
        if alert.pid:
            results.append(await _send_agent_command(alert.agent_id, {
                "command": "VERIFY", "pid": alert.pid, "alert_id": alert.id,
            }))
        failed = [r for r in results if r.get("status") == "failed"]
        queued = [r for r in results if r.get("status") == "queued"]
        status = "failed" if failed else "queued"
        output = f"Eradication chain: {len(queued)} queued, {len(failed)} failed"
        if failed:
            output += "; " + "; ".join(
                str(r.get("output") or "") for r in failed[:3]
            )
        return {"status": status, "output": output[:2000], "chain": results}

    return {"status": "failed", "output": f"Unknown action type: {action_type}"}


_COMMAND_TO_REMEDIATION_ACTION = {
    "KILL_PROCESS": "kill_process",
    "KILL_PROCESS_TREE": "kill_process_tree",
    "BLOCK_IP": "block_ip",
    "BLOCK_IP_TEMPORAL": "block_ip_temporal",
    "ISOLATE_HOST": "isolate_host",
    "DEISOLATE_HOST": "deisolate_host",
    "QUARANTINE_BINARY": "quarantine_binary",
    "REMOVE_PERSISTENCE": "remove_persistence",
    "DNS_SINKHOLE": "dns_sinkhole",
    "COLLECT_IOC": "collect_ioc",
    "VERIFY": "verify",
    "UPDATE_AGENT": "update_agent",
}


async def _bind_delivery_tracking(db, redis_client, rem, alert, delivery_id):
    """Persiste la mappa delivery_id -> riga remediation dopo il flush dell'id."""
    if not delivery_id:
        return
    if str(getattr(rem, "status", "") or "").strip().lower() != "queued":
        return
    try:
        await db.flush()
        rem_id = getattr(rem, "id", None)
        if rem_id is None:
            return
        await bind_delivery_remediation(
            redis_client, delivery_id,
            remediation_id=rem_id,
            alert_id=getattr(alert, "id", None),
            agent_id=getattr(alert, "agent_id", None),
        )
    except Exception as exc:
        logger.warning("Impossibile associare delivery_id %s: %s", delivery_id, exc)


async def reconcile_dead_lettered_remediations(
    db,
    redis_client,
    agent_id: Any,
    delivery_ids: List[str],
) -> Dict[str, Any]:
    """Close the loop for queued remediations whose command was dead-lettered.

    The command is never replayed: a delivery that exhausted retries or was
    quarantined becomes `failed` and gets an audit row. The alert stays open.
    Returns `processed_ids` so callers can clear only reconciled delivery ids;
    a database error propagates so the id stays pending for the next poll.
    """
    agent_ref = str(agent_id)
    result: Dict[str, Any] = {
        "reconciled": [], "unchanged": 0, "unmapped": 0,
        "conflicts": 0, "processed_ids": [],
    }
    seen: set[str] = set()
    for delivery_id in delivery_ids or []:
        delivery_id = str(delivery_id or "")
        if not delivery_id or delivery_id in seen:
            continue
        seen.add(delivery_id)
        mapped = await lookup_delivery_remediation(redis_client, delivery_id)
        if not mapped:
            result["unmapped"] += 1
            result["processed_ids"].append(delivery_id)
            logger.warning(
                "Dead-lettered delivery %s has no remediation mapping", delivery_id
            )
            continue
        mapped_agent = str(mapped.get("agent_id") or "")
        if not mapped_agent or mapped_agent != agent_ref:
            result["conflicts"] += 1
            result["processed_ids"].append(delivery_id)
            logger.warning(
                "Dead-lettered delivery %s belongs to %s, not %s",
                delivery_id, mapped_agent or "missing", agent_ref,
            )
            continue
        try:
            remediation_id = int(mapped.get("remediation_id"))
        except (TypeError, ValueError):
            result["unmapped"] += 1
            result["processed_ids"].append(delivery_id)
            continue
        rem = await db.get(RemediationAction, remediation_id, with_for_update=True)
        if rem is None:
            result["unmapped"] += 1
            result["processed_ids"].append(delivery_id)
            continue
        if str(rem.agent_id) != agent_ref:
            result["conflicts"] += 1
            result["processed_ids"].append(delivery_id)
            continue
        current = (rem.status or "").strip().lower()
        if current != "queued":
            result["unchanged"] += 1
            result["processed_ids"].append(delivery_id)
            continue
        previous_status = rem.status
        rem.status = "failed"
        marker = f"[dead_lettered delivery_id={delivery_id[:64]} reason=max_deliveries]"
        details = rem.details or ""
        if marker not in details:
            rem.details = f"{details} {marker}".strip()
        await db.flush()
        await log_audit(
            db, action="remediation_dead_lettered", resource="alert",
            resource_id=str(rem.alert_id),
            details={
                "agent_id": agent_ref,
                "remediation_id": rem.id,
                "delivery_id": delivery_id,
                "previous_status": previous_status,
                "status": rem.status,
                "reason": "command_dead_lettered",
            },
            username=f"system:command-queue:{agent_ref}",
        )
        result["reconciled"].append({
            "remediation_id": rem.id,
            "alert_id": rem.alert_id,
            "delivery_id": delivery_id,
        })
        result["processed_ids"].append(delivery_id)
    if result["reconciled"]:
        await db.commit()
    return result


async def _send_agent_command(agent_id, command: Dict[str, Any], *, delivery_id: str | None = None):
    delivery_id = delivery_id or uuid.uuid4().hex
    try:
        result = await enqueue_command(rc, str(agent_id), command, delivery_id=delivery_id)
    except Exception as e:
        logger.warning(f"Command queue unavailable for {agent_id}: {e}")
        return {"status": "failed", "output": f"Queue unavailable: {command.get('command')}",
                "command": command.get("command"), "delivery_id": delivery_id}
    if not result.get("queued"):
        logger.warning("Command queue full for %s: %s", agent_id, command.get("command"))
        return {"status": "failed",
                "output": f"Queue full ({result.get('depth')}/{result.get('limit')}): {command.get('command')}",
                "command": command.get("command"), "delivery_id": delivery_id}
    return {"status": "queued", "output": f"Command queued: {command.get('command')}",
            "command": command.get("command"), "delivery_id": delivery_id}


_REMEDIATION_APPROVAL_MARKER = "[approval=approved"

# Azioni eseguibili dopo approvazione: azione -> (comando agente, richiede PID)
_REMEDIATION_COMMANDS = {
    "kill_process": ("KILL_PROCESS", True),
    "kill_process_tree": ("KILL_PROCESS_TREE", True),
    "quarantine_binary": ("QUARANTINE_BINARY", True),
    "remove_persistence": ("REMOVE_PERSISTENCE", False),
    "collect_ioc": ("COLLECT_IOC", True),
    "isolate_host": ("ISOLATE_HOST", False),
    "verify": ("VERIFY", True),
}


def _remediation_approval_details(original: Optional[str], decision: str, actor_username: str, reason: Optional[str], extra: str = "") -> str:
    parts = [original or ""]
    parts.append(f"[approval={decision} by={actor_username}" + (f" reason={reason[:200]}" if reason else "") + "]")
    if extra:
        parts.append(extra)
    return " | ".join(p for p in parts if p)[:2000]


async def decide_rule_auto_remediation(
    db: AsyncSession,
    remediation_id: int,
    decision: str,
    *,
    actor_id: Optional[int],
    actor_username: str,
    actor_role: str,
    reason: Optional[str] = None,
    remediation: Optional[RemediationAction] = None,
    alert: Optional[Alert] = None,
) -> RemediationAction:
    """Approva o rifiuta una remediation auto-richiesta da una regola.

    La richiesta resta `pending_approval` finche' un attore autorizzato non
    decide. Solo l'approvazione accoda il comando; l'esito di coda resta
    `queued`/`failed`, mai `verified` senza ACK positivo dell'agente.
    """
    decision = (decision or "").strip().lower()
    if decision not in ("approved", "rejected"):
        raise ValueError("decision must be approved or rejected")
    if remediation is None:
        remediation = await db.get(RemediationAction, remediation_id, with_for_update=True)
    if remediation is None:
        raise LookupError("remediation not found")

    details = remediation.details or ""
    gate = evaluate_action_autonomy(remediation.action, "auto")
    required = gate.get("approver") or "admin"
    # Controllo ruolo prima dell'idempotenza: nessuna risposta 200 a un
    # attore che non potrebbe decidere questa azione.
    if not _actor_allowed(actor_role, required):
        raise PlaybookApprovalPermissionError(f"approval requires role {required} or admin")
    if decision == "rejected" and remediation.status == "rejected":
        return remediation
    if decision == "approved" and _REMEDIATION_APPROVAL_MARKER in details and remediation.status in (
        "queued", "failed", "ack_ok", "verified", "ok", "success", "blocked",
    ):
        return remediation
    if remediation.status != "pending_approval":
        raise PlaybookApprovalStateError(
            f"remediation is {remediation.status}; no pending approval"
        )

    actor = {"id": actor_id, "username": actor_username, "role": (actor_role or "").lower()}
    if decision == "rejected":
        remediation.status = "rejected"
        remediation.details = _remediation_approval_details(details, "rejected", actor_username, reason)
        await log_audit(
            db, action="auto_remediation_approval", resource="alert",
            resource_id=str(remediation.alert_id),
            details={
                "decision": "rejected", "actor": actor, "reason": (reason or "")[:500] or None,
                "remediation_id": remediation.id, "alert_id": remediation.alert_id,
                "action": remediation.action, "target": remediation.target,
                "risk": gate.get("risk"), "reversible": gate.get("reversible"),
                "required_approver": required, "result_status": remediation.status,
            },
            user_id=actor_id, username=actor_username,
        )
        await db.commit()
        return remediation

    if alert is None:
        alert = await db.get(Alert, remediation.alert_id)
    if alert is None:
        raise LookupError("alert not found")
    action_key = (remediation.action or "").strip().lower()
    from app.services.system_processes import protected_action_block
    protection_block = protected_action_block(alert, action_key)
    if protection_block:
        remediation.status = "blocked"
        remediation.details = _remediation_approval_details(
            details, "approved", actor_username, reason, protection_block,
        )
        await log_audit(
            db, action="auto_remediation_approval", resource="alert",
            resource_id=str(remediation.alert_id),
            details={
                "decision": "approved", "actor": actor,
                "reason": (reason or "")[:500] or None,
                "remediation_id": remediation.id, "alert_id": remediation.alert_id,
                "action": remediation.action, "target": remediation.target,
                "risk": gate.get("risk"), "reversible": gate.get("reversible"),
                "required_approver": required, "result_status": remediation.status,
                "delivery_id": None,
                "error": "protected_system_process",
            },
            user_id=actor_id, username=actor_username,
        )
        await db.commit()
        return remediation
    spec = _REMEDIATION_COMMANDS.get(action_key)
    if spec is None:
        raise PlaybookApprovalStateError(
            f"approved execution is not supported for action {remediation.action}"
        )
    command, needs_pid = spec
    if needs_pid and not getattr(alert, "pid", None):
        # Senza PID il comando non e' eseguibile dall'agente: accodarlo
        # lascerebbe la remediation in `queued` per sempre (e l'alert non
        # potrebbe mai essere chiuso). Si registra l'esito reale e non si invia.
        remediation.status = "failed"
        remediation.details = _remediation_approval_details(
            details, "approved", actor_username, reason,
            f"No PID available: {command} not queued",
        )
        await log_audit(
            db, action="auto_remediation_approval", resource="alert",
            resource_id=str(remediation.alert_id),
            details={
                "decision": "approved", "actor": actor,
                "reason": (reason or "")[:500] or None,
                "remediation_id": remediation.id, "alert_id": remediation.alert_id,
                "action": remediation.action, "target": remediation.target,
                "risk": gate.get("risk"), "reversible": gate.get("reversible"),
                "required_approver": required, "result_status": remediation.status,
                "delivery_id": None,
                "error": "No PID available",
            },
            user_id=actor_id, username=actor_username,
        )
        await db.commit()
        return remediation

    import uuid as _uuid
    from app.services import telemetry_service as _ts
    from app.services.command_queue import bind_delivery_remediation

    command_payload = {"command": command, "alert_id": remediation.alert_id}
    if action_key in ("kill_process", "kill_process_tree", "quarantine_binary", "collect_ioc", "verify"):
        command_payload["pid"] = alert.pid
        command_payload["process_name"] = alert.process_name
    elif action_key == "remove_persistence":
        command_payload["process_name"] = alert.process_name
    delivery_id = _uuid.uuid4().hex
    remediation.details = _remediation_approval_details(details, "approved", actor_username, reason)
    try:
        await _ts.send_command_to_agent(
            str(remediation.agent_id), command_payload, delivery_id=delivery_id,
        )
        remediation.status = "queued"
        try:
            await bind_delivery_remediation(
                _ts.redis_client, delivery_id,
                remediation_id=remediation.id,
                alert_id=remediation.alert_id,
                agent_id=remediation.agent_id,
            )
        except Exception as exc:
            logger.warning("Impossibile associare delivery_id %s: %s", delivery_id, exc)
        remediation.details = _remediation_approval_details(
            details, "approved", actor_username, reason,
            f"Command queued: {command} (delivery_id={delivery_id})",
        )
    except Exception as exc:
        remediation.status = "failed"
        remediation.details = _remediation_approval_details(
            details, "approved", actor_username, reason,
            f"Queue unavailable: {type(exc).__name__}: {str(exc)[:500]}",
        )
        logger.warning("[REMEDIATION APPROVAL] queue failed: %s", exc)

    await log_audit(
        db, action="auto_remediation_approval", resource="alert",
        resource_id=str(remediation.alert_id),
        details={
            "decision": "approved", "actor": actor, "reason": (reason or "")[:500] or None,
            "remediation_id": remediation.id, "alert_id": remediation.alert_id,
            "action": remediation.action, "target": remediation.target,
            "risk": gate.get("risk"), "reversible": gate.get("reversible"),
            "required_approver": required, "result_status": remediation.status,
            "delivery_id": delivery_id if remediation.status == "queued" else None,
        },
        user_id=actor_id, username=actor_username,
    )
    await db.commit()
    return remediation
