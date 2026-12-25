from typing import Optional, Dict, Any
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from datetime import datetime, timezone
from app.database.models import Playbook, PlaybookAction, PlaybookExecution, Alert, RemediationAction
from app.core.logging import get_logger
import redis.asyncio as redis
from app.core.config import settings
from app.services.command_queue import enqueue_command, bind_delivery_remediation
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
            would = [{
                "action_type": pa.action_type, "target": pa.target,
                "params": pa.params, "order": pa.order,
                **describe_action(pa.action_type),
            } for pa in actions_q.scalars().all()]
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

        execution = PlaybookExecution(
            playbook_id=playbook.id,
            alert_id=alert.id,
            triggered_by=triggered_by,
            status="running",
        )
        db.add(execution)
        await db.flush()

        try:
            actions_result = []
            actions_q = await db.execute(
                select(PlaybookAction)
                .where(PlaybookAction.playbook_id == playbook.id)
                .order_by(PlaybookAction.order)
            )
            actions = actions_q.scalars().all()

            for pa in actions:
                result = await _execute_action(db, pa, alert)
                actions_result.append(result)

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
            execution.result = {"actions": actions_result}
        except Exception as e:
            execution.status = "failed"
            execution.result = {"error": str(e)}
            logger.error(f"Playbook {playbook.id} execution failed: {e}")
        finally:
            execution.completed_at = datetime.now(timezone.utc)

    await db.commit()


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
    if (action_type or "").lower() == "script":
        return {"status": "blocked",
                "output": "script actions were removed in 4.1; use a named action"}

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
                # Il webhook e' un'azione di notifica: un HTTP 2xx e' l'esito
                # positivo osservabile del provider. `completed` non e' uno
                # stato verificato e bloccava il resolve per sempre; 2xx ->
                # `verified`, non-2xx/errore -> `failed`.
                return {"status": "verified" if resp.is_success else "failed", "output": f"HTTP {resp.status_code}"}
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
