import json
import asyncio
import uuid
import redis.asyncio as redis
from datetime import datetime, timezone
from app.core.logging import get_logger
from app.core.redis_utils import get_redis_url
from app.database.connection import AsyncSessionLocal
from app.database.models import Agent, Alert, Telemetry
from app.api.schemas.common import EventSchema
from app.rules.heuristic_engine import HeuristicEngine
from app.rules.correlation_engine import correlation_engine, run_callbacks
from app.services.anomaly_engine import anomaly_engine
from app.services.ueba import ueba_engine
from app.services.detection_profile import (
    CONTEXT_RULE_IDS,
    DEV_PROFILE,
    adjust_severity,
    is_dev,
    profile_from_agent,
)
from app.core.metrics import inc, observe_hist, set_gauge
from app.core.severity import SEV_LOW
from sqlalchemy import select
from typing import List

logger = get_logger(__name__)

PROCESSING_LIST = "aegis:events:processing"
DLQ_LIST = "aegis:events:dlq"
DLQ_MAX = 10000
REQUEUE_MAX = 5000

class RedisConsumer:
    def __init__(self):
        self._running = False
        self._engine = HeuristicEngine()
        self._client = redis.from_url(get_redis_url(), decode_responses=True)

    async def start(self):
        self._running = True
        logger.info("Async RedisConsumer started on queue 'aegis:events'")
        # Audit: al boot si ricodano gli eventi rimasti in processing da un
        # crash precedente (altrimenti persi per sempre).
        await self._requeue_processing()
        while self._running:
            try:
                # BRPOPLPUSH atomico: l'evento resta in processing finche'
                # non e' confermato (niente piu' rimozione-prima-di-processare).
                raw_json = await self._client.brpoplpush("aegis:events", PROCESSING_LIST, timeout=2)
                if raw_json:
                    ok = await self._process_raw(raw_json)
                    if ok:
                        await self._client.lrem(PROCESSING_LIST, 1, raw_json)
                    else:
                        await self._to_dlq(raw_json)
            except redis.ConnectionError as e:
                logger.error(f"Redis connection lost: {e}")
                await asyncio.sleep(5)
            except Exception as e:
                logger.exception(f"Error in consumer loop: {e}")

    async def _requeue_processing(self) -> int:
        """Rimette in coda gli eventi orfani in processing (crash recovery)."""
        moved = 0
        try:
            while moved < REQUEUE_MAX:
                item = await self._client.rpoplpush(PROCESSING_LIST, "aegis:events")
                if item is None:
                    break
                moved += 1
        except Exception as e:
            logger.error(f"Requeue processing failed: {e}")
        if moved:
            logger.warning(f"Requeued {moved} orphan events from {PROCESSING_LIST}")
        return moved

    async def _to_dlq(self, raw_json: str) -> None:
        """Move a failed event processing→DLQ in one Redis transaction.

        A crash or connection loss before EXEC leaves the item in processing so
        boot recovery requeues it. After EXEC it is only in the DLQ and can no
        longer be replayed as an orphan.
        """
        try:
            async with self._client.pipeline(transaction=True) as pipe:
                pipe.lrem(PROCESSING_LIST, 1, raw_json)
                pipe.lpush(DLQ_LIST, raw_json)
                pipe.ltrim(DLQ_LIST, 0, DLQ_MAX - 1)
                await pipe.execute()
            inc("aegis_events_dlq_total", 1)
        except Exception as e:
            logger.error(f"DLQ push failed: {e}")

    def stop(self):
        self._running = False

    async def _process_raw(self, raw_data):
        import time as _time
        from app.services import event_dedup

        _t0 = _time.perf_counter()
        commit_callbacks = []
        rollback_callbacks = []
        event_key = None
        agent_key = None
        dedup_claimed = False
        committed = False
        try:
            data = json.loads(raw_data) if isinstance(raw_data, str) else raw_data
            event = EventSchema.model_validate(data)
            agent_key = str(event.agent_id)
            event_key = event.event_id or event_dedup.fingerprint(event.model_dump())
            # The gateway queue is at-least-once: a crash after commit (before
            # LREM) or a re-delivery replays the same raw payload. Claim the
            # event before any DB/queue side effect; release it only when the
            # transaction did not commit so a retry can still create the alert.
            if await event_dedup.is_duplicate(agent_key, event_key):
                inc("aegis_events_duplicate_total", 1, f'agent="{agent_key}"')
                return True
            dedup_claimed = True

            created_alerts = []
            async with AsyncSessionLocal() as db:
                # 1. Update Agent Status
                agent = await self._update_agent(db, event)

                # 2. Process by Type
                if event.event_type == "PROCESS_CREATED":
                    created_alerts.extend(await self._process_security_event(
                        db, event, commit_callbacks=commit_callbacks, agent=agent) or [])

                elif event.event_type == "NETWORK_FLOW":
                    created_alerts.extend(await self._process_network_flow_event(
                        db, event, rollback_callbacks=rollback_callbacks, agent=agent) or [])

                elif event.event_type in ("FILE_MODIFIED", "YARA_MATCH"):
                    created_alerts.extend(await self._process_file_event(
                        db, event, rollback_callbacks=rollback_callbacks) or [])

                elif event.event_type in ["METRICS_REPORT", "AGENT_HEARTBEAT"]:
                    created_alerts.extend(await self._process_telemetry(db, event, agent=agent) or [])

                # 3. Process Correlation (for all events)
                created_alerts.extend(await correlation_engine.analyze(
                    event, db, commit_callbacks=commit_callbacks,
                    rollback_callbacks=rollback_callbacks) or [])

                await db.commit()
                committed = True
                try:
                    from app.services.agent_activity import record_agent_last_event
                    await record_agent_last_event(
                        str(event.agent_id), event.event_type, event.timestamp
                    )
                except Exception:
                    pass
                await run_callbacks(commit_callbacks)
                if created_alerts:
                    from app.services.telemetry_service import _finalize_created_alerts
                    await _finalize_created_alerts(db, created_alerts)
            observe_hist("aegis_detection_latency_seconds", _time.perf_counter() - _t0)
            depth = await self._client.llen("aegis:events")
            set_gauge("aegis_queue_depth", depth, 'stage="redis"')
            return True
        except Exception as e:
            if committed:
                # The alert/event is durable and the dedup claim must stay:
                # a metric or queue-depth failure must not trigger a replay.
                logger.warning(f"Post-commit consumer bookkeeping error: {e}")
                return True
            await run_callbacks(rollback_callbacks)
            if dedup_claimed:
                await event_dedup.release(agent_key, event_key)
            inc("aegis_events_lost_total", 1, 'reason="consumer_error"')
            logger.error(f"Processing error: {e}")
            return False

    def _get_agent_uuid(self, agent_id_str: str) -> uuid.UUID:
        try:
            return uuid.UUID(agent_id_str)
        except ValueError:
            # Generate deterministic UUID for network devices or custom string IDs
            return uuid.uuid5(uuid.NAMESPACE_DNS, agent_id_str)

    async def _process_network_flow_event(self, db, event: EventSchema, rollback_callbacks=None, agent=None):
        """Persist NETWORK_FLOW from Redis queue and run UEBA + SentinelX."""
        from app.database.models import FlowRecord

        created: List[Alert] = []
        profile = profile_from_agent(agent, {"capabilities": getattr(event, "capabilities", None)})
        agent_id_uuid = self._get_agent_uuid(event.agent_id)
        ts = event.timestamp
        if ts is not None and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        try:
            db.add(FlowRecord(
                agent_id=str(agent_id_uuid),
                exporter=event.flow_exporter,
                flow_id=event.flow_id,
                timestamp=ts or datetime.now(timezone.utc),
                src_ip=event.src_ip, src_port=event.src_port,
                dst_ip=event.dst_ip, dst_port=event.dst_port,
                flow_proto=event.flow_proto, direction=event.direction,
                flow_state=event.flow_state,
                flow_bytes=event.flow_bytes, flow_packets=event.flow_packets,
                owner_process=event.owner_process, dns_qname=event.dns_qname,
                flow_sensor=event.flow_sensor,
                flow_truncated=bool(event.flow_truncated),
            ))
            await db.flush()
        except Exception:
            logger.exception("Failed to persist NETWORK_FLOW from Redis")
        try:
            for item in await ueba_engine.analyze_event(event, detection_profile=profile):
                evidence_ueba = {
                    "ueba": True,
                    "kind": item.get("kind"),
                    "observed": item.get("observed"),
                    "baseline": item.get("baseline"),
                    "score": item.get("score"),
                    "threshold": item.get("threshold"),
                    "window": item.get("window"),
                    "host": item.get("host"),
                    "quality": item.get("quality") or event.quality,
                    "confidence": "low" if (item.get("quality") or event.quality) not in (None, "ok") else "medium",
                    "provenance": "ueba-engine",
                    "source_events": item.get("source_events") or [],
                }
                if is_dev(profile):
                    evidence_ueba["detection_profile"] = DEV_PROFILE
                    evidence_ueba["profile_adjustment"] = {
                        "detection_profile": DEV_PROFILE,
                        "profile_applied": bool(item.get("profile_applied")),
                        "original_severity": item.get("original_severity"),
                    }
                try:
                    from app.services.alert_explanation import build_ueba_explanation
                    evidence_ueba["explanation"] = build_ueba_explanation(
                        item, event_quality=event.quality,
                    )
                except Exception:
                    pass
                alert = Alert(
                    agent_id=agent_id_uuid,
                    severity=item.get("severity") or "MEDIUM",
                    process_name=(item.get("process_name") or event.owner_process or "network-flow")[:255],
                    event_type=f"ueba_{item.get('kind', 'signal')}"[:100],
                    description=str(item.get("description") or "UEBA signal")[:2000],
                    evidence=evidence_ueba,
                )
                db.add(alert)
                created.append(alert)
        except Exception as exc:
            logger.warning(f"UEBA skipped for flow {event.event_id}: {type(exc).__name__}")
        try:
            from app.services.sentinelx import observe_flow

            created.extend(await observe_flow(
                db, agent_id_uuid, event.model_dump(),
                rollback_callbacks=rollback_callbacks,
            ) or [])
        except Exception:
            logger.exception("SentinelX flow evaluation failed for %s", event.agent_id)
        try:
            from app.services.flow_detections import evaluate_flow

            created.extend(await evaluate_flow(
                db, agent_id_uuid, event.model_dump(),
                rollback_callbacks=rollback_callbacks,
            ) or [])
        except Exception:
            logger.exception("Flow Sigma/correlation evaluation failed for %s", event.agent_id)
        return created

    async def _process_file_event(self, db, event: EventSchema, rollback_callbacks=None):
        """FILE_MODIFIED (FIM) e YARA_MATCH: delega al servizio condiviso.

        La logica (alert MITRE + evento SIEM) vive in
        app.services.file_event_service ed e' la stessa usata dalla pipeline
        `report` degli agenti: una sola implementazione, due pipeline.
        """
        from app.services.file_event_service import handle_file_event

        return await handle_file_event(
            db, event, rollback_callbacks=rollback_callbacks,
        ) or []

    async def _update_agent(self, db, event: EventSchema):
        agent_id_uuid = self._get_agent_uuid(event.agent_id)

        result = await db.execute(select(Agent).where(Agent.agent_id == agent_id_uuid))
        agent = result.scalars().first()
        if agent:
            agent.last_seen = datetime.now(timezone.utc)
            if event.hostname: agent.hostname = event.hostname
            if event.ip_address: agent.ip_address = event.ip_address
            caps_in = getattr(event, "capabilities", None)
            if isinstance(caps_in, (dict, list)):
                from app.services.agent_activity import normalize_capabilities
                normalized = normalize_capabilities(caps_in)
                if normalized is not None and normalized != agent.capabilities:
                    agent.capabilities = normalized
            db.add(agent)
        return agent

    async def _process_security_event(self, db, event: EventSchema, commit_callbacks=None, agent=None):
        agent_id_uuid = self._get_agent_uuid(event.agent_id)
        created: List[Alert] = []
        profile = profile_from_agent(agent, {"capabilities": getattr(event, "capabilities", None)})

        from app.services.system_processes import is_protected_event
        if is_protected_event(event):
            logger.debug(
                "Security event ignored for verified benign OS process %s (%s)",
                event.process_name, event.process_path,
            )
            return created

        try:
            analysis = await self._engine.analyze(event, db, detection_profile=profile)
        except TypeError:
            analysis = await self._engine.analyze(event, db)
        if analysis.is_threat:
            triggered = list(getattr(analysis, "triggered_rules", None) or [])
            alert_severity, profile_adjustment = adjust_severity(
                analysis.severity, profile,
                context_sensitive=bool(triggered) and all(
                    str(getattr(res, "rule_id", "")) in CONTEXT_RULE_IDS
                    for res in triggered
                ),
            )
            auto_blocked = bool(is_dev(profile) and (
                getattr(analysis, "auto_remediation", None)
                or getattr(analysis, "auto_remediation_blocked_by_profile", False)
            ))
            if auto_blocked:
                logger.warning(
                    "Auto-remediation blocked by dev profile for %s on agent %s",
                    event.process_name, event.agent_id,
                )
                analysis.auto_remediation = None
            evidence_static = {}
            try:
                from app.services.alert_explanation import build_heuristic_explanation
                from app.services.detection_context import build_evidence
                evidence_static = build_evidence(event, triggered, {})
                if is_dev(profile):
                    evidence_static["detection_profile"] = DEV_PROFILE
                    evidence_static["profile_adjustment"] = profile_adjustment
                    if auto_blocked:
                        evidence_static["auto_remediation_blocked_by_profile"] = True
                evidence_static["explanation"] = build_heuristic_explanation(
                    event, triggered, alert_severity, analysis.description,
                )
            except Exception:
                evidence_static = {}
                if is_dev(profile):
                    evidence_static["detection_profile"] = DEV_PROFILE
                    evidence_static["profile_adjustment"] = profile_adjustment
                    if auto_blocked:
                        evidence_static["auto_remediation_blocked_by_profile"] = True
            alert = Alert(
                agent_id=agent_id_uuid,
                severity=alert_severity,
                pid=event.pid,
                parent_pid=event.parent_pid,
                parent_process_name=event.parent_process_name,
                process_name=event.process_name or "unknown",
                process_path=event.process_path,
                event_type=event.event_type,
                description=analysis.description,
                mitre_tactic_name=analysis.mitre_tactic,
                mitre_technique_name=analysis.mitre_technique,
                mitre_technique_id=analysis.mitre_technique_id,
                evidence=evidence_static or None,
            )
            db.add(alert)
            await db.flush()
            created.append(alert)
            logger.warning(f"THREAT DETECTED on {event.agent_id}: {analysis.description}")

            async def _schedule_enrich(alert_id=alert.id):
                asyncio.ensure_future(self._enrich_alert_async(alert_id))

            if commit_callbacks is not None:
                commit_callbacks.append(_schedule_enrich)
            else:
                asyncio.ensure_future(self._enrich_alert_async(alert.id))

            if analysis.auto_remediation:
                await self._execute_auto_remediation(db, alert, analysis, event)

        # Wave 6 UEBA: statistical, explainable alerts only. No automatic block,
        # isolation or remediation. A failure here must never drop the event.
        try:
            for item in await ueba_engine.analyze_event(event, detection_profile=profile):
                evidence_ueba = {
                    "ueba": True,
                    "kind": item.get("kind"),
                    "observed": item.get("observed"),
                    "baseline": item.get("baseline"),
                    "score": item.get("score"),
                    "threshold": item.get("threshold"),
                    "window": item.get("window"),
                    "host": item.get("host"),
                    "user": item.get("user"),
                    "process_path": event.process_path,
                    "parent_process_name": event.parent_process_name,
                    "command_line": event.command_line,
                    "signature": event.signature,
                    "os": event.os,
                    "quality": item.get("quality") or event.quality,
                    "confidence": "low" if (item.get("quality") or event.quality) not in (None, "ok") else "medium",
                    "provenance": "ueba-engine",
                    "source_events": item.get("source_events") or [],
                }
                if is_dev(profile):
                    evidence_ueba["detection_profile"] = DEV_PROFILE
                    evidence_ueba["profile_adjustment"] = {
                        "detection_profile": DEV_PROFILE,
                        "profile_applied": bool(item.get("profile_applied")),
                        "original_severity": item.get("original_severity"),
                    }
                try:
                    from app.services.alert_explanation import build_ueba_explanation
                    evidence_ueba["explanation"] = build_ueba_explanation(
                        item, event_quality=event.quality,
                    )
                except Exception:
                    pass
                alert = Alert(
                    agent_id=agent_id_uuid,
                    severity=item.get("severity") or "MEDIUM",
                    pid=event.pid,
                    parent_pid=event.parent_pid,
                    parent_process_name=event.parent_process_name,
                    process_name=item.get("process_name") or event.process_name or "unknown",
                    process_path=event.process_path,
                    event_type=f"ueba_{item.get('kind', 'signal')}"[:100],
                    description=str(item.get("description") or "UEBA signal")[:2000],
                    evidence=evidence_ueba,
                )
                db.add(alert)
                created.append(alert)
            await db.flush()
        except Exception as exc:
            logger.warning(f"UEBA skipped for event {event.event_id}: {type(exc).__name__}")
        return created

    async def _execute_auto_remediation(self, db, alert, analysis, event):
        from app.database.models import RemediationAction
        from app.core.audit import log_audit
        from app.services.command_queue import bind_delivery_remediation
        from app.services.playbook_engine import evaluate_action_autonomy
        import datetime
        action = (analysis.auto_remediation or "").strip().lower()
        target = event.process_name or event.ip_address or 'unknown'
        logger.warning(f"[AUTO-REMEDIATION] Requested '{action}' for alert {alert.id} on agent {event.agent_id}")
        gate = evaluate_action_autonomy(action, "auto")
        from app.services.system_processes import protected_action_block
        protection_block = protected_action_block(alert, action)

        if protection_block:
            status = 'blocked'
            details = protection_block
        elif action != 'kill_process':
            # Solo kill_process ha un'esecuzione supportata. Un valore
            # sconosciuto/configurato male non deve restare 'queued' per
            # sempre ne' inviare comandi arbitrari: si registra l'esito reale
            # e non si tocca l'host.
            status = 'unsupported'
            details = f"auto-remediation '{action}' is not supported; no command sent"
        elif not event.pid:
            status = 'failed'
            details = 'No PID available'
        elif gate["decision"] != "allow_auto":
            # Kill_process e' high risk e non reversibile: l'opt-in della
            # regola crea solo una richiesta di approvazione, nessun comando.
            status = 'pending_approval'
            details = (
                f"Approval required: {action} is {gate['risk']} risk and "
                f"reversible={gate['reversible']} ({gate['reason']}); no command sent"
            )
        else:
            status = 'queued'
            details = ''

        remediation = RemediationAction(
            alert_id=alert.id,
            agent_id=self._get_agent_uuid(event.agent_id),
            action=action[:50] or 'unknown',
            target=target,
            status=status,
            details=details,
            executed_at=datetime.datetime.now(datetime.timezone.utc)
        )
        db.add(remediation)
        await db.flush()
        delivery_id = None

        if status == 'queued':
            # MAI os.kill qui: questo è il SERVER, il PID vive sull'AGENTE.
            # (Prima: os.kill(event.pid) uccideva un processo casuale del server
            # con lo stesso PID — bug pericoloso.) Si accoda il comando.
            delivery_id = uuid.uuid4().hex
            try:
                from app.services import telemetry_service as _ts
                await _ts.send_command_to_agent(event.agent_id, {
                    "command": "KILL_PROCESS",
                    "pid": event.pid,
                    "process_name": event.process_name,
                    "alert_id": alert.id,
                }, delivery_id=delivery_id)
                remediation.details = f"Command queued: KILL_PROCESS (delivery_id={delivery_id})"
                await bind_delivery_remediation(
                    _ts.redis_client, delivery_id,
                    remediation_id=remediation.id,
                    alert_id=alert.id,
                    agent_id=remediation.agent_id,
                )
                logger.info(f"[AUTO-REMEDIATION] KILL_PROCESS queued for PID {event.pid} on {event.agent_id}")
            except Exception as e:
                logger.warning(f"[AUTO-REMEDIATION] queue failed: {e}")
                remediation.status = 'failed'
                remediation.details = f"Queue unavailable: {type(e).__name__}: {str(e)[:500]}"

        try:
            await log_audit(
                db, action="auto_remediation", resource="alert",
                resource_id=str(alert.id),
                details={
                    "remediation_id": remediation.id,
                    "action": action,
                    "status": remediation.status,
                    "decision": (
                        "blocked" if remediation.status == "blocked"
                        else "pending_approval" if remediation.status == "pending_approval"
                        else "auto_opt_in"
                    ),
                    "risk": gate.get("risk"),
                    "reversible": gate.get("reversible"),
                    "approver": gate.get("approver"),
                    "reason": gate.get("reason"),
                    "blocked_reason": protection_block,
                    "approval_required": remediation.status == "pending_approval",
                    "delivery_id": delivery_id,
                    "target": target,
                },
                username=f"agent:{event.agent_id}",
            )
        except Exception as exc:
            logger.warning(f"[AUTO-REMEDIATION] audit failed: {type(exc).__name__}")

    async def _process_telemetry(self, db, event: EventSchema, agent=None):
        agent_id_uuid = self._get_agent_uuid(event.agent_id)
        created: List[Alert] = []
        profile = profile_from_agent(agent, {"capabilities": getattr(event, "capabilities", None)})

        # Store Telemetry
        if event.cpu_usage is not None or event.ram_usage is not None:
            telemetry = Telemetry(
                device_id=agent_id_uuid,
                cpu_usage=event.cpu_usage,
                ram_usage=event.ram_usage,
                disk_free=event.disk_free,
                disk_total=event.disk_total,
                network_sent=event.network_sent,
                network_received=event.network_received,
                processes={"list": event.processes} if event.processes else None
            )
            db.add(telemetry)

            # Statistical Anomaly Detection
            metrics = {}
            if event.cpu_usage is not None: metrics["cpu_usage"] = event.cpu_usage
            if event.ram_usage is not None: metrics["ram_usage"] = event.ram_usage
            
            anomaly_context = {"source": "redis_consumer"}
            if agent is not None:
                stored = getattr(agent, "capabilities", None)
                if isinstance(stored, dict):
                    role = stored.get("role") or stored.get("workstation_role")
                    if role:
                        anomaly_context["role"] = str(role)[:64]
                agent_type = str(getattr(agent, "agent_type", "") or "").strip().lower()
                if agent_type and agent_type not in ("unified", "agent"):
                    anomaly_context.setdefault("role", agent_type)
            event_ts = event.timestamp
            if isinstance(event_ts, datetime):
                if event_ts.tzinfo is None:
                    event_ts = event_ts.replace(tzinfo=timezone.utc)
                ts_epoch = event_ts.timestamp()
            else:
                ts_epoch = None
            try:
                anomalies = await anomaly_engine.analyze(
                    event.agent_id, metrics, timestamp=ts_epoch, context=anomaly_context,
                )
            except TypeError:
                anomalies = await anomaly_engine.analyze(event.agent_id, metrics)
            from app.services.anomaly_policy import (
                cap_capacity_severity,
                is_capacity_only,
                recent_corroborating_alerts,
                suspicious_event_signals,
                top_process_for_anomaly,
            )
            event_data = event.model_dump(exclude_none=True)
            event_signals = suspicious_event_signals(event_data)
            recent_signals = await recent_corroborating_alerts(
                db, agent_id_uuid,
                event_ts if isinstance(event_ts, datetime) else None,
            )
            corroboration = list(dict.fromkeys(event_signals + recent_signals))
            for anomaly in anomalies:
                capacity_only = is_capacity_only(anomaly)
                if capacity_only and not corroboration:
                    logger.debug(
                        "Capacity-only Redis anomaly not alerted: metric=%s value=%s",
                        anomaly.get("metric"), anomaly.get("value"),
                    )
                    continue
                top_proc = "host-wide"
                identity = {}
                corroborated = False
                try:
                    top_proc, _raw, identity, corroborated = top_process_for_anomaly(
                        anomaly, event.processes,
                    )
                    if not identity:
                        top_proc = "host-wide"
                except Exception:
                    pass
                evidence_anomaly = {
                    "source": "anomaly-engine",
                    "metric": anomaly.get("metric"),
                    "value": anomaly.get("value"),
                    "z_score": anomaly.get("z_score"),
                    "threshold": anomaly.get("threshold"),
                    "process": top_proc,
                    "confidence": "medium" if corroborated else "low",
                    "corroborated": corroborated,
                    "context": "process-attributed" if corroborated else "host-wide",
                    "quality": event.quality,
                    "baseline": anomaly.get("baseline"),
                    "contributors": anomaly.get("contributors") or [],
                    "inferences": anomaly.get("inferences") or [],
                    "unknowns": anomaly.get("unknowns") or [],
                    "sampling_status": anomaly.get("sampling_status"),
                    "persistence": anomaly.get("persistence"),
                    "absolute_threshold": anomaly.get("absolute_threshold"),
                    "meets_absolute_threshold": anomaly.get("meets_absolute_threshold"),
                    "capacity_only": capacity_only,
                }
                if identity:
                    evidence_anomaly["process_identity"] = identity
                    evidence_anomaly.setdefault("command_line", identity.get("command_line"))
                    evidence_anomaly.setdefault("user", identity.get("user"))
                if capacity_only and corroboration:
                    evidence_anomaly["capacity_corroboration"] = corroboration
                anomaly_severity, profile_adjustment = adjust_severity(
                    SEV_LOW, profile, context_sensitive=True,
                )
                if capacity_only:
                    anomaly_severity = cap_capacity_severity(anomaly_severity)
                if is_dev(profile):
                    evidence_anomaly["detection_profile"] = DEV_PROFILE
                    evidence_anomaly["profile_adjustment"] = profile_adjustment
                try:
                    from app.services.alert_explanation import build_anomaly_explanation
                    evidence_anomaly["explanation"] = build_anomaly_explanation(
                        anomaly, severity=anomaly_severity, confidence="low",
                        corroborated=False, process="System",
                        quality=event.quality,
                        profile_adjustment=profile_adjustment if is_dev(profile) else None,
                    )
                except TypeError:
                    evidence_anomaly["explanation"] = build_anomaly_explanation(
                        anomaly, severity=anomaly_severity, confidence="low",
                        corroborated=False, process="System",
                        quality=event.quality,
                    )
                except Exception:
                    pass
                alert = Alert(
                    agent_id=agent_id_uuid,
                    severity=anomaly_severity,
                    pid=identity.get("pid"),
                    parent_pid=identity.get("parent_pid"),
                    parent_process_name=identity.get("parent_process_name"),
                    process_path=identity.get("process_path"),
                    process_name=top_proc,
                    event_type="statistical_anomaly",
                    description=(
                        f"Anomaly in {anomaly['metric']}: {anomaly['value']} "
                        f"(z={anomaly['z_score']:.1f}) — "
                        + (
                            f"on process '{top_proc}' corroborated by process attribution"
                            if corroborated else
                            "host-wide observation without per-process corroboration"
                        )
                    ),
                    evidence=evidence_anomaly,
                )
                from app.services.alert_dedup import (
                    aggregate_alert,
                    dedup_key_for,
                )
                dedup_key = dedup_key_for(
                    "anomaly", str(event.agent_id), top_proc,
                    metric=anomaly.get("metric"),
                )
                _existing, aggregated = await aggregate_alert(
                    db, agent_id_uuid, alert, dedup_key,
                    timestamp=event_ts if isinstance(event_ts, datetime) else None,
                )
                if not aggregated:
                    db.add(alert)
                    created.append(alert)
        return created

    async def _enrich_alert_async(self, alert_id: int):
        try:
            from app.services.alert_enrichment import enrich_alert
            await enrich_alert(alert_id)
        except Exception as e:
            logger.error(f"Alert enrichment failed for {alert_id}: {e}")
