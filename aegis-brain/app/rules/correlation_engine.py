from app.core.severity import SEV_HIGH, SEV_CRITICAL
import json
import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional
import redis.asyncio as redis
from app.api.schemas.common import EventSchema
from app.database.models import Alert
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.config import settings
from app.core.logging import get_logger
from app.core.redis_utils import get_redis_url, set_with_expiry
# Audit: unica implementazione (quella di correlation era IPv6, quella statica
# IPv4-only: ora entrambe usano questa, IPv4+IPv6).
from app.rules.rule_definitions import _is_private_ip, SUSPICIOUS_PARENT_CHILD

logger = get_logger(__name__)


async def run_callbacks(callbacks: Optional[List[Any]]) -> None:
    """Run deferred best-effort Redis actions; never raise."""
    for callback in callbacks or []:
        try:
            await callback()
        except Exception:
            pass


class CorrelationEngine:
    def __init__(self):
        self.redis = redis.from_url(get_redis_url(), decode_responses=True)

    async def analyze(
        self, event: EventSchema, db: AsyncSession, *,
        commit_callbacks: Optional[List[Any]] = None,
        rollback_callbacks: Optional[List[Any]] = None,
    ) -> List[Alert]:
        # Fail-open: se Redis è giù, la correlazione salta ma l'evento
        # è già stato processato dalle regole statiche (niente 500 a cascata).
        created: List[Alert] = []
        try:
            created.extend(await self._brute_force_detection(
                event, db, commit_callbacks=commit_callbacks))
            created.extend(await self._process_lineage_alert(
                event, db, rollback_callbacks=rollback_callbacks))
            created.extend(await self._beacon_detection(
                event, db, commit_callbacks=commit_callbacks))
        except Exception as e:
            logger.warning(f"Correlation engine skipped (redis down?): {e}")
        return created

    async def _brute_force_detection(
        self, event: EventSchema, db: AsyncSession, *,
        commit_callbacks: Optional[List[Any]] = None,
    ) -> List[Alert]:
        created: List[Alert] = []
        # Audit: il messaggio di autenticazione NON e' mai stato in file_hash
        # (hash = identita' file, max 64 char). Arriva in command_line sia dal
        # consumer Redis sia dal report HTTP SYSLOG_NETWORK/sshd. Si chiave per
        # (agent, user).
        if event.event_type == "SYSLOG_NETWORK" or (
                event.process_name or "").lower() in {"sshd", "sshd.exe", "winlogon.exe"}:
            msg = (event.command_line or "").lower()
            if "failed password" in msg or "authentication failure" in msg:
                user = (event.user or "unknown").lower().strip() or "unknown"
                key = f"corr:bf:{event.agent_id}:{user}"
                window = settings.CORR_BRUTEFORCE_WINDOW_S
                threshold = settings.CORR_BRUTEFORCE_THRESHOLD
                count = await self.redis.incr(key)
                if count == 1:
                    await self.redis.expire(key, window)

                if count >= threshold:
                    alert = await self._generate_alert(
                        db,
                        agent_id=event.agent_id,
                        severity=SEV_CRITICAL,
                        process_name="syslog_auth",
                        event_type="correlation_bruteforce",
                        description=f"Multiple failed login attempts ({count}) detected within {window} seconds on {event.hostname}.",
                        event=event,
                        correlation_facts={
                            "correlation.reason": "failed_auth_threshold",
                            "correlation.count": count,
                            "correlation.threshold": threshold,
                            "correlation.window_seconds": window,
                        },
                        mitre_tactic_id="TA0006",
                        mitre_tactic_name="Credential Access",
                        mitre_technique_id="T1110",
                        mitre_technique_name="Brute Force",
                    )
                    if alert is not None:
                        created.append(alert)
                    if commit_callbacks is not None:
                        async def _cleanup_bf(k=key):
                            try:
                                await self.redis.delete(k)
                            except Exception:
                                pass
                        commit_callbacks.append(_cleanup_bf)
                    else:
                        await self.redis.delete(key)
        return created

    async def _process_lineage_alert(
        self, event: EventSchema, db: AsyncSession, *,
        rollback_callbacks: Optional[List[Any]] = None,
    ) -> List[Alert]:
        """
        Track parent-child process relationships over time.
        If parent was previously flagged as suspicious, escalate child.
        Uses Redis to store recent suspicious parent PIDs.
        """
        created: List[Alert] = []
        if event.event_type != "PROCESS_CREATED":
            return created
        if not event.parent_process_name:
            return created

        # Check if parent was recently flagged as malicious
        parent_key = f"corr:mal-parent:{event.agent_id}:{event.parent_pid or 'unknown'}"
        was_suspicious = await self.redis.get(parent_key)
        if was_suspicious:
            parent_context = {}
            try:
                parsed_parent = json.loads(was_suspicious)
                if isinstance(parsed_parent, dict):
                    parent_context = parsed_parent
            except (TypeError, ValueError):
                # Valore legacy "1": il padre era segnalato, senza metadati MITRE.
                parent_context = {}
            alert = await self._generate_alert(
                db,
                agent_id=event.agent_id,
                severity=SEV_HIGH,
                process_name=event.process_name or "unknown",
                event_type="correlation_lineage",
                description=f"Child process '{event.process_name}' (PID {event.pid}) spawned by previously flagged parent '{event.parent_process_name}' (PID {event.parent_pid}). Possible ongoing compromise.",
                event=event,
                correlation_facts={
                    "correlation.reason": "previously_flagged_parent",
                    "correlation.parent_process_name": event.parent_process_name,
                    "correlation.parent_pid": event.parent_pid,
                    "correlation.parent_flagged_event_type": parent_context.get("event_type"),
                    "correlation.parent_flagged_technique_id": parent_context.get("technique_id"),
                },
                mitre_tactic_id=parent_context.get("tactic_id"),
                mitre_tactic_name=parent_context.get("tactic_name"),
                mitre_technique_id=parent_context.get("technique_id"),
                mitre_technique_name=parent_context.get("technique_name"),
            )
            if alert is not None:
                created.append(alert)

        # Check for suspicious parent-child combinations (stem matching,
        # non substring: "mywordviewer" non deve matchare "word").
        def _stem(n: str) -> str:
            b = (n or "").lower().strip().replace("\\", "/").rsplit("/", 1)[-1]
            for ext in (".exe", ".com", ".dll"):
                if b.endswith(ext):
                    b = b[: -len(ext)]
                    break
            return b

        parent = _stem(event.parent_process_name)
        child = _stem(event.process_name)

        # Audit: stesse coppie della regola statica S002 (prima divergevano:
        # winword->wscript veniva perso in correlazione). Derivate da
        # SUSPICIOUS_PARENT_CHILD invece di liste parallele.
        matched_rule = None
        for candidate in SUSPICIOUS_PARENT_CHILD:
            if len(candidate) < 3:
                continue
            parents, children = candidate[0], candidate[1]
            if parent in {_stem(p) for p in parents} and child in {_stem(c) for c in children}:
                matched_rule = candidate
                break

        if matched_rule is not None:
            # Cooldown: stesso (agent,parent,child) una volta ogni finestra,
            # altrimenti ogni evento del figlio rifà l'alert (FP storm).
            cool = f"corr:lineage-sent:{event.agent_id}:{parent}:{child}"
            if await self.redis.get(cool):
                return created
            await set_with_expiry(self.redis, cool, "1", settings.CORR_LINEAGE_COOLDOWN_S)
            if rollback_callbacks is not None:
                async def _release_cool(k=cool):
                    try:
                        await self.redis.delete(k)
                    except Exception:
                        pass
                rollback_callbacks.append(_release_cool)
            # Stessa severità e stesso mapping MITRE della coppia canonica in
            # rule_definitions.SUSPICIOUS_PARENT_CHILD (non un CRITICAL fisso).
            pair_severity = matched_rule[2] or SEV_CRITICAL
            tactic_id = matched_rule[4] if len(matched_rule) > 4 else None
            tactic_name = matched_rule[5] if len(matched_rule) > 5 else None
            technique_name = matched_rule[6] if len(matched_rule) > 6 else None
            technique_id = matched_rule[7] if len(matched_rule) > 7 else None
            alert = await self._generate_alert(
                db,
                agent_id=event.agent_id,
                severity=pair_severity,
                process_name=event.process_name or "unknown",
                event_type="correlation_lineage",
                description=f"Suspicious child process '{event.process_name}' spawned by '{event.parent_process_name}' — possible macro/document exploit.",
                event=event,
                correlation_facts={
                    "correlation.reason": "suspicious_parent_child",
                    "correlation.parent_process_name": event.parent_process_name,
                    "correlation.child_process_name": event.process_name,
                    "correlation.parent_pid": event.parent_pid,
                },
                mitre_tactic_id=tactic_id,
                mitre_tactic_name=tactic_name,
                mitre_technique_id=technique_id,
                mitre_technique_name=technique_name,
            )
            if alert is not None:
                created.append(alert)
            # Mark parent as malicious for future child tracking, keeping the
            # technique metadata for later child alerts.
            parent_key = f"corr:mal-parent:{event.agent_id}:{event.parent_pid or 'unknown'}"
            previous_parent = None
            previous_ttl = None
            if rollback_callbacks is not None:
                try:
                    previous_parent = await self.redis.get(parent_key)
                    if previous_parent is not None:
                        previous_ttl = await self.redis.ttl(parent_key)
                except Exception:
                    previous_parent = None
            parent_meta = {
                "event_type": event.event_type,
                "tactic_id": tactic_id,
                "tactic_name": tactic_name,
                "technique_id": technique_id,
                "technique_name": technique_name,
            }
            await set_with_expiry(
                self.redis, parent_key, json.dumps(parent_meta),
                settings.CORR_LINEAGE_PARENT_TTL_S,
            )
            if rollback_callbacks is not None:
                async def _restore_parent(k=parent_key, prev=previous_parent, ttl=previous_ttl):
                    try:
                        if prev is None:
                            await self.redis.delete(k)
                        else:
                            await set_with_expiry(
                                self.redis, k, prev,
                                max(1, int(ttl or settings.CORR_LINEAGE_PARENT_TTL_S)),
                            )
                    except Exception:
                        pass
                rollback_callbacks.append(_restore_parent)
        return created

    async def _beacon_detection(
        self, event: EventSchema, db: AsyncSession, *,
        commit_callbacks: Optional[List[Any]] = None,
    ) -> List[Alert]:
        """
        Detect C2 beaconing by tracking processes that connect to the same
        remote IP at regular time intervals.
        Uses Redis sorted set to track connection timestamps per (agent, pid, remote_ip).
        """
        created: List[Alert] = []
        if not event.network_connections:
            return created

        now = datetime.now(timezone.utc).timestamp()

        for conn in event.network_connections:
            remote = conn.get("remote", "")
            state = conn.get("state", "")
            if ":" not in remote or state != "ESTABLISHED":
                continue

            host, port = remote.rsplit(":", 1)

            # Skip private IPs
            if _is_private_ip(host):
                continue

            beacon_key = f"corr:beacon:{event.agent_id}:{event.pid or 'unknown'}:{host}"
            try:
                min_samples = settings.CORR_BEACON_MIN_SAMPLES
                # Add timestamp to sorted set
                await self.redis.zadd(beacon_key, {json.dumps({"ts": now, "port": port}): now})
                # Keep only last 20 entries
                await self.redis.zremrangebyrank(beacon_key, 0, -21)
                # Expire key after window
                await self.redis.expire(beacon_key, settings.CORR_BEACON_WINDOW_S)

                # Check if we have enough data points for beacon analysis
                count = await self.redis.zcard(beacon_key)
                if count >= min_samples:
                    entries = await self.redis.zrange(beacon_key, 0, -1)
                    timestamps = sorted([json.loads(e)["ts"] for e in entries])

                    if len(timestamps) >= min_samples:
                        from app.services.incident_grouping import beacon_verdict
                        verdict = beacon_verdict(
                            timestamps, min_samples,
                            settings.CORR_BEACON_MAX_VARIANCE)

                        if verdict["beacon"]:
                            ports_used = list(set([json.loads(e).get("port", "") for e in entries]))
                            port_str = ",".join(ports_used[:5])

                            alert = await self._generate_alert(
                                db,
                                agent_id=event.agent_id,
                                severity=SEV_HIGH,
                                process_name=event.process_name or "unknown",
                                event_type="correlation_beacon",
                                description=f"Potential C2 beacon detected: process '{event.process_name}' (PID {event.pid}) "
                                            f"connecting to {host}:{port_str} every {verdict['avg_interval']:.1f}s "
                                            f"(variance={verdict['variance']:.2f}, {count} samples).",
                                event=event,
                                correlation_facts={
                                    "correlation.reason": "periodic_connections",
                                    "correlation.remote_host": host,
                                    "correlation.remote_ports": port_str,
                                    "correlation.samples": count,
                                    "correlation.avg_interval_s": verdict.get("avg_interval"),
                                    "correlation.variance": verdict.get("variance"),
                                    "correlation.window_seconds": settings.CORR_BEACON_WINDOW_S,
                                },
                                mitre_tactic_id="TA0011",
                                mitre_tactic_name="Command and Control",
                                mitre_technique_id="T1071",
                                mitre_technique_name="Application Layer Protocol",
                            )
                            if alert is not None:
                                created.append(alert)
                            # Reset counter after commit; on rollback samples stay
                            # so the producer's retry can produce the alert.
                            if commit_callbacks is not None:
                                async def _reset_beacon(k=beacon_key):
                                    try:
                                        await self.redis.delete(k)
                                    except Exception:
                                        pass
                                commit_callbacks.append(_reset_beacon)
                            else:
                                await self.redis.delete(beacon_key)
            except Exception as e:
                logger.warning(f"Beacon detection error: {e}")
        return created

    async def _generate_alert(self, db: AsyncSession, agent_id: str, severity: str,
                               process_name: str, event_type: str, description: str,
                               *, event: EventSchema | None = None,
                               correlation_facts: dict | None = None,
                               mitre_tactic_id: str | None = None,
                               mitre_tactic_name: str | None = None,
                               mitre_technique_id: str | None = None,
                               mitre_technique_name: str | None = None) -> Alert | None:
        try:
            agent_id_uuid = uuid.UUID(agent_id)
        except ValueError:
            agent_id_uuid = uuid.uuid5(uuid.NAMESPACE_DNS, agent_id)
        facts = dict(correlation_facts) if isinstance(correlation_facts, dict) else {}
        detector = event_type.removeprefix("correlation_") if event_type.startswith("correlation_") else event_type
        event_time = getattr(event, "timestamp", None) if event is not None else None
        if isinstance(event_time, datetime):
            event_time = event_time.isoformat()
        evidence = {
            "source": "correlation-engine",
            "detector": "correlation",
            "engine": "endpoint-correlation",
            "detector_kind": detector,
            "rule_id": event_type,
            "event_id": getattr(event, "event_id", None) if event is not None else None,
            "event_time": event_time,
            "event_type": event.event_type if event is not None else None,
            "hostname": getattr(event, "hostname", None) if event is not None else None,
            "agent_id": agent_id,
            "user": getattr(event, "user", None) if event is not None else None,
            "pid": getattr(event, "pid", None) if event is not None else None,
            "parent_pid": getattr(event, "parent_pid", None) if event is not None else None,
            "parent_process_name": (getattr(event, "parent_process_name", None)
                                    if event is not None else None),
            "quality": getattr(event, "quality", None) if event is not None else None,
            "provenance": "correlation-engine",
            "event_provenance": (getattr(event, "provenance", None)
                                 if event is not None else None),
            "confidence": "medium",
            "mitre_techniques": [mitre_technique_id] if mitre_technique_id else [],
            **facts,
        }
        try:
            from app.services.alert_explanation import build_correlation_engine_explanation
            evidence["explanation"] = build_correlation_engine_explanation(
                event, detector=detector, event_type=event_type,
                severity=severity, description=description,
                correlation_facts=facts,
            )
        except Exception:
            logger.exception("Failed to build correlation alert explanation")
        alert = Alert(
            agent_id=agent_id_uuid,
            severity=severity,
            pid=getattr(event, "pid", None) if event is not None else None,
            parent_pid=getattr(event, "parent_pid", None) if event is not None else None,
            parent_process_name=(getattr(event, "parent_process_name", None)
                                 if event is not None else None),
            process_path=(getattr(event, "process_path", None)
                          if event is not None else None),
            process_name=process_name,
            event_type=event_type,
            description=description,
            evidence=evidence,
            mitre_tactic_id=mitre_tactic_id,
            mitre_tactic_name=mitre_tactic_name,
            mitre_technique_id=mitre_technique_id,
            mitre_technique_name=mitre_technique_name,
        )
        db.add(alert)
        await db.flush()
        logger.warning(f"CORRELATION ALERT: {description}")
        return alert

correlation_engine = CorrelationEngine()
