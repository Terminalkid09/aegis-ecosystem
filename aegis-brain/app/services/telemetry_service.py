from app.core.severity import SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL
import ipaddress
import json
from typing import List, Dict, Any
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError
from datetime import datetime, timezone
from app.database.models import Telemetry, Alert, Agent, CustomRule, FlowRecord
from app.core.logging import get_logger
from app.api.schemas.common import EventSchema
from app.rules.rule_definitions import ALL_RULES, stamp_result, is_canary_rule
import redis.asyncio as redis
from app.core.config import settings
from app.services.anomaly_engine import anomaly_engine
from app.services.detection_profile import (
    CONTEXT_RULE_IDS,
    DEV_PROFILE,
    adjust_severity,
    is_dev,
    profile_from_agent,
)

logger = get_logger(__name__)


def _epoch(value: Any) -> float | None:
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    try:
        return value.timestamp()
    except (OverflowError, OSError, ValueError):
        return None


async def _audit_profile_transition(
    db: Any,
    agent_id: Any,
    before: str,
    after: str,
    *,
    user_id: int | None = None,
    username: str = "telemetry",
    ip_address: str | None = None,
    reason: str | None = None,
    source: str = "telemetry",
) -> None:
    if before == after:
        return
    details: Dict[str, Any] = {"from": before, "to": after, "source": source}
    if reason:
        details["reason"] = str(reason)[:500]
    try:
        from app.core.audit import log_audit
        await log_audit(
            db,
            action="detection_profile_changed",
            resource="agent",
            resource_id=str(agent_id),
            details=details,
            user_id=user_id,
            username=username,
            ip_address=ip_address,
        )
    except Exception:
        logger.warning("Detection profile audit failed for agent %s", agent_id)


def _anomaly_context(agent: Any, data: Dict[str, Any], source: str) -> Dict[str, Any]:
    caps = data.get("capabilities") if isinstance(data.get("capabilities"), dict) else None
    try:
        stored_caps = getattr(agent, "capabilities", None) if agent is not None else None
    except Exception:
        stored_caps = None
    caps_map = caps if caps is not None else (stored_caps if isinstance(stored_caps, dict) else {})
    context: Dict[str, Any] = {"source": source}
    role = caps_map.get("role") or caps_map.get("workstation_role")
    if not role and agent is not None:
        try:
            agent_type = str(getattr(agent, "agent_type", "") or "").strip().lower()
        except Exception:
            agent_type = ""
        if agent_type and agent_type not in ("unified", "agent"):
            role = agent_type
    if role:
        context["role"] = str(role)[:64]
    processes = data.get("processes")
    if isinstance(processes, list) and processes:
        try:
            best_name, best_score = None, 0.0
            for entry in processes[:100]:
                if not isinstance(entry, dict):
                    continue
                name = str(entry.get("name") or "").strip()
                if not name or int(entry.get("pid") or 0) == 0:
                    continue
                if name.lower() in {"system idle process", "idle", "memcompression", "registry", "secure system"}:
                    continue
                score = 0.0
                for key in ("cpu_percent", "cpu_usage", "cpu", "memory_percent", "ram_usage", "mem", "memory"):
                    val = entry.get(key)
                    if val is not None and not isinstance(val, bool):
                        try:
                            score = max(score, float(val))
                        except (TypeError, ValueError):
                            pass
                if score > best_score:
                    best_name, best_score = name, score
            if best_name:
                context["process"] = best_name
        except Exception:
            pass
    return context


async def _call_anomaly_analyze(agent_id: str, metrics: Dict[str, Any], *, timestamp: float | None, context: Dict[str, Any]):
    try:
        return await anomaly_engine.analyze(agent_id, metrics, timestamp=timestamp, context=context)
    except TypeError:
        # Unit tests replace the singleton with a two-argument fake.
        return await anomaly_engine.analyze(agent_id, metrics)


async def _call_anomaly_batch(agent_id: str, metrics_list: List[Dict[str, Any]], *, timestamps: List[float | None], context: Dict[str, Any]):
    try:
        return await anomaly_engine.analyze_batch(agent_id, metrics_list, timestamps=timestamps, context=context)
    except TypeError:
        return await anomaly_engine.analyze_batch(agent_id, metrics_list)

_LAB_ALLOW_CACHE: tuple[str, frozenset[str]] | None = None


def _lab_ignored(process_name: str | None) -> bool:
    """True se il profilo lab dichiara normale questo processo.

    Lista vuota = nessun effetto (default, produzione). Il nome resta nei log
    e nelle metriche: non si nasconde il traffico, si evita solo che il tooling
    del lab diventi un alert. La lettura e' cachata per non parsare la stringa
    a ogni evento.
    """
    global _LAB_ALLOW_CACHE
    raw = (getattr(settings, "LAB_PROCESS_ALLOWLIST", "") or "").strip()
    if not raw:
        return False
    if _LAB_ALLOW_CACHE is None or _LAB_ALLOW_CACHE[0] != raw:
        _LAB_ALLOW_CACHE = (raw, frozenset(
            part.strip().lower() for part in raw.split(",") if part.strip()))
    return (process_name or "").strip().lower() in _LAB_ALLOW_CACHE[1]
redis_client = redis.from_url(settings.REDIS_URL, decode_responses=True)

# `last_seen` e' un heartbeat, non un contatore: scriverlo a ogni evento
# serializza tutte le POST dello stesso agente su un lock di riga (misurato:
# 40 richieste concorrenti ferme a ~44 rps anche con 8 worker). Il refresh
# periodico mantiene la UI corretta senza trasformare l'ingest in una coda.
_LAST_SEEN_REFRESH_SECONDS = 30.0


def _last_seen_needs_refresh(value: Any, now: datetime) -> bool:
    if value is None:
        return True
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    try:
        return (now - value).total_seconds() >= _LAST_SEEN_REFRESH_SECONDS
    except (TypeError, ValueError):
        return True


# Dedup alert: stessa (agent, regola, processo) una volta ogni ora.
# Senza, ogni batch di telemetria ricrea gli stessi alert (FP storm che
# seppellisce il SOC). Fail-open se Redis è giù.
ALERT_SUPPRESS_TTL = 3600
# Il resolve di un alert non crea muting: la stessa detection torna visibile
# secondo il normale cooldown anti-storm di 1h. Nessuna suppression generica
# derivata dalla chiusura di un singolo alert.


def _format_prevalence(prevalence: Any) -> str:
    """Prevalenza leggibile: mai repr di dict dentro la description dell'alert."""
    if not isinstance(prevalence, dict):
        return "unknown"
    parts = []
    if prevalence.get("process"):
        parts.append(f"process={prevalence['process']}")
    if prevalence.get("seen_count") is not None:
        parts.append(f"seen={prevalence['seen_count']}")
    if prevalence.get("hash"):
        parts.append(f"hash={str(prevalence['hash'])[:12]}")
    return ", ".join(parts) if parts else "unknown"


def _compose_static_alert_reason(best_res: Any, evidence: dict, event: Any, ctx: dict) -> str:
    """Motivo compatto e unico: la description della regola non viene ripetuta."""
    from app.services.detection_context import trusted_signed_label
    identity = evidence.get("identity") if isinstance(evidence, dict) else {}
    # Three-state trust: an absent signature is unknown, not a failed check.
    trusted = trusted_signed_label(event) if event is not None else "unknown"
    if trusted == "unknown" and isinstance(identity, dict):
        if identity.get("trust_state") == "trusted":
            trusted = "True"
        elif identity.get("trust_state") not in (None, "not_reported"):
            trusted = "False"
        elif identity.get("trusted") is True:
            trusted = "True"
    lineage = (
        f"{getattr(event, 'parent_process_name', None) or 'unknown'}"
        f"->{getattr(event, 'process_name', None) or 'unknown'}"
    )
    return " | ".join([
        f"Confidence={getattr(best_res, 'confidence', None) or 'medium'}",
        f"Rule={getattr(best_res, 'rule_id', None) or 'unknown'}",
        f"TrustedSigned={trusted}",
        f"Prevalence: {_format_prevalence(ctx.get('prevalence'))}",
        f"Lineage={lineage}",
    ])


def _dedupe_key(severity: Any, key: str) -> str:
    # DQ3: severity is part of the dedupe key so a LOW alert can never hide a
    # later CRITICAL alert for the same rule/process within the TTL window.
    from app.core.severity import normalize as normalize_severity
    return f"{normalize_severity(severity)}:{key}"


async def _suppressed(
    agent_id: Any, key: str, pending_keys: List[str] | None = None
) -> bool:
    cache_key = f"sup:alert:{agent_id}:{key}"
    try:
        if await redis_client.exists(cache_key):
            return True
        from app.core.redis_utils import set_with_expiry
        await set_with_expiry(redis_client, cache_key, "1", ALERT_SUPPRESS_TTL)
        if pending_keys is not None:
            pending_keys.append(cache_key)
        return False
    except Exception:
        return False


async def _commit_with_cleanup(
    db: AsyncSession,
    suppression_keys: List[str] | None = None,
    commit_callbacks: List[Any] | None = None,
    rollback_callbacks: List[Any] | None = None,
) -> None:
    """Commit alert state, then apply deferred Redis state changes.

    Cooldown keys and correlation state must not advance before the DB
    transaction commits: if the commit fails, the producer retry has to be
    able to create the alert again. On failure the pending suppression keys
    are removed and rollback callbacks restore the previous Redis state.
    """
    from app.rules.correlation_engine import run_callbacks
    try:
        await db.commit()
    except Exception:
        for key in suppression_keys or []:
            try:
                await redis_client.delete(key)
            except Exception:
                pass
        await run_callbacks(rollback_callbacks)
        raise
    await run_callbacks(commit_callbacks)


async def _skip_new_alert(agent_id: Any, alert: Alert) -> bool:
    """Lab allowlist + verified benign OS-process baseline; triage still sees all else."""
    if _lab_ignored(getattr(alert, "process_name", None)):
        return True
    from app.services.system_processes import should_suppress_alert
    if should_suppress_alert(alert):
        logger.debug("Verified benign system process alert suppressed: %s",
                     getattr(alert, "process_name", None))
        return True
    return False


async def _store_dedup_alert(
    db: AsyncSession, agent_id: Any, alert: Alert, dedup_key: str,
    created_alerts: List[Alert], commit_callbacks: List[Any] | None = None,
    *, timestamp: Any = None, occurrence: Dict[str, Any] | None = None,
    suppression_keys: List[str] | None = None,
) -> Alert | None:
    """Aggrega su alert esistente nella finestra oppure accoda un nuovo alert."""
    if await _skip_new_alert(agent_id, alert):
        return None
    from app.services.alert_dedup import aggregate_alert, build_occurrence
    ts = _sample_timestamp(timestamp)
    occ = occurrence or build_occurrence(alert, timestamp=ts)
    existing, aggregated = await aggregate_alert(
        db, agent_id, alert, dedup_key, occurrence=occ, timestamp=ts,
    )
    if aggregated:
        if commit_callbacks is not None:
            existing_id = getattr(existing, "id", None)

            async def _correlate_aggregated() -> None:
                try:
                    from app.services.incident_correlation import correlate_alert_incidents
                    target = existing
                    if existing_id is not None and hasattr(db, "get"):
                        target = (await db.get(Alert, existing_id)) or existing
                    await correlate_alert_incidents(db, [target])
                except Exception:
                    logger.debug("Auto-correlation after aggregation failed", exc_info=True)

            commit_callbacks.append(_correlate_aggregated)
        logger.debug("Alert aggregated (seen_count=%s) key=%s",
                     getattr(existing, "seen_count", None), dedup_key)
        return existing
    db.add(alert)
    # Compatibilita' operativa: il cooldown Redis resta un segnale di
    # osservabilita' pulito su rollback, ma la deduplica vera e' su DB
    # (seen_count/first_seen/last_seen) e non dipende da questo check.
    if suppression_keys is not None:
        try:
            await _suppressed(
                agent_id, _dedupe_key(alert.severity, dedup_key), suppression_keys,
            )
        except Exception:
            pass
    created_alerts.append(alert)
    return alert


async def _finalize_created_alerts(db: AsyncSession, created_alerts: List[Alert]) -> None:
    """Effetti collaterali post-commit degli alert: playbook, Telegram, bus UI.

    Best-effort come prima: un errore qui non deve mai invalidare l'ingest.
    """
    if not created_alerts:
        return
    try:
        from app.services.incident_correlation import correlate_alert_incidents
        await db.flush()  # PK disponibili prima di correlare
        await correlate_alert_incidents(db, created_alerts)
    except Exception:
        logger.exception("Automatic incident correlation failed")
    try:
        from app.services.playbook_engine import check_and_execute_playbooks
        await db.flush()  # PK disponibili per l'idempotency key
        for alert in created_alerts:
            evidence = getattr(alert, "evidence", None)
            if isinstance(evidence, dict) and evidence.get("detection_profile") == DEV_PROFILE:
                # Dev profile keeps the alert and telemetry, but never authorizes
                # automatic remediation/playbooks from it.
                logger.warning(
                    "Playbook/remediation skipped by dev profile for alert %s (%s)",
                    getattr(alert, "id", None), getattr(alert, "event_type", None),
                )
                continue
            await check_and_execute_playbooks(db, alert)
    except Exception:
        logger.exception("SOAR playbook execution failed")
    try:
        from app.services.telegram_notifier import notify_alert
        await db.flush()  # campi server (timestamp) popolati prima del formato
        for alert in created_alerts:
            await notify_alert(db, alert)
    except Exception:
        logger.exception("telegram notification failed")
    try:
        from app.services.alert_bus import publish_alert
        for alert in created_alerts:
            publish_alert(alert)
    except Exception:
        logger.exception("alert bus publish failed")


# Bound anti DB-bloat sulle strutture annidate (audit): lo schema limita i
# conteggi, qui si limita la dimensione serializzata.
_TELEMETRY_LIST_FIELDS = ("processes", "users", "network_flows")
_TELEMETRY_LIST_MAX_ITEMS = 500
_TELEMETRY_JSON_MAX_BYTES = 65536
_CAPABILITIES_MAX_BYTES = 8192
# Anomalie host strutturate (dict con evidence): l'agente nuovo manda
# oggetti, quindi servono bound propri — la lista finisce in Alert.evidence.
_ANOMALY_MAX_ITEMS = 50
_ANOMALY_MAX_BYTES = 4096


def _bound_telemetry_data(data: Dict[str, Any]) -> Dict[str, Any]:
    """Tronca liste giganti e capabilities enormi (difesa anti DB-bloat)."""
    import json as _json
    data = dict(data)
    for field in _TELEMETRY_LIST_FIELDS:
        val = data.get(field)
        if isinstance(val, list) and len(val) > _TELEMETRY_LIST_MAX_ITEMS:
            data[field] = val[:_TELEMETRY_LIST_MAX_ITEMS]
    for field in _TELEMETRY_LIST_FIELDS + ("capabilities", "details"):
        val = data.get(field)
        if isinstance(val, (dict, list)):
            try:
                raw = _json.dumps(val, default=str)
            except Exception:
                data[field] = None
                continue
            limit = _CAPABILITIES_MAX_BYTES if field in ("capabilities", "details") \
                else _TELEMETRY_JSON_MAX_BYTES
            if len(raw.encode("utf-8")) > limit:
                data[field] = {"truncated": True, "note": f"oversize>{limit}B"}
    return data


def _sample_timestamp(value: Any) -> Any:
    """Timestamp del campione, se l'evento lo porta con sé.

    Una riga Telemetry deve descrivere QUANDO il campione è stato preso, non
    quando è arrivato. Senza questo, un evento ri-giocato dall'outbox sembra
    telemetria fresca e il grafico mostra sempre lo stesso punto.
    """
    from datetime import datetime, timezone

    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    return None


_FAST_METRIC_EVENT_TYPES = frozenset({"SYSTEM_METRICS", "METRICS_REPORT"})
_FAST_PATH_UNSAFE_FIELDS = (
    "processes", "users", "network_flows", "network_connections",
    "networkConnections", "behavioral_tags", "behavioralTags", "anomalies",
    "loaded_modules",
)


def is_fast_metrics_event(data: Dict[str, Any]) -> bool:
    """True per un campione metrico senza segnali che richiedono la pipeline
    completa (processi, regole custom, tag comportamentali, anomalie agente,
    flussi). Questi eventi in batch hanno gli stessi effetti di
    process_telemetry ma possono essere inseriti con un solo commit e una
    pipeline Redis per la dedup/anomalia."""
    if data.get("event_type") not in _FAST_METRIC_EVENT_TYPES:
        return False
    for field in _FAST_PATH_UNSAFE_FIELDS:
        if data.get(field):
            return False
    return True


async def process_system_metrics_batch(
    db: AsyncSession, agent_id: Any, events: List[Dict[str, Any]], agent: Any = None
) -> int:
    """Percorso veloce per batch omogenei di campioni metrici.

    Stessi effetti di N chiamate a `process_telemetry` (righe Telemetry,
    aggiornamento agente, anomaly engine con alert), ma:
    - una sola INSERT multi-riga invece di N flush + N commit;
    - anomaly engine con pipeline Redis per batch invece di 6 round-trip/evento.
    """
    if not events:
        return 0
    rows: List[Dict[str, Any]] = []
    anomaly_inputs: List[Dict[str, float]] = []
    bounded: List[Dict[str, Any]] = []
    anomaly_timestamps: List[float | None] = []
    for raw in events:
        data = _bound_telemetry_data(raw)
        bounded.append(data)
        if data.get("cpu_usage") is not None or data.get("ram_usage") is not None:
            fields = dict(
                device_id=agent_id,
                cpu_usage=data.get("cpu_usage"),
                ram_usage=data.get("ram_usage"),
                disk_free=data.get("disk_free"),
                disk_total=data.get("disk_total"),
                network_sent=data.get("network_sent"),
                network_received=data.get("network_received"),
                processes={"list": data.get("processes")}
                if isinstance(data.get("processes"), list) else data.get("processes"),
                ip_local=data.get("ip_local"),
                ip_public=data.get("ip_public"),
                geo_country=data.get("geo_country"),
                geo_city=data.get("geo_city"),
                users=data.get("users"),
                network_flows=data.get("network_flows"),
            )
            sample_ts = _sample_timestamp(data.get("timestamp"))
            if sample_ts is not None:
                fields["timestamp"] = sample_ts
            rows.append(fields)
        metrics: Dict[str, float] = {}
        if data.get("cpu_usage") is not None:
            metrics["cpu_usage"] = data.get("cpu_usage")
        if data.get("ram_usage") is not None:
            metrics["ram_usage"] = data.get("ram_usage")
        anomaly_inputs.append(metrics)
        anomaly_timestamps.append(_epoch(sample_ts))

    # Aggiornamento agente una volta per batch (stessi campi dell'evento).
    try:
        if agent is not None:
            now = datetime.now(timezone.utc)
            if _last_seen_needs_refresh(getattr(agent, "last_seen", None), now):
                agent.last_seen = now
            for data in bounded:
                if data.get("ip_address"):
                    agent.ip_address = data.get("ip_address")
                agent.hostname = data.get("hostname") or agent.hostname
                agent.os_type = data.get("os") or data.get("os_type") or agent.os_type
                if data.get("agent_version"):
                    agent.agent_version = str(data.get("agent_version"))[:50]
                if isinstance(data.get("capabilities"), (dict, list)):
                    from app.services.agent_activity import normalize_capabilities
                    caps = normalize_capabilities(data.get("capabilities"))
                    if caps is not None:
                        agent.capabilities = caps
    except Exception:
        logger.exception("Failed to update Agent record during telemetry batch")

    if rows:
        # INSERT multi-riga: un solo round-trip verso PostgreSQL.
        await db.execute(insert(Telemetry), rows)

    batch_profile = profile_from_agent(agent, bounded[0] if bounded else None)
    batch_context = _anomaly_context(agent, bounded[0] if bounded else {}, "telemetry_batch")
    anomaly_lists = await _call_anomaly_batch(
        str(agent_id), anomaly_inputs,
        timestamps=anomaly_timestamps, context=batch_context,
    )
    created_alerts: List[Alert] = []
    suppression_keys: List[str] = []
    commit_callbacks: List[Any] = []
    rollback_callbacks: List[Any] = []
    from app.services.anomaly_policy import (
        cap_capacity_severity,
        is_capacity_only,
        recent_corroborating_alerts,
        suspicious_event_signals,
    )
    batch_first = bounded[0] if bounded else {}
    batch_signals = suspicious_event_signals(batch_first)
    batch_recent = await recent_corroborating_alerts(
        db, agent_id, _sample_timestamp(batch_first.get("timestamp")),
    )
    batch_corroboration = list(dict.fromkeys(batch_signals + batch_recent))
    for anomalies in anomaly_lists:
        for anomaly in anomalies:
            capacity_only = is_capacity_only(anomaly)
            if capacity_only and not batch_corroboration:
                logger.debug(
                    "Capacity-only batch anomaly not alerted: metric=%s value=%s",
                    anomaly.get("metric"), anomaly.get("value"),
                )
                continue
            top_proc = "unknown"
            context = "host-wide resource spike (no per-process data): "
            # Un picco risorse senza processo attribuito non e' una detection
            # confermata: resta visibile come osservazione LOW confidence, non HIGH.
            alert_severity, profile_adjustment = adjust_severity(SEV_LOW, batch_profile, True)
            if capacity_only:
                alert_severity = cap_capacity_severity(alert_severity)
            evidence = {
                "source": "anomaly-engine",
                "metric": anomaly.get("metric"),
                "value": anomaly.get("value"),
                "z_score": anomaly.get("z_score"),
                "threshold": anomaly.get("threshold"),
                "process": top_proc,
                "confidence": "low",
                "corroborated": False,
                "context": "host-wide",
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
            if capacity_only and batch_corroboration:
                evidence["capacity_corroboration"] = batch_corroboration
            if is_dev(batch_profile):
                evidence["detection_profile"] = DEV_PROFILE
                evidence["profile_adjustment"] = profile_adjustment
            try:
                from app.services.alert_explanation import build_anomaly_explanation
                evidence["explanation"] = build_anomaly_explanation(
                    anomaly, severity=alert_severity, confidence="low",
                    corroborated=False, process=top_proc,
                    profile_adjustment=profile_adjustment if is_dev(batch_profile) else None,
                )
            except TypeError:
                evidence["explanation"] = build_anomaly_explanation(
                    anomaly, severity=alert_severity, confidence="low",
                    corroborated=False, process=top_proc,
                )
            except Exception:
                pass
            alert = Alert(
                agent_id=agent_id,
                severity=alert_severity,
                process_name=top_proc,
                event_type="statistical_anomaly",
                description=(
                    f"Suspicious {anomaly['metric'].replace('_', ' ').title()} spike "
                    f"(z-score={anomaly['z_score']:.1f}, threshold={anomaly.get('threshold', 3.0):.1f}) "
                    f"{context}"
                    f"current={anomaly['value']:.1f}% — "
                    f"host-wide statistical observation without per-process corroboration. "
                ),
                evidence=evidence,
            )
            from app.services.alert_dedup import dedup_key_for
            dedup_key = dedup_key_for(
                "anomaly", agent_id, top_proc, metric=anomaly.get("metric"),
            )
            await _store_dedup_alert(
                db, agent_id, alert, dedup_key, created_alerts,
                suppression_keys=suppression_keys,
            )

    await _commit_with_cleanup(
        db, suppression_keys, commit_callbacks, rollback_callbacks)
    latest = None
    for data in bounded:
        ts = _sample_timestamp(data.get("timestamp"))
        etype = data.get("event_type") or data.get("eventType")
        # Same timestamp: the last accepted sample wins, matching the Lua
        # compare-and-set used by single-event ingest.
        if ts is not None and etype and (latest is None or ts >= latest[0]):
            latest = (ts, etype)
    if latest is not None:
        from app.services.agent_activity import record_agent_last_event
        await record_agent_last_event(agent_id, latest[1], latest[0])
    if created_alerts:
        await _finalize_created_alerts(db, created_alerts)
    return len(events)


def _proc_str(entry: Any, *keys: str, default: str = "unknown") -> str:
    """Stringa sicura da entry processo di forma qualsiasi (audit: vecchi
    agent inviano {"name": {...}} annidato e il dict finiva in Alert
    causando 500 su intera telemetria). Mai eccezioni, mai dict."""
    value: Any = entry
    for _ in range(3):
        if isinstance(value, str):
            cleaned = value.strip()
            return cleaned[:255] if cleaned else default
        if isinstance(value, dict):
            for key in keys or ("name", "process_name", "comm", "path", "process_path"):
                candidate = value.get(key)
                if isinstance(candidate, str) and candidate.strip():
                    return candidate.strip()[:255]
            nested = value.get("name")
            value = nested if isinstance(nested, (dict, str)) else None
            continue
        return default
    return default


async def process_telemetry(
    db: AsyncSession, agent_id: Any, data: Dict[str, Any], agent: Any = None
):
    # I tag comportamentali sono gestiti anche per eventi senza
    # event_type=PROCESS_CREATED: l'import deve stare qui, non dentro quel ramo.
    from app.services.execution_trust import should_skip_behavioral_tag
    # Audit L1: solo gli alert creati DA QUESTO evento alimentano i playbook.
    # Prima si ripescavano i 5 alert più recenti dell'agente a ogni telemetria:
    # un alert non risolto ri-attivava il playbook ogni 60s (cooldown scaduto),
    # rieseguendo contenimento (kill/isolate) su un incidente già gestito.
    created_alerts: List[Alert] = []
    suppression_keys: List[str] = []
    commit_callbacks: List[Any] = []
    rollback_callbacks: List[Any] = []

    # 1. Store raw telemetry (bounded: vedi _bound_telemetry_data)
    data = _bound_telemetry_data(data)
    # Una riga Telemetry è un campione host. Heartbeat ed eventi di processo
    # non portano cpu/ram: salvarli come righe vuote riempiva la tabella
    # (2,28 M righe/giorno, 11 GB su un solo host) e faceva scadere la
    # finestra di /telemetry/recent a pochi secondi, perché quella query legge
    # le righe più recenti senza guardare il contenuto. Il consumatore Redis
    # applica già la stessa regola; qui mancava.
    sample = None
    if data.get("cpu_usage") is not None or data.get("ram_usage") is not None:
        fields = dict(
            device_id=agent_id,
            cpu_usage=data.get("cpu_usage"),
            ram_usage=data.get("ram_usage"),
            disk_free=data.get("disk_free"),
            disk_total=data.get("disk_total"),
            network_sent=data.get("network_sent"),
            network_received=data.get("network_received"),
            processes={"list": data.get("processes")} if isinstance(data.get("processes"), list) else data.get("processes"),
            ip_local=data.get("ip_local"),
            ip_public=data.get("ip_public"),
            geo_country=data.get("geo_country"),
            geo_city=data.get("geo_city"),
            users=data.get("users"),
            network_flows=data.get("network_flows"),
        )
        sample_ts = _sample_timestamp(data.get("timestamp"))
        if sample_ts is not None:
            fields["timestamp"] = sample_ts
        sample = Telemetry(**fields)
        db.add(sample)

    # 1.b Update or create Agent record so UI list and stats remain consistent.
    # L'endpoint ha già autenticato l'Agent nella stessa sessione: riusarlo
    # evita una SELECT per ogni evento. Gli altri chiamanti restano invariati.
    try:
        if agent is None:
            result = await db.execute(select(Agent).where(Agent.agent_id == agent_id))
            agent = result.scalars().first()
        now = datetime.now(timezone.utc)
        if agent:
            # Solo il refresh periodico evita il lock di riga per ogni evento.
            if _last_seen_needs_refresh(agent.last_seen, now):
                agent.last_seen = now
            if data.get("ip_address"):
                agent.ip_address = data.get("ip_address")
            try:
                agent.hostname = data.get("hostname") or agent.hostname
                agent.os_type = data.get("os") or data.get("os_type") or agent.os_type
                if data.get("agent_version"):
                    agent.agent_version = str(data.get("agent_version"))[:50]
                if isinstance(data.get("capabilities"), (dict, list)):
                    from app.services.agent_activity import normalize_capabilities
                    caps = normalize_capabilities(data.get("capabilities"))
                    if caps is not None:
                        agent.capabilities = caps
                # Flush esplicito: inserisce la telemetria prima del commit e
                # mantiene il gruppo di commit PostgreSQL prevedibile. Deferirlo
                # al commit ha peggiorato il p50 da ~23 ms a ~96 ms sotto carico.
                await db.flush()
            except IntegrityError:
                await db.rollback()
                # constraint conflict — just update last_seen to keep agent alive
                result = await db.execute(select(Agent).where(Agent.agent_id == agent_id))
                agent = result.scalars().first()
                if agent:
                    if _last_seen_needs_refresh(agent.last_seen, now):
                        agent.last_seen = now
                    if data.get("ip_address"):
                        agent.ip_address = data.get("ip_address")
        else:
            agent = Agent(
                agent_id=agent_id,
                hostname=data.get("hostname") or None,
                ip_address=data.get("ip_address") or None,
                os_type=data.get("os") or data.get("os_type") or None,
                agent_type=data.get("agent_type") or "unified",
                last_seen=now
            )
            db.add(agent)
    except Exception:
        logger.exception("Failed to update/create Agent record during telemetry processing")

    # 2. Statistical Anomaly Detection
    metrics = {}
    if data.get("cpu_usage") is not None:
        metrics["cpu_usage"] = data.get("cpu_usage")
    if data.get("ram_usage") is not None:
        metrics["ram_usage"] = data.get("ram_usage")
    profile = profile_from_agent(agent, data)
    anomaly_context = _anomaly_context(agent, data, "telemetry_report")
    anomalies = await _call_anomaly_analyze(
        str(agent_id), metrics,
        timestamp=_epoch(_sample_timestamp(data.get("timestamp"))),
        context=anomaly_context,
    )

    from app.services.anomaly_policy import (
        cap_capacity_severity,
        is_capacity_only,
        recent_corroborating_alerts,
        suspicious_event_signals,
        top_process_for_anomaly,
    )
    processes = data.get("processes", [])
    event_ts = _sample_timestamp(data.get("timestamp"))
    event_signals = suspicious_event_signals(data)
    recent_signals = await recent_corroborating_alerts(db, agent_id, event_ts)
    corroboration = list(dict.fromkeys(event_signals + recent_signals))
    for anomaly in anomalies:
        capacity_only = is_capacity_only(anomaly)
        if capacity_only and not corroboration:
            # Capacita' sotto soglia assoluta senza indicatori sospetti:
            # la telemetria resta, l'alert non entra nella coda principale.
            logger.debug(
                "Capacity-only anomaly not alerted: metric=%s value=%s",
                anomaly.get("metric"), anomaly.get("value"),
            )
            continue
        top_proc = "unknown"
        context = "host-wide resource spike (no per-process data): "
        process_identity: Dict[str, Any] = {}
        corroborated = False
        try:
            top_proc, process_raw, process_identity, corroborated = (
                top_process_for_anomaly(anomaly, processes)
            )
            if corroborated:
                context = f"on process '{top_proc}': "
            elif process_identity:
                context = f"heaviest sampled process '{top_proc}', host-wide spike: "
        except Exception:
            pass
        # Senza un processo con carico misurato il picco e' solo statistico:
        # declassato a LOW e dichiarato non corroborato (niente HIGH fittizio).
        alert_severity = anomaly["severity"] if corroborated else SEV_LOW
        confidence = "medium" if corroborated else "low"
        conclusion = (
            "significantly above normal baseline."
            if corroborated
            else "host-wide statistical observation without per-process corroboration."
        )
        if capacity_only:
            alert_severity = cap_capacity_severity(alert_severity)
            conclusion += (
                " Capacity-only observation corroborated by suspicious host indicators;"
                " severity capped at MEDIUM."
            )
        alert_severity, profile_adjustment = adjust_severity(
            alert_severity, profile, context_sensitive=True,
        )
        if is_dev(profile):
            conclusion += " Dev profile active: context-sensitive severity reduced, detection retained."
        # Evidence: cosa ha fatto scattare la statistica (metrica, valore,
        # z-score, soglia). Serve al pannello di dettaglio E al fingerprint
        # del muting post-resolve: senza la metrica, risolvere un'anomalia
        # di CPU silenzierebbe per 7 giorni anche quelle di rete.
        evidence = {
            "source": "anomaly-engine",
            "metric": anomaly.get("metric"),
            "value": anomaly.get("value"),
            "z_score": anomaly.get("z_score"),
            "threshold": anomaly.get("threshold"),
            "process": top_proc,
            "confidence": confidence,
            "corroborated": corroborated,
            "context": "process-attributed" if corroborated else "host-wide",
            "quality": data.get("quality"),
            "baseline": anomaly.get("baseline"),
            "contributors": anomaly.get("contributors") or [],
            "inferences": anomaly.get("inferences") or [],
            "unknowns": anomaly.get("unknowns") or [],
            "sampling_status": anomaly.get("sampling_status"),
            "persistence": anomaly.get("persistence"),
            "absolute_threshold": anomaly.get("absolute_threshold"),
            "meets_absolute_threshold": anomaly.get("meets_absolute_threshold"),
            "capacity_only": capacity_only,
            "baseline_context": anomaly_context,
        }
        if process_identity:
            evidence["process_identity"] = process_identity
            evidence.setdefault("command_line", process_identity.get("command_line"))
            evidence.setdefault("user", process_identity.get("user"))
        if capacity_only and corroboration:
            evidence["capacity_corroboration"] = corroboration
        if is_dev(profile):
            evidence["detection_profile"] = DEV_PROFILE
            evidence["profile_adjustment"] = profile_adjustment
        try:
            from app.services.alert_explanation import build_anomaly_explanation
            evidence["explanation"] = build_anomaly_explanation(
                anomaly, severity=alert_severity, confidence=confidence,
                corroborated=corroborated, process=top_proc,
                quality=data.get("quality"),
                profile_adjustment=profile_adjustment if is_dev(profile) else None,
            )
        except TypeError:
            evidence["explanation"] = build_anomaly_explanation(
                anomaly, severity=alert_severity, confidence=confidence,
                corroborated=corroborated, process=top_proc,
                quality=data.get("quality"),
            )
        except Exception:
            pass
        alert = Alert(
            agent_id=agent_id,
            severity=alert_severity,
            pid=process_identity.get("pid"),
            parent_pid=process_identity.get("parent_pid"),
            parent_process_name=process_identity.get("parent_process_name"),
            process_path=process_identity.get("process_path"),
            process_name=top_proc,
            event_type="statistical_anomaly",
            description=(
                f"Suspicious {anomaly['metric'].replace('_', ' ').title()} spike "
                f"(z-score={anomaly['z_score']:.1f}, threshold={anomaly.get('threshold', 3.0):.1f}) "
                f"{context}"
                f"current={anomaly['value']:.1f}% — {conclusion} "
            ),
            evidence=evidence,
        )
        from app.services.alert_dedup import dedup_key_for
        dedup_key = dedup_key_for(
            "anomaly", agent_id, top_proc, metric=anomaly.get("metric"),
        )
        await _store_dedup_alert(
            db, agent_id, alert, dedup_key, created_alerts,
            commit_callbacks, timestamp=data.get("timestamp"),
            suppression_keys=suppression_keys,
        )

    # 3. Custom Rule Matching
    # Le custom rule operano solo sulla lista `processes`: senza lista non
    # possono matchare, quindi non serve una query per ogni evento.
    processes = data.get("processes", [])
    custom_rules = []
    if isinstance(processes, list) and processes:
        try:
            rules_result = await db.execute(
                select(CustomRule).where(CustomRule.is_active == True)
            )
            custom_rules = rules_result.scalars().all()
        except Exception:
            custom_rules = []

    if custom_rules:
        from app.rules.heuristic_engine import _match_event_field, custom_rule_matches
        base_event = dict(data)
        base_event.setdefault("event_type", data.get("event_type") or data.get("eventType") or "")
        candidates: List[Dict[str, Any]] = []
        if isinstance(processes, list):
            for proc in processes:
                if not isinstance(proc, dict):
                    continue
                merged = dict(base_event)
                merged.update({
                    "process_name": _proc_str(proc, "name", "process_name", default=""),
                    "process_path": _proc_str(proc, "path", "process_path", default=""),
                })
                for key in ("parent_process_name", "parentProcessName", "command_line",
                            "commandLine", "user", "username", "pid"):
                    if proc.get(key) not in (None, ""):
                        merged[key] = proc[key]
                candidates.append(merged)
        if data.get("process_name") or data.get("processName") or data.get("command_line") or data.get("commandLine"):
            candidates.insert(0, base_event)
        for rule in custom_rules:
            for candidate in candidates:
                if not custom_rule_matches(rule, candidate):
                    continue
                proc_name = _proc_str(candidate, "name", "process_name", default="") or str(
                    candidate.get("process_name") or candidate.get("processName") or "Unknown"
                )
                field = rule.target_field
                value = _match_event_field(candidate, field) or ""
                rule.trigger_count = (rule.trigger_count or 0) + 1
                rule.last_triggered = datetime.now(timezone.utc)
                evidence_custom = {
                    "source": "custom_rule",
                    "rule_id": rule.id,
                    "rule_name": rule.name,
                    "process_path": candidate.get("process_path"),
                    "parent_process_name": candidate.get("parent_process_name") or candidate.get("parentProcessName"),
                    "command_line": candidate.get("command_line") or candidate.get("commandLine"),
                    "user": candidate.get("user") or candidate.get("username"),
                    "hostname": candidate.get("hostname"),
                }
                if is_dev(profile):
                    severity, custom_adjustment = adjust_severity(
                        rule.severity.upper(), profile, context_sensitive=False,
                    )
                    evidence_custom["detection_profile"] = DEV_PROFILE
                    evidence_custom["profile_adjustment"] = custom_adjustment
                    evidence_custom["auto_remediation_blocked_by_profile"] = True
                    alert_severity = severity
                else:
                    alert_severity = rule.severity.upper()
                alert = Alert(
                    agent_id=agent_id,
                    severity=alert_severity,
                    pid=candidate.get("pid"),
                    parent_pid=candidate.get("parent_pid") or candidate.get("parentPid"),
                    parent_process_name=candidate.get("parent_process_name") or candidate.get("parentProcessName"),
                    process_name=proc_name or "Unknown",
                    process_path=candidate.get("process_path"),
                    event_type="custom_rule",
                    description=f"Rule '{rule.name}' matched: {field}='{value}' matched pattern /{rule.pattern}/",
                    mitre_tactic_id=rule.mitre_tactic_id or rule.mitre_tactic,
                    mitre_technique_id=rule.mitre_technique_id or rule.mitre_technique,
                    mitre_tactic_name=rule.mitre_tactic,
                    mitre_technique_name=rule.mitre_technique,
                    evidence=evidence_custom,
                )
                from app.services.alert_dedup import dedup_key_for
                dedup_key = dedup_key_for(
                    "rule", agent_id, proc_name, rule_id=f"custom:{rule.id}",
                    file_hash=evidence_custom.get("file_hash"),
                )
                await _store_dedup_alert(
                    db, agent_id, alert, dedup_key, created_alerts,
                    commit_callbacks, timestamp=data.get("timestamp"),
                    suppression_keys=suppression_keys,
                )
                logger.info(f"Custom rule '{rule.name}' triggered for agent {agent_id} on process '{proc_name}'")
                break  # one alert per rule per telemetry batch

    # 4. Static Heuristic Rule Matching (for PROCESS_CREATED events)
    event_type = data.get("event_type") or data.get("eventType") or ""
    if event_type == "CONNECTION_ESTABLISHED":
        # Eventi connessione dal sensore eBPF/ETW: solo beacon correlation
        # (niente statiche/custom: servono process_name+path). Fail-open.
        try:
            from app.rules.correlation_engine import correlation_engine as _ce
            conns = data.get("network_connections") or []
            if data.get("remote") and not conns:
                conns = [{"remote": data["remote"], "state": "ESTABLISHED"}]
            if conns:
                ping_fields = {
                    "agent_id": str(agent_id),
                    "timestamp": datetime.now(timezone.utc),
                    "event_type": "CONNECTION_ESTABLISHED",
                    "event_id": data.get("event_id") or data.get("eventId"),
                    "hostname": data.get("hostname"),
                    "pid": data.get("pid"),
                    "process_name": data.get("process_name") or data.get("comm") or "unknown",
                    "user": data.get("user"),
                    "provenance": data.get("provenance"),
                    "quality": data.get("quality"),
                    "network_connections": conns,
                }
                try:
                    ping = EventSchema(**{
                        key: value for key, value in ping_fields.items()
                        if value is not None
                    })
                    created_alerts.extend(await _ce.analyze(
                        ping, db, commit_callbacks=commit_callbacks,
                        rollback_callbacks=rollback_callbacks) or [])
                except Exception:
                    pass
        except Exception:
            pass
        await _commit_with_cleanup(
            db, suppression_keys, commit_callbacks, rollback_callbacks)
        from app.services.agent_activity import record_agent_last_event
        await record_agent_last_event(
            agent_id, data.get("event_type") or data.get("eventType"),
            _sample_timestamp(data.get("timestamp")),
        )
        if created_alerts:
            await _finalize_created_alerts(db, created_alerts)
        return
    if event_type == "PROCESS_CREATED":
        try:
            event = EventSchema(**data)
            triggered_rules = []
            from app.services.detection_context import fetch_context, is_signed_verified

            ctx = {}
            ctx_loaded = False

            from app.services.alert_policy import (
                TRUSTED_SUPPRESS_RULE_IDS,
                apply_rule_evidence_caps,
                should_skip_high_prevalence_context,
                should_skip_known_signed_app_path,
                should_skip_trusted_noisy_rule,
            )
            from app.services.execution_trust import (
                should_skip_agent_helper,
                should_skip_dev_host_activity,
                should_skip_dev_runtime,
            )
            trusted = is_signed_verified(event)

            for rule in ALL_RULES:
                try:
                    rule_result = rule(event)
                    if rule_result.triggered:
                        stamp_result(rule, rule_result)
                        if trusted and rule_result.rule_id in TRUSTED_SUPPRESS_RULE_IDS:
                            rule_result.confidence = "low"
                        if is_canary_rule(rule_result.rule_id):
                            logger.warning(
                                "CANARY %s v%s avrebbe allertato su %s (%s)",
                                rule_result.rule_id, rule_result.version,
                                event.process_name, rule_result.description[:160])
                        elif should_skip_known_signed_app_path(event, rule_result.rule_id):
                            logger.info(
                                "Known-app suppressed %s su %s (firmato)",
                                rule_result.rule_id, event.process_name)
                        elif should_skip_trusted_noisy_rule(
                            rule_result.rule_id, rule_result, event
                        ):
                            logger.info(
                                "Trusted-suppressed %s su %s (firmato)",
                                rule_result.rule_id, event.process_name)
                        elif should_skip_agent_helper(
                            rule_result.rule_id, event
                        ):
                            # L'agente lancia PowerShell per verificare la
                            # firma Authenticode: non e' un interprete sospetto.
                            logger.debug(
                                "Agent-helper suppressed %s su %s",
                                rule_result.rule_id, event.process_name)
                        elif should_skip_dev_host_activity(
                            rule_result.rule_id, event
                        ):
                            # IDE firmato che lancia una shell con un
                            # comando normale: evidenza log-only, non alert.
                            logger.debug(
                                "Dev-host suppressed %s su %s",
                                rule_result.rule_id, event.process_name)
                        elif should_skip_dev_runtime(
                            rule_result.rule_id, event
                        ):
                            # Runtime Node/workerd/esbuild dentro node_modules
                            # di un progetto locale: rumore di build dev.
                            logger.debug(
                                "Dev-runtime suppressed %s su %s",
                                rule_result.rule_id, event.process_name)
                        else:
                            from app.services.suppressions import is_suppressed
                            if await is_suppressed(
                                db, rule_result.rule_id, event,
                                severity=rule_result.severity,
                            ):
                                logger.info(
                                    "Scoped suppression applied %s su %s",
                                    rule_result.rule_id, event.process_name)
                            else:
                                # Prevalenza alta solo per regole di contesto
                                # su binari firmati: mai bypass senza firma o
                                # con marcatori di abuso.
                                if not ctx_loaded and rule_result.rule_id in {
                                    "AEGIS-S002", "AEGIS-S004", "AEGIS-S009",
                                    "AEGIS-S012", "AEGIS-S014",
                                }:
                                    try:
                                        ctx = await fetch_context(db, event)
                                    except Exception:
                                        ctx = {}
                                    ctx_loaded = True
                                if should_skip_high_prevalence_context(
                                    rule_result.rule_id, rule_result, event, ctx
                                ):
                                    logger.info(
                                        "High-prevalence context suppressed %s su %s (firmato)",
                                        rule_result.rule_id, event.process_name)
                                else:
                                    triggered_rules.append(rule_result)
                except Exception as e:
                    logger.error("Error in static rule '%s': %s", rule.__name__, str(e))

            if triggered_rules:
                # Il contesto (3 query su alerts) serve solo all'evidenza di un
                # alert: non paghiamo quel costo per ogni evento benigno.
                if not ctx_loaded:
                    try:
                        ctx = await fetch_context(db, event)
                    except Exception:
                        ctx = {}
                from app.services.alert_explanation import score_static_rules
                from app.services.detection_quality import (
                    apply_evidence_penalty,
                    assess_event_evidence,
                )
                path_only_caps = apply_rule_evidence_caps(triggered_rules)
                # Le regole a bassa confidenza (rumore noto: interpreti di script,
                # LOLBin, beacon) contano come LOW nel punteggio cumulativo:
                # N regole deboli non devono fabbricare un HIGH.
                total_score, overall_severity, best_res = score_static_rules(triggered_rules)
                evidence_assessment = assess_event_evidence(event)
                overall_severity, capped_confidence, quality_caps = apply_evidence_penalty(
                    overall_severity, best_res.confidence, evidence_assessment,
                )
                best_res.confidence = capped_confidence
                if path_only_caps or quality_caps:
                    evidence_caps = list(path_only_caps) + list(quality_caps)
                else:
                    evidence_caps = []
                static_profile = profile_from_agent(agent, data)
                context_sensitive = bool(triggered_rules) and all(
                    str(getattr(res, "rule_id", "")) in CONTEXT_RULE_IDS
                    for res in triggered_rules
                )
                overall_severity, static_adjustment = adjust_severity(
                    overall_severity, static_profile, context_sensitive=context_sensitive,
                )
                descriptions = " | ".join(res.description for res in triggered_rules)
                try:
                    from app.services.alert_explanation import build_static_explanation
                    from app.services.detection_context import build_evidence
                    evidence = build_evidence(event, triggered_rules, ctx)
                    if evidence_assessment.get("degraded"):
                        evidence["evidence_quality"] = evidence_assessment
                    if evidence_caps:
                        evidence["evidence_caps"] = evidence_caps
                    if is_dev(static_profile):
                        evidence["detection_profile"] = DEV_PROFILE
                        evidence["profile_adjustment"] = static_adjustment
                    evidence["explanation"] = build_static_explanation(
                        event, triggered_rules, ctx, overall_severity,
                        total_score, best_res,
                    )
                    reason = _compose_static_alert_reason(best_res, evidence, event, ctx)
                except Exception:
                    evidence = {}
                    reason = _compose_static_alert_reason(best_res, {}, event, ctx)

                description = (
                    f"{len(triggered_rules)} rules matched (score {total_score}): "
                    f"{descriptions} | {reason}"
                    if len(triggered_rules) > 1
                    else f"{best_res.description} | {reason}"
                )
                alert = Alert(
                    agent_id=agent_id,
                    severity=overall_severity,
                    pid=event.pid,
                    parent_pid=event.parent_pid,
                    parent_process_name=event.parent_process_name,
                    process_name=event.process_name or "unknown",
                    process_path=event.process_path,
                    event_type=event.event_type,
                    description=description,
                    mitre_tactic_id=best_res.mitre_tactic_id or best_res.mitre_tactic,
                    mitre_technique_id=best_res.mitre_technique_id,
                    mitre_tactic_name=best_res.mitre_tactic,
                    mitre_technique_name=best_res.mitre_technique,
                    evidence=evidence or None,
                )
                from app.services.alert_dedup import dedup_key_for
                identity = evidence.get("identity") if isinstance(evidence, dict) else None
                file_hash = (
                    getattr(event, "file_hash", None)
                    or (identity.get("file_hash") if isinstance(identity, dict) else None)
                )
                dedup_key = dedup_key_for(
                    "rule", agent_id, event.process_name,
                    rule_id=best_res.rule_id, file_hash=file_hash,
                )
                stored_alert = await _store_dedup_alert(
                    db, agent_id, alert, dedup_key, created_alerts,
                    commit_callbacks, timestamp=data.get("timestamp"),
                    suppression_keys=suppression_keys,
                )
                if stored_alert is not None:
                    logger.warning(f"THREAT DETECTED on {agent_id}: {alert.description} | evidence={evidence}")
        except Exception as e:
            logger.error("Failed to process static rules for event: %s", str(e))

    # 4.a Endpoint correlation engine also runs on the HTTP telemetry path
    # for process lineage and syslog brute force, not only on the Redis
    # consumer. Fail-open: a correlation error must not drop the report.
    if event_type in ("PROCESS_CREATED", "SYSLOG_NETWORK"):
        try:
            from app.rules.correlation_engine import correlation_engine as _ce
            corr_payload = dict(data)
            corr_payload["agent_id"] = corr_payload.get("agent_id") or str(agent_id)
            corr_payload["timestamp"] = (
                corr_payload.get("timestamp") or datetime.now(timezone.utc)
            )
            corr_payload["event_type"] = event_type
            from app.services.system_processes import should_suppress_alert
            corr_alerts = await _ce.analyze(
                EventSchema(**corr_payload), db,
                commit_callbacks=commit_callbacks,
                rollback_callbacks=rollback_callbacks,
            ) or []
            for corr_alert in corr_alerts:
                if should_suppress_alert(corr_alert):
                    logger.debug("Correlation alert suppressed for benign system process: %s",
                                 getattr(corr_alert, "process_name", None))
                    continue
                created_alerts.append(corr_alert)
        except Exception:
            logger.warning(
                "Correlation engine failed for %s on agent %s", event_type, agent_id,
                exc_info=True,
            )

    # 4.b Kernel module changes (S3). A /proc/modules diff is host-level: there
    # is no loader PID and no process collector to attribute it to. It still
    # goes through the rule catalogue (S022) so the alert, the catalog and the
    # UI cannot disagree about the severity or the MITRE mapping.
    if event_type == "KERNEL_MODULE_CHANGE":
        try:
            event = EventSchema(**{
                **data,
                "agent_id": data.get("agent_id") or str(agent_id),
                "timestamp": data.get("timestamp") or datetime.now(timezone.utc),
            })
            from app.rules.rule_definitions import rule_kernel_module_change
            result = rule_kernel_module_change(event)
            if result.triggered:
                stamp_result(rule_kernel_module_change, result)
                alert = Alert(
                    agent_id=agent_id,
                    severity=result.severity,
                    # No pid: /proc/modules does not expose the loader. The
                    # module name is the only honest subject.
                    pid=None,
                    process_name=(event.module_name or "kernel")[:255],
                    event_type="KERNEL_MODULE_CHANGE",
                    description=result.description,
                    mitre_tactic_id=result.mitre_tactic_id,
                    mitre_technique_id=result.mitre_technique_id,
                    mitre_tactic_name=result.mitre_tactic,
                    mitre_technique_name=result.mitre_technique,
                    evidence={
                        "source": "proc-modules",
                        "rule_id": result.rule_id,
                        "module_name": event.module_name,
                        "module_action": event.module_action,
                        "module_load_path": event.module_load_path or None,
                        "module_count": event.module_count,
                        "provenance": event.provenance,
                    },
                )
                key = f"kernel-module:{event.module_action}:{event.module_name}"
                from app.services.alert_dedup import dedup_key_for
                dedup_key = dedup_key_for(
                    "rule", agent_id, event.module_name or "kernel",
                    rule_id=result.rule_id,
                )
                stored = await _store_dedup_alert(
                    db, agent_id, alert, dedup_key, created_alerts,
                    commit_callbacks, timestamp=data.get("timestamp"),
                    suppression_keys=suppression_keys,
                )
                if stored is not None:
                    logger.warning("KERNEL_MODULE_CHANGE alert: %s", key)
        except Exception:
            logger.exception("Failed to process KERNEL_MODULE_CHANGE event")

    # 4.c NETWORK_FLOW (WS-R producer / WS-NF collector): metadata rows in
    # flow_records, never telemetry rows and never alerts by themselves.
    # Retention owns their lifetime (RETENTION_FLOWS_DAYS).
    if event_type == "NETWORK_FLOW":
        try:
            ts = _sample_timestamp(data.get("timestamp"))
            db.add(FlowRecord(
                agent_id=str(agent_id),
                exporter=data.get("flow_exporter"),
                flow_id=data.get("flow_id"),
                timestamp=ts or datetime.now(timezone.utc),
                src_ip=data.get("src_ip"), src_port=data.get("src_port"),
                dst_ip=data.get("dst_ip"), dst_port=data.get("dst_port"),
                flow_proto=data.get("flow_proto"), direction=data.get("direction"),
                flow_state=data.get("flow_state"),
                flow_bytes=data.get("flow_bytes"), flow_packets=data.get("flow_packets"),
                owner_process=data.get("owner_process"), dns_qname=data.get("dns_qname"),
                flow_sensor=data.get("flow_sensor"),
                flow_truncated=bool(data.get("flow_truncated")),
            ))
        except Exception:
            logger.exception("Failed to persist NETWORK_FLOW event")

    # 4.d UEBA e SentinelX automatico: la pipeline /telemetry/report non li
    # chiamava (solo il consumer Redis, e solo per PROCESS_CREATED). UEBA resta
    # statistica e senza remedation; SentinelX crea solo proposte draft.
    raw_event_type = data.get("event_type") or data.get("eventType") or ""
    if raw_event_type in ("NETWORK_FLOW", "PROCESS_CREATED", "AUTH_LOGON", "AUTH_SUCCESS", "LOGIN_SUCCESS"):
        try:
            from app.services.ueba import ueba_engine

            ts_ev = _sample_timestamp(data.get("timestamp")) or datetime.now(timezone.utc)
            event_ev = EventSchema(
                agent_id=str(agent_id),
                timestamp=ts_ev,
                event_type=raw_event_type,
                hostname=data.get("hostname"),
                user=data.get("user") or data.get("username"),
                session_id=data.get("session_id"),
                process_name=data.get("process_name") or data.get("owner_process"),
                src_ip=data.get("src_ip"),
                src_port=data.get("src_port"),
                dst_ip=data.get("dst_ip"),
                dst_port=data.get("dst_port"),
                dns_qname=data.get("dns_qname"),
                flow_proto=data.get("flow_proto"),
                flow_state=data.get("flow_state"),
                flow_bytes=data.get("flow_bytes"),
                flow_packets=data.get("flow_packets"),
                flow_truncated=data.get("flow_truncated"),
                quality=data.get("quality"),
                sampling=data.get("sampling"),
                drop_reason=data.get("drop_reason"),
                event_id=data.get("event_id") or data.get("eventId"),
            )
            from app.services.system_processes import is_protected_event
            ueba_items = [] if is_protected_event(event_ev) else await ueba_engine.analyze_event(
                event_ev, detection_profile=profile,
            )
            for item in ueba_items:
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
                    "process_path": event_ev.process_path,
                    "parent_process_name": event_ev.parent_process_name,
                    "command_line": event_ev.command_line,
                    "signature": event_ev.signature,
                    "os": event_ev.os,
                    "quality": item.get("quality") or event_ev.quality,
                    "confidence": "low" if (item.get("quality") or event_ev.quality) not in (None, "ok") else "medium",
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
                        item, event_quality=event_ev.quality,
                    )
                except Exception:
                    pass
                ueba_alert = Alert(
                    agent_id=agent_id,
                    severity=item.get("severity") or SEV_MEDIUM,
                    process_name=(item.get("process_name") or event_ev.process_name or "system")[:255],
                    process_path=event_ev.process_path,
                    parent_process_name=event_ev.parent_process_name,
                    event_type=f"ueba_{item.get('kind', 'signal')}"[:100],
                    description=str(item.get("description") or "UEBA signal")[:2000],
                    evidence=evidence_ueba,
                )
                if not await _skip_new_alert(agent_id, ueba_alert):
                    db.add(ueba_alert)
                    created_alerts.append(ueba_alert)
        except Exception:
            logger.warning("UEBA skipped for %s event on %s", raw_event_type, agent_id)

    if raw_event_type == "NETWORK_FLOW":
        try:
            from app.services.sentinelx import observe_flow

            created_alerts.extend(await observe_flow(
                db, agent_id, data, rollback_callbacks=rollback_callbacks,
            ) or [])
        except Exception:
            logger.exception("SentinelX flow evaluation failed for %s", agent_id)
        try:
            from app.services.flow_detections import evaluate_flow

            created_alerts.extend(await evaluate_flow(
                db, agent_id, data, rollback_callbacks=rollback_callbacks,
            ))
        except Exception:
            logger.exception("Flow Sigma/correlation evaluation failed for %s", agent_id)

    # 5. Tag comportamentali dell'endpoint e anomalie del sensore host
    def _looks_like_ip(value: str) -> bool:
        """IPv4/IPv6 riconoscibile: per gli anomaly-as-string decide se il
        payload dopo i ':' e' un endpoint (NON un nome processo — bug per cui
        l'IP finiva nel campo process_name del pannello alert)."""
        try:
            ipaddress.ip_address(value.strip().strip("[]"))
            return True
        except ValueError:
            return False

    BEHAVIORAL_TAG_MITRE = {
        "SUSPICIOUS_SVCHOST_PARENT":      (SEV_HIGH,     "Defense Evasion",      "T1055",  "Process Injection"),
        "OFFICE_SPAWNED_SHELL":           (SEV_CRITICAL, "Execution",            "T1566",  "Phishing / Macro Execution"),
        "SUSPICIOUS_POWERSHELL_ARGS":     (SEV_HIGH,     "Execution",            "T1059.001", "PowerShell"),
        "HIDDEN_OR_BYPASS_EXECUTION":     (SEV_HIGH,     "Defense Evasion",      "T1562",  "Impair Defenses"),
        "CREDENTIAL_DUMPING_TOOL_DETECTED": (SEV_CRITICAL,"Credential Access",  "T1003",  "OS Credential Dumping"),
        "POSSIBLE_CRYPTOMINER":           (SEV_HIGH,     "Impact",               "T1496",  "Resource Hijacking"),
        "SUSPICIOUS_LOLBIN_MEMORY":       (SEV_MEDIUM,   "Execution",            "T1218",  "System Binary Proxy Execution"),
        "HIGH_CONNECTION_COUNT_TO_IP":    (SEV_HIGH,     "Command and Control",  "T1071",  "Application Layer Protocol"),
    }

    behavioral_tags = data.get("behavioral_tags") or data.get("behavioralTags") or []
    # Bound anti DB-bloat: la lista arriva dall'agente e finisce in
    # Alert.evidence. Voci fuori formato o troppo grandi si scartano (con
    # log) invece di far fallire l'intera ingestione.
    _raw_anomalies = data.get("anomalies") or []
    if not isinstance(_raw_anomalies, list):
        _raw_anomalies = []
    agent_anomalies = []
    for _an in _raw_anomalies[:_ANOMALY_MAX_ITEMS]:
        if isinstance(_an, str):
            agent_anomalies.append(_an[:512])
        elif isinstance(_an, dict):
            try:
                if len(json.dumps(_an, default=str).encode("utf-8")) <= _ANOMALY_MAX_BYTES:
                    agent_anomalies.append(_an)
                else:
                    logger.warning("Anomalia scartata: evidence oltre %dB", _ANOMALY_MAX_BYTES)
            except Exception:
                logger.warning("Anomalia scartata: non serializzabile")
    if len(_raw_anomalies) > _ANOMALY_MAX_ITEMS:
        logger.warning("Anomalie troncate a %d (ricevute %d)",
                       _ANOMALY_MAX_ITEMS, len(_raw_anomalies))

    for tag in behavioral_tags:
        if should_skip_behavioral_tag(tag, data):
            logger.debug("Dev-host behavioral tag ignored: %s on %s",
                         tag, data.get('process_name'))
            continue
        mapping = BEHAVIORAL_TAG_MITRE.get(tag)
        severity, tactic, technique_id, technique_name = mapping if mapping else (SEV_MEDIUM, "Unknown", None, tag)
        severity, tag_adjustment = adjust_severity(severity, profile, context_sensitive=True)
        cmd_line = data.get("command_line") or data.get("commandLine") or ""
        tag_evidence = {
            "source": "endpoint-sensor",
            "tag": tag,
            "command_line": cmd_line,
            "pid": data.get("pid"),
            "parent_pid": data.get("parent_pid"),
            "parent_process_name": data.get("parent_process_name"),
            "process_path": data.get("process_path"),
            "user": data.get("user") or data.get("username"),
        }
        if is_dev(profile):
            tag_evidence["detection_profile"] = DEV_PROFILE
            tag_evidence["profile_adjustment"] = tag_adjustment
        alert = Alert(
                agent_id=agent_id,
                severity=severity,
                pid=data.get("pid"),
                parent_pid=data.get("parent_pid"),
                parent_process_name=data.get("parent_process_name"),
                process_name=data.get("process_name") or "unknown",
                process_path=data.get("process_path"),
                event_type="behavioral_detection",
                description=f"[Sensor Heuristic] {tag}: {data.get('process_name','?')} ← {data.get('parent_process_name','?')} | CLI: {cmd_line[:200]}",
                mitre_tactic_name=tactic,
                mitre_technique_id=technique_id,
                mitre_technique_name=technique_name,
                # Evidence strutturata: il triage legge i fatti (CLI completa,
                # lineage, path) senza doverli parsare dalla description.
                evidence=tag_evidence,
            )
        from app.services.alert_dedup import dedup_key_for
        dedup_key = dedup_key_for(
            "tag", agent_id, data.get("process_name") or "unknown", tag=tag,
        )
        stored = await _store_dedup_alert(
            db, agent_id, alert, dedup_key, created_alerts,
            commit_callbacks, timestamp=data.get("timestamp"),
            suppression_keys=suppression_keys,
        )
        if stored is not None:
            logger.warning("BEHAVIORAL_TAG alert: %s | agent=%s | tag=%s", data.get('process_name'), agent_id, tag)

    for anomaly in agent_anomalies:
        # Due formati: dict strutturato (agenti nuovi, con evidence: endpoint,
        # conteggio, processi possessori) oppure stringa (agenti vecchi).
        # BUG corretto: per le stringhe il processo era `split(":")[-1]` —
        # per HIGH_CONNECTION_COUNT_TO_IP metteva L'IP nel campo process_name.
        if isinstance(anomaly, dict):
            tag_key = str(anomaly.get("type") or "unknown").strip()
            ev = {"source": "host-sensor", **anomaly}
            proc = anomaly.get("process") or anomaly.get("process_name")
            ip = anomaly.get("ip")
            count = anomaly.get("connection_count")
            owners = anomaly.get("processes") or []
            if ip:
                detail = f"{tag_key}: {ip}" + (f" ({count} connections)" if count else "")
                if owners:
                    detail += " — " + ", ".join(
                        f"{o.get('name')}({o.get('connections')})" for o in owners[:3])
            else:
                detail = f"{tag_key}: {proc or anomaly.get('endpoint') or 'system'}"
            desc = f"[Host Sensor] {detail}"
        elif isinstance(anomaly, str):
            tag_key = anomaly.split(":")[0].strip()
            payload = anomaly.split(":", 1)[1].strip() if ":" in anomaly else ""
            ev = {"source": "host-sensor", "tag": tag_key, "detail": payload}
            proc = payload if payload and not _looks_like_ip(payload) else None
            ip = payload if _looks_like_ip(payload) else None
            if ip:
                detail = f"{tag_key}: {ip}"
            else:
                detail = f"{tag_key}: {proc or 'system'}"
            desc = f"[Host Sensor] {anomaly}"
        else:
            continue
        mapping = BEHAVIORAL_TAG_MITRE.get(tag_key)
        severity, tactic, technique_id, technique_name = mapping if mapping else (SEV_MEDIUM, "Unknown", None, tag_key)
        severity, host_anomaly_adjustment = adjust_severity(
            severity, profile, context_sensitive=True,
        )
        if is_dev(profile):
            ev["detection_profile"] = DEV_PROFILE
            ev["profile_adjustment"] = host_anomaly_adjustment
        alert = Alert(
            agent_id=agent_id,
            severity=severity,
            # process_name = il VERO processo se noto, mai l'IP; per le
            # anomalie di rete senza possessore resta "system" (snapshot
            # di sistema: non c'e' un evento processo da attribuire).
            process_name=proc or "system",
            event_type="behavioral_detection",
            description=desc,
            mitre_tactic_name=tactic,
            mitre_technique_id=technique_id,
            mitre_technique_name=technique_name,
            evidence=ev,
        )
        from app.services.alert_dedup import dedup_key_for
        dedup_key = dedup_key_for(
            "host", agent_id, proc or "system", tag=tag_key,
        )
        stored = await _store_dedup_alert(
            db, agent_id, alert, dedup_key, created_alerts,
            commit_callbacks, timestamp=data.get("timestamp"),
            suppression_keys=suppression_keys,
        )
        if stored is not None:
            logger.warning("HOST_ANOMALY alert: agent=%s | %s", agent_id, detail)

    # 6. Eventi file (FIM) e match YARA: stessi effetti della pipeline batch
    # (alert MITRE + evento OCSF in Log Search). Prima non erano gestiti QUI:
    # gli eventi reali degli agenti morivano silenziosi — solo il consumer
    # Redis li sapeva gestire — bug trovato con il test end-to-end live.
    if event_type in ("FILE_MODIFIED", "YARA_MATCH"):
        from app.services.file_event_service import handle_file_event

        try:
            created_alerts.extend(
                await handle_file_event(
                    db, EventSchema(**data), rollback_callbacks=rollback_callbacks,
                ) or []
            )
        except Exception:
            logger.exception("Gestione evento file (FIM/YARA) fallita")

    # WS-H: DECOY_ACCESS decided before alerts/notifications; scanner hits and
    # unknown canaries never create an Alert.
    decoy_auto_ids: List[int] = []
    if event_type == "DECOY_ACCESS":
        from app.services.honeytoken.service import handle_decoy_access_event

        try:
            agent_obj = agent if agent is not None else await db.get(Agent, agent_id)
            if agent_obj is None:
                logger.warning("DECOY_ACCESS received for unknown agent %s", agent_id)
            else:
                decoy_ctx = await handle_decoy_access_event(db, agent_obj, data)
                created_alerts.extend(decoy_ctx.get("alerts") or [])
                decoy_auto_ids = list(decoy_ctx.get("auto_incident_ids") or [])
        except Exception:
            logger.exception("Gestione evento honeytoken fallita")

    await _commit_with_cleanup(
        db, suppression_keys, commit_callbacks, rollback_callbacks)
    from app.services.agent_activity import record_agent_last_event
    await record_agent_last_event(
        agent_id, data.get("event_type") or data.get("eventType"),
        _sample_timestamp(data.get("timestamp")),
    )

    if created_alerts:
        await _finalize_created_alerts(db, created_alerts)

    # WS-H: auto-containment runs after the telemetry/alerts transaction is
    # committed; it calls the WS-N provider (which commits its own rules).
    if decoy_auto_ids:
        try:
            from app.services.honeytoken.service import finalize_auto_containment
            await finalize_auto_containment(db, decoy_auto_ids)
        except Exception:
            logger.exception("Honeytoken auto-containment failed")

    # Arricchimento (OSINT + AI) FUORI dal request path: qui siamo nel mezzo
    # di un POST /telemetry/report e ogni enrich fa HTTP esterne + LLM
    # (secondi/minuti) — sotto storm di eventi inchioderebbe l'ingestion.
    # Ci pensa il loop _auto_enrich_loop (main.py, ogni 15s) + il consumer
    # Redis (async). Niente sync qui: realtime prima di tutto.


async def send_command_to_agent(agent_id: Any, command: Dict[str, Any], *, delivery_id: str | None = None):
    """Accoda un comando FIFO e fallisce esplicitamente a coda piena.

    Restituire `queued=False` era insufficiente: diversi call-site
    consideravano l'assenza di eccezione come successo e rispondevano
    "accodato". `CommandQueueFull` obbliga ogni chiamante a scegliere tra 503
    ed esito `failed`, senza trasformare un rifiuto in un falso successo.

    La consegna e' at-least-once: il claim atomico sposta il comando in una
    processing list e l'agente invia un ack con `delivery_id`. Un crash tra
    esecuzione e ack puo' produrre un duplicato; non e' exactly-once.
    """
    from app.services.command_queue import CommandQueueFull, enqueue_command

    if delivery_id:
        result = await enqueue_command(redis_client, str(agent_id), command, delivery_id=delivery_id)
    else:
        result = await enqueue_command(redis_client, str(agent_id), command)
    if not result.get("queued"):
        logger.warning("Command queue full for %s: %s", agent_id, command.get("command"))
        raise CommandQueueFull(
            agent_id, command, result.get("depth", 0), result.get("limit", 0)
        )
    if delivery_id:
        result = {**result, "delivery_id": delivery_id}
    return result
