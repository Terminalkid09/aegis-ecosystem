"""Pipeline di ingestione SIEM: dal payload grezzo all'alert.

Sequenza (e perché in quest'ordine):
1. **parse** — un parser esplicito o auto-detection; il payload non
   riconosciuto viene contato, mai trasformato in un evento vuoto;
2. **dedup + store + commit** — i dati grezzi si salvano *prima* della
   detection: un bug nel motore non deve far perdere telemetria;
3. **detection** (Sigma + correlazione) e creazione alert in una seconda
   transazione, best-effort: un errore qui viene loggato e non annulla lo store,
   ma rilascia i claim Redis per consentire un replay che ricrei l'alert senza
   duplicare gli eventi gia' salvati;
4. **playbook SOAR** e **pubblicazione sul bus** (dopo il commit) sugli alert
   nuovi, riusando il motore esistente.

Gli alert generati da sorgenti esterne entrano nello stesso flusso degli
agenti: ogni sorgente ha un agente "logsource" sintetico, così UI, triage,
dedup, suppression e SOAR funzionano senza modifiche ai consumer.
"""
from __future__ import annotations
from app.core.severity import SEV_MEDIUM

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.logging import get_logger
from app.database.models import Agent, Alert
from app.ingest import default_registry
from app.ingest.base import UnifiedEvent
from app.rules.mitre import tactic_from_tags, technique_name
from app.rules.sigma import get_engine as get_sigma_engine
from app.services import siem_store
from app.services.correlation import CorrelationMatch, get_correlation_engine

logger = get_logger(__name__)

_SOURCE_AGENT_CACHE: Dict[str, uuid.UUID] = {}
LOGS_SOURCE_AGENT_TYPE = "logsource"


async def get_or_create_source_agent(db: AsyncSession, source_name: str,
                                     source_type: str) -> Agent:
    """Agente sintetico che rappresenta una sorgente di log.

    Perché non una tabella `detections` separata: gli alert delle sorgenti
    esterne devono avere lo stesso ciclo di vita (triage, incidenti, playbook,
    dashboard) di quelli degli agenti. Rappresentare la sorgente come agente
    evita di duplicare tutta quella macchina.
    """
    cached = _SOURCE_AGENT_CACHE.get(source_name)
    if cached is not None:
        # `first()` chiude il Result: va letto una volta sola, altrimenti il
        # secondo accesso solleva "This result object is closed" (bug reale,
        # coperto da tests/integration/test_siem_ingest.py).
        existing = await db.execute(select(Agent).where(Agent.agent_id == cached))
        agent = existing.scalars().first()
        if agent is not None:
            return agent

    os_type = f"{LOGS_SOURCE_AGENT_TYPE}:{source_type}"
    result = await db.execute(select(Agent).where(Agent.hostname == source_name,
                                                  Agent.os_type == os_type))
    agent = result.scalars().first()
    if agent is None:
        agent = Agent(
            hostname=source_name,
            os_type=os_type,
            agent_type=LOGS_SOURCE_AGENT_TYPE,
            agent_version="siem-ingest",
            is_demo=False,
            isolated=False,
            meta={"kind": LOGS_SOURCE_AGENT_TYPE, "source_type": source_type,
                  "note": "External log source: not a managed endpoint."},
        )
        db.add(agent)
        await db.flush()
    _SOURCE_AGENT_CACHE[source_name] = agent.agent_id
    return agent


def _severity_rank(severity: str) -> int:
    from app.core.severity import rank
    return rank(severity)


def _alert_from_sigma(event: UnifiedEvent, match: Any, agent_id: uuid.UUID) -> Alert:
    technique = match.mitre_techniques[0] if match.mitre_techniques else None
    tactic = tactic_from_tags(getattr(match, "tags", None))
    # A deception event keeps the same visible alert type whether it came from
    # a Sigma rule or the guaranteed Kraken fallback. Otherwise one event can
    # produce two alerts and the UI shows a duplicate.
    event_type = ("DECEPTION" if event.source_type == "kraken"
                  else str(event.extra.get("event_type") or event.source_type))
    from app.core.severity import level_to_severity
    severity = level_to_severity(match.level)
    evidence = {
        "detector": "sigma",
        "rule_id": match.rule_id,
        "rule_title": match.title,
        "rule_level": match.level,
        "confidence": "rule_match",
        "source": event.source,
        "source_type": event.source_type,
        "event_id": event.event_id,
        "event_time": event.time.isoformat() if event.time else None,
        "hostname": event.hostname,
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "user": event.user,
        "process_name": event.process_name,
        "message_excerpt": (event.message or "")[:500],
    }
    try:
        from app.services.alert_explanation import build_siem_explanation
        evidence["explanation"] = build_siem_explanation(
            evidence, severity=severity, confidence="medium",
        )
    except Exception:
        pass
    return Alert(
        agent_id=agent_id,
        severity=severity,
        pid=event.pid,
        parent_pid=event.parent_pid,
        parent_process_name=event.parent_process_name,
        process_name=(event.process_name or event.signature or event.source or "log-source")[:255],
        process_path=event.process_path or event.file_path,
        event_type=event_type[:100],
        description=f"[SIGMA {match.rule_id}] {match.title}"
                    + (f" — {event.message[:200]}" if event.message else ""),
        mitre_tactic_id=tactic[0] if tactic else None,
        mitre_tactic_name=tactic[1] if tactic else None,
        mitre_technique_id=technique,
        mitre_technique_name=technique_name(technique),
        evidence=evidence,
    )


def _alert_from_correlation(match: CorrelationMatch, agent_id: uuid.UUID) -> Alert:
    event = match.event
    technique = match.mitre[0] if match.mitre else None
    tactic = tactic_from_tags(match.tags)
    detail = f" ({match.group_label})" if match.group_label else ""
    source_event_ids = list(match.source_event_ids or [])
    if event and event.event_id and event.event_id not in source_event_ids:
        source_event_ids.append(event.event_id)
    evidence = {
        "detector": "correlation",
        "rule_id": match.rule_id,
        "rule_title": match.title,
        "rule_level": match.severity,
        "confidence": "correlation_match",
        "group_label": match.group_label,
        "observed": match.observed,
        "window_seconds": match.window_seconds,
        "source_event_ids": source_event_ids[:50],
        "source_event_ids_count": len(source_event_ids[:50]),
        "source": event.source if event else None,
        "source_type": event.source_type if event else None,
        "event_id": event.event_id if event else None,
        "event_time": event.time.isoformat() if event and event.time else None,
        "hostname": event.hostname if event else None,
        "src_ip": event.src_ip if event else None,
        "dst_ip": event.dst_ip if event else None,
        "user": event.user if event else None,
    }
    try:
        from app.services.alert_explanation import build_siem_explanation
        evidence["explanation"] = build_siem_explanation(
            evidence, severity=match.severity, confidence="medium",
        )
    except Exception:
        pass
    return Alert(
        agent_id=agent_id,
        severity=match.severity,
        pid=event.pid if event else None,
        process_name=(event.process_name if event and event.process_name
                      else (match.group_label or "log-source"))[:255],
        event_type="CORRELATION",
        description=f"[CORRELATION {match.rule_id}] {match.title}{detail} — "
                    f"{match.observed} eventi in {match.window_seconds}s",
        mitre_tactic_id=tactic[0] if tactic else None,
        mitre_tactic_name=tactic[1] if tactic else None,
        mitre_technique_id=technique,
        mitre_technique_name=technique_name(technique),
        evidence=evidence,
    )


def _alert_from_kraken(event: UnifiedEvent, agent_id: uuid.UUID) -> Alert:
    """Alert guaranteed for a deception event.

    Sigma may not have a rule for a new sensor yet. A Kraken attack must still
    be visible in the Aegis alert list and timeline: the source event is the
    detection here, not an optional rule match. No credential material is put
    in the description or evidence.
    """
    raw = event.extra.get("kraken") or {}
    src_ip = event.src_ip or event.ip or "unknown"
    sensor = raw.get("sensor") or event.source_type
    command = event.command_line or ""
    from app.core.severity import normalize as normalize_severity
    return Alert(
        agent_id=agent_id,
        severity=normalize_severity(event.severity, default=SEV_MEDIUM),
        pid=event.pid,
        process_name=(event.process_name or f"kraken:{sensor}")[:255],
        event_type="DECEPTION",
        description=(f"[KRAKEN {sensor}] Deception activity from {src_ip} "
                     f"({event.category or 'attack'}) — {command[:200]}")[:2000],
        evidence={
            "source": "kraken",
            "event_id": event.event_id,
            "session_id": raw.get("session_id"),
            "sensor": sensor,
            "context": raw.get("context"),
            "run_id": raw.get("run_id"),
            "scenario_id": raw.get("scenario_id"),
            "src_ip": event.src_ip,
            "dst_port": event.dst_port,
            "username": event.user,
            "command_line": event.command_line,
            "iocs": raw.get("iocs") or [],
            "sample_sha256": raw.get("sample_sha256"),
        },
    )


async def _detect_and_alert(db: AsyncSession, source_name: str, source_type: str,
                            events: Sequence[UnifiedEvent]) -> Dict[str, Any]:
    """Sigma + correlazione sugli eventi appena salvati. Best-effort."""
    sigma = get_sigma_engine()
    correlation = get_correlation_engine()

    sigma_matches: List[Tuple[UnifiedEvent, Any]] = []
    for event in events:
        for match in sigma.evaluate(event):
            sigma_matches.append((event, match))
    try:
        correlation_matches = await correlation.evaluate(events)
    except Exception as exc:
        logger.warning(f"Correlazione non valutata per {source_name}: {exc}")
        correlation_matches = []

    kraken_events = [e for e in events if e.source_type == "kraken"]
    if not sigma_matches and not correlation_matches and not kraken_events:
        return {"sigma": 0, "correlation": 0, "alerts": 0}

    agent = await get_or_create_source_agent(db, source_name, source_type)
    new_alerts: List[Alert] = []
    # Governed suppressions are evaluated before alert creation. A matching
    # row increments its own counter; the rule remains enabled and the
    # suppression expires on its mandatory TTL.
    from app.core.severity import level_to_severity
    from app.services.suppressions import is_suppressed
    for event, match in sigma_matches:
        if await is_suppressed(db, match.rule_id, event,
                               severity=level_to_severity(match.level)):
            continue
        new_alerts.append(_alert_from_sigma(event, match, agent.agent_id))
    for match in correlation_matches:
        if await is_suppressed(db, match.rule_id, match.event,
                               severity=match.severity):
            continue
        new_alerts.append(_alert_from_correlation(match, agent.agent_id))
    matched_ids = {e.event_id for e, _ in sigma_matches}
    matched_ids.update(m.event.event_id for m in correlation_matches if m.event)
    for event in kraken_events:
        # The fallback is for sensors that have no rule yet; never duplicate
        # an event already covered by Sigma or correlation.
        if event.event_id not in matched_ids:
            new_alerts.append(_alert_from_kraken(event, agent.agent_id))
    for alert in new_alerts:
        db.add(alert)
    await db.flush()
    return {
        "sigma": len(sigma_matches),
        "correlation": len(correlation_matches),
        "alerts": len(new_alerts),
        "alert_ids": [a.id for a in new_alerts],
        "sigma_rules": sorted({m.title for _e, m in sigma_matches}),
        "correlation_rules": sorted({m.title for m in correlation_matches}),
    }


async def run_playbooks_for_alerts(db: AsyncSession, alert_ids: Sequence[int]) -> int:
    """Fa girare i playbook SOAR sugli alert nuovi (stesso motore degli agenti)."""
    if not alert_ids:
        return 0
    executed = 0
    try:
        from app.services.playbook_engine import check_and_execute_playbooks
        result = await db.execute(select(Alert).where(Alert.id.in_(list(alert_ids)[:200])))
        for alert in result.scalars().all():
            try:
                await check_and_execute_playbooks(db, alert)
                executed += 1
            except Exception as exc:
                logger.warning(f"Playbook su alert {alert.id} fallito: {exc}")
    except Exception as exc:
        logger.warning(f"Motore playbook non disponibile: {exc}")
    return executed


async def process_events(db: AsyncSession, source_name: str, source_type: str,
                         events: Sequence[UnifiedEvent]) -> Dict[str, Any]:
    """Salva gli eventi, esegue le detection e crea gli alert."""
    if not events:
        return {"accepted": 0, "duplicates": 0, "stored": 0, "alerts": 0}

    fresh: List[UnifiedEvent] = []
    duplicates = 0
    seen_ids: set = set()
    for event in events:
        eid = event.event_id
        # In-batch dedup works even when Redis is down (fail-open claim).
        if eid and eid in seen_ids:
            duplicates += 1
            continue
        if await siem_store.claim_event(eid):
            if eid:
                seen_ids.add(eid)
            fresh.append(event)
        else:
            duplicates += 1

    stored = 0
    if fresh:
        try:
            stored = await siem_store.store_events(db, fresh)
            await db.commit()
        except Exception as exc:
            await db.rollback()
            # The claim happened before the store; release it so the producer's
            # replay is not swallowed as a duplicate after a DB failure.
            for event in fresh:
                await siem_store.release_event(event.event_id)
            logger.error(f"Store eventi fallito per {source_name}: {exc}")
            return {"accepted": len(events), "duplicates": duplicates,
                    "stored": 0, "alerts": 0, "error": "store failed"}

    detection: Dict[str, Any] = {"sigma": 0, "correlation": 0, "alerts": 0}
    if fresh:
        try:
            detection = await _detect_and_alert(db, source_name, source_type, fresh)
            await db.commit()
        except Exception as exc:
            await db.rollback()
            for event in fresh:
                await siem_store.release_event(event.event_id)
            logger.error(f"Detection fallita per {source_name}: {exc}")
            detection = {"sigma": 0, "correlation": 0, "alerts": 0, "error": "detection failed"}

    if detection.get("alert_ids"):
        try:
            await run_playbooks_for_alerts(db, detection["alert_ids"])
            await db.commit()
        except Exception as exc:
            await db.rollback()
            logger.warning(f"Playbook non eseguiti: {exc}")

        # Notifiche Telegram sugli alert SIEM nuovi: stesso motore degli agenti,
        # fail-soft per contratto.
        try:
            from app.services.telegram_notifier import notify_alert
            result = await db.execute(
                select(Alert).where(Alert.id.in_(list(detection["alert_ids"])[:200])))
            for alert in result.scalars().all():
                await notify_alert(db, alert)
        except Exception:
            logger.exception("telegram notification failed (SIEM pipeline)")

    # Bus UI/WebSocket: dopo il commit degli alert, fail-soft come nel
    # percorso agenti. Il payload additivo e' lo stesso di publish_alert.
    if detection.get("alert_ids"):
        try:
            from app.services.alert_bus import publish_alert
            result = await db.execute(
                select(Alert).where(Alert.id.in_(list(detection["alert_ids"])[:200])))
            for alert in result.scalars().all():
                publish_alert(alert)
        except Exception:
            try:
                await db.rollback()
            except Exception:
                pass
            logger.exception("alert bus publish failed (SIEM pipeline)")

    return {
        "accepted": len(events),
        "duplicates": duplicates,
        "stored": stored,
        "alert_ids": detection.get("alert_ids", []),
        **{k: v for k, v in detection.items() if k != "alert_ids"},
    }


async def ingest_payload(db: AsyncSession, source_name: str, payload: Any,
                         meta: Optional[Dict[str, Any]] = None,
                         parser: Optional[str] = None) -> Dict[str, Any]:
    """Ingerisce un payload: parse → pipeline. Contabilizza sempre la sorgente."""
    if not settings.SIEM_ENABLED:
        return {"accepted": 0, "stored": 0, "alerts": 0,
                "error": "SIEM ingestion disabled"}

    meta = dict(meta or {})
    meta.setdefault("source", source_name)
    if meta.get("received_at") is None:
        meta["received_at"] = datetime.now(timezone.utc).isoformat()

    result = default_registry.parse(parser or source_name, payload, meta)
    events = result.events
    truncated = 0
    if len(events) > settings.SIEM_MAX_EVENTS_PER_REQUEST:
        truncated = len(events) - settings.SIEM_MAX_EVENTS_PER_REQUEST
        events = events[: settings.SIEM_MAX_EVENTS_PER_REQUEST]
        logger.warning("Ingestione %s troncata: %s eventi oltre il limite %s",
                       source_name, truncated, settings.SIEM_MAX_EVENTS_PER_REQUEST)

    outcome: Dict[str, Any] = {
        "source": source_name,
        "parser": result.parser,
        "detected_by": result.detected_by,
        "unparsed": result.unparsed,
        "truncated": truncated,
        "errors": result.errors[:5],
    }

    try:
        await siem_store.upsert_source(
            db, source_name,
            source_type=(events[0].source_type if events else meta.get("source_type", "unknown")),
            parser=result.parser or (parser or "auto"),
            description=meta.get("description"),
        )
        await db.commit()
    except Exception as exc:
        await db.rollback()
        logger.warning(f"Registro sorgente {source_name} non aggiornato: {exc}")

    if not events:
        try:
            await siem_store.record_source_result(
                db, source_name, accepted=0,
                invalid=max(1, result.unparsed),
                error="; ".join(result.errors[:2]) or "no parser matched")
            await db.commit()
        except Exception:
            await db.rollback()
        outcome.update({"accepted": 0, "stored": 0, "alerts": 0})
        return outcome

    pipeline_result = await process_events(db, source_name, events[0].source_type, events)
    outcome.update(pipeline_result)

    try:
        await siem_store.record_source_result(
            db, source_name, accepted=pipeline_result.get("stored", 0),
            invalid=result.unparsed,
            error="; ".join(result.errors[:2]) if result.errors else None)
        await db.commit()
    except Exception:
        await db.rollback()
    return outcome


async def ingest_batch(db: AsyncSession, source_name: str,
                       payloads: List[Any]) -> Dict[str, Any]:
    """Ingerisce più payload (es. sfaturati su uno stesso canale)."""
    totals = {"accepted": 0, "stored": 0, "alerts": 0, "duplicates": 0, "errors": []}
    for payload in payloads:
        result = await ingest_payload(db, source_name, payload)
        totals["accepted"] += result.get("accepted", 0)
        totals["stored"] += result.get("stored", 0)
        totals["alerts"] += result.get("alerts", 0)
        totals["duplicates"] += result.get("duplicates", 0)
        if result.get("errors"):
            totals["errors"].extend(result["errors"])
    return totals
