"""Client Kraken → Aegis per il contratto di deception.

Kraken non condivide DB né processi con il Brain: l'unico canale è il POST HTTP
firmato. Il payload contiene solo i metadati dell'attacco; le password tentate
restano hash nel DB Kraken e non vengono mai serializzate qui.

La consegna non avviene più in linea con l'ingest: `enqueue_attack_event` scrive
una riga nella tabella `outbox` nella stessa transazione dell'evento. Il worker
in `app/services/outbox.py` la spedisce e ritenta, così un Brain spento non
perde l'evento lato Aegis.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
from loguru import logger
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import NoInspectionAvailable
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import NO_VALUE

from app.core.config import settings
from app.models.models import Outbox


@dataclass(frozen=True)
class DeliveryResult:
    """Esito di un tentativo di consegna.

    `retryable` distingue un guasto temporaneo (Rete, 5xx, 429) da un payload
    che il Brain rifiuta stabilmente (4xx): il secondo non va ritentato.
    """

    ok: bool
    retryable: bool
    status_code: int | None = None
    error: str | None = None


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=UTC)
        return moment.isoformat()
    return str(value) if value else datetime.now(UTC).isoformat()


def _loaded_relation(event: Any, name: str) -> list[Any] | None:
    """Return a loaded ORM relationship without triggering a lazy load.

    `ingest_sensor_event` calls this before commit, when relationships may not
    be loaded. Accessing them naively raises MissingGreenlet in async code.
    """
    try:
        state = sa_inspect(event)
    except NoInspectionAvailable:
        return None
    try:
        value = getattr(state.attrs, name).loaded_value
    except (AttributeError, KeyError):
        return None
    return [] if value is NO_VALUE else list(value or [])


def _commands(event: Any, payload: Any) -> list[str]:
    loaded = _loaded_relation(event, "commands")
    if loaded is None:
        # Plain object (unit tests, adapters): read it directly.
        loaded = getattr(event, "commands", None) or []
    commands = [getattr(c, "command", "") for c in loaded]
    if commands:
        return commands
    # During ingest the AttackCommand rows are pending and the relationship may
    # still be empty. The validated sensor payload is the same source of truth.
    return [str(c) for c in (getattr(payload, "commands", None) or [])]


def _wire_event_id(sensor: Any, session: Any, suffix: str) -> str:
    raw = f"kraken:{sensor or 'sensor'}:{session or ''}:{suffix}"
    if len(raw) <= 64:
        return raw
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
    return f"kraken:{digest}:{suffix}"[:64]


def _base_event(event: Any, payload: Any, commands: list[str]) -> dict:
    attack_ip = getattr(event, "attacker_ip", None)
    samples = _loaded_relation(event, "malware_samples")
    if samples is None:
        samples = getattr(event, "malware_samples", None) or []
    sample_hash = getattr(samples[0], "sha256", None) if samples else None
    severity = "HIGH" if getattr(event, "is_known_threat", False) else "MEDIUM"
    sensor = getattr(event, "sensor_type", None)
    session_id = getattr(event, "session_id", None)
    base_raw = {
        "sensor": sensor,
        "session_id": session_id,
        "threat_level": "high" if getattr(event, "is_known_threat", False) else "medium",
        "geo": {
            "country": getattr(event, "country", None),
            "city": getattr(event, "city", None),
            "asn": getattr(event, "asn", None),
        },
        "context": getattr(payload, "context", "sensor") or "sensor",
        "run_id": getattr(payload, "run_id", None),
        "scenario_id": getattr(payload, "scenario_id", None),
        "topology_id": getattr(payload, "topology_id", None),
        "iocs": [attack_ip] if attack_ip else [],
        "sample_sha256": sample_hash,
    }
    return {
        "event_id": _wire_event_id(sensor, session_id, "0"),
        "occurred_at": _iso(getattr(event, "timestamp_start", None)),
        "host": {"hostname": "kraken-node", "os": "linux"},
        "source": "kraken",
        "category": "intrusion_attempt",
        "action": "login_attempt",
        "outcome": "failure",
        "severity": severity,
        "user": {"name": getattr(payload, "username", None)},
        "network": {
            "src_ip": attack_ip,
            "src_port": getattr(event, "attacker_port", None),
            "dst_port": getattr(event, "sensor_port", None),
            "protocol": sensor,
        },
        "process": {"command_line": commands[0] if commands else None},
        "raw": {**base_raw, "iocs": [attack_ip] if attack_ip else []},
        "tags": ["deception", "kraken"],
    }


def build_attack_payload(event: Any, payload: Any) -> dict:
    """Build the wire events. Deliberately excludes `password` and credentials.

    One event per observable action: login attempt, each executed command and
    each captured sample. The Brain keeps the session id in `raw.session_id`,
    so the SOC view still groups them as one attack session.
    """
    commands = _commands(event, payload)
    sensor = getattr(event, "sensor_type", None)
    session_id = getattr(event, "session_id", None)
    base = _base_event(event, payload, commands)
    base_raw = base["raw"]
    severity = base["severity"]
    events = [base]
    for index, command in enumerate(commands, start=1):
        command = str(command)
        events.append({
            **{k: v for k, v in base.items() if k not in ("event_id", "category", "action", "outcome", "process", "raw", "tags")},
            "event_id": _wire_event_id(sensor, session_id, f"cmd:{index}"),
            "category": "process_creation",
            "action": "command_executed",
            "outcome": "success",
            "severity": severity,
            "process": {"name": command.split(maxsplit=1)[0][:255] if command else None,
                        "command_line": command},
            "raw": {**base_raw, "action_index": index},
            "tags": ["deception", "kraken", "command"],
            "message": f"{sensor or 'kraken'} command in session {session_id}: {command[:300]}",
        })
    samples = _loaded_relation(event, "malware_samples")
    if samples is None:
        samples = getattr(event, "malware_samples", None) or []
    for index, sample in enumerate(samples, start=1):
        digest = getattr(sample, "sha256", None)
        filename = getattr(sample, "filename", None)
        events.append({
            **{k: v for k, v in base.items() if k not in ("event_id", "category", "action", "outcome", "process", "raw", "tags")},
            "event_id": _wire_event_id(sensor, session_id, f"sample:{index}"),
            "category": "file_download",
            "action": "file_captured",
            "outcome": "success",
            "severity": "HIGH" if severity == "HIGH" else "MEDIUM",
            "file_hash": digest,
            "raw": {**base_raw, "sample_sha256": digest, "sample_filename": filename},
            "tags": ["deception", "kraken", "malware"],
            "message": f"{sensor or 'kraken'} captured sample {filename or digest} in session {session_id}",
        })
    return {"events": events}


def enqueue_detonation_event(db: AsyncSession, job: Any, report: dict) -> Outbox | None:
    """Propagate a completed sandbox detonation result to Aegis."""
    if not settings.AEGIS_INGEST_ENABLED:
        return None
    detonation = report.get("detonation") or {}
    if not isinstance(detonation, dict) or detonation.get("status") != "completed":
        return None
    verdict = str(detonation.get("verdict") or "unknown").lower()
    severity = {"malicious": "CRITICAL", "suspicious": "HIGH"}.get(verdict, "MEDIUM")
    sha256 = report.get("sha256") or getattr(job, "sha256", None)
    job_id = str(getattr(job, "job_id", "") or "")
    source_event_id = (f"kraken:detonation:{job_id}" if len(f"kraken:detonation:{job_id}") <= 64
                       else f"kraken:detonation:{hashlib.sha256(job_id.encode()).hexdigest()[:32]}")
    dt = report.get("detonation") or {}
    detonation_provenance = str(dt.get("provenance") or "").lower()
    detonation_sensor = (
        "capev2" if "cape" in detonation_provenance
        else "kraken-dynamic" if "native" in detonation_provenance
        else "detonator"
    )
    raw = {
        "sensor": detonation_sensor,
        "session_id": f"detonation:{job_id}",
        "context": "sensor",
        "threat_level": verdict,
        "sample_sha256": sha256,
        "sample_filename": getattr(job, "filename", None),
        "detonation": {
            "status": dt.get("status"),
            "verdict": verdict,
            "score": dt.get("score"),
            "provider": dt.get("provider"),
            "provenance": dt.get("provenance"),
        },
        "mitre": report.get("mitre") or [],
        "behavior": (report.get("behavior") or [])[:50],
        "iocs": report.get("iocs") or {},
        "report_provenance": report.get("provenance"),
    }
    if settings.AEGIS_INGEST_ANALYSIS_SUMMARY_ENABLED:
        summary = report.get("aegis_summary")
        if isinstance(summary, dict):
            raw["analysis_summary"] = summary
    wire = {"events": [{
        "event_id": source_event_id,
        "occurred_at": _iso(getattr(job, "finished_at", None)),
        "host": {"hostname": "kraken-sandbox", "os": "linux"},
        "source": "kraken",
        "category": "malware_analysis",
        "action": "detonation_completed",
        "outcome": verdict,
        "severity": severity,
        "file_hash": sha256,
        "message": (f"Detonation {verdict} for {getattr(job, 'filename', 'sample')} "
                    f"(score {dt.get('score')}, provider {dt.get('provenance')})")[:1000],
        "raw": raw,
        "tags": ["deception", "kraken", "detonation"],
    }]}
    entry = Outbox(
        event_id=source_event_id,
        payload=wire,
        status="pending",
        attempts=0,
        next_attempt_at=datetime.now(UTC),
    )
    db.add(entry)
    return entry


def _body(payload: dict) -> bytes:
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def enqueue_attack_event(db: AsyncSession, event: Any, payload: Any) -> Outbox | None:
    """Queue the signed event in the same transaction as the attack record.

    Returns ``None`` when forwarding is disabled, so a lab/standalone Kraken
    does not accumulate rows it will never send.
    """
    if not settings.AEGIS_INGEST_ENABLED:
        return None
    wire = build_attack_payload(event, payload)
    entry = Outbox(
        event_id=wire["events"][0]["event_id"],
        payload=wire,
        status="pending",
        attempts=0,
        next_attempt_at=datetime.now(UTC),
    )
    db.add(entry)
    return entry


def _headers(body: bytes) -> dict[str, str]:
    signature = hmac.new(
        settings.AEGIS_INGEST_SECRET.encode("utf-8"), body, hashlib.sha256
    ).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-Api-Key": settings.AEGIS_INGEST_KEY,
        "X-Kraken-Signature": f"sha256={signature}",
    }


async def send_payload(payload: dict) -> DeliveryResult:
    """POST one outbox payload. Never raises for network or Aegis errors."""
    if not settings.AEGIS_INGEST_ENABLED:
        return DeliveryResult(False, True, error="Aegis ingest disabled")

    url = settings.AEGIS_INGEST_URL.rstrip("/") + "/api/v1/ingest/kraken"
    body = _body(payload)
    try:
        async with httpx.AsyncClient(timeout=settings.AEGIS_INGEST_TIMEOUT_S) as client:
            response = await client.post(url, content=body, headers=_headers(body))
    except httpx.HTTPError as exc:
        logger.warning(f"Aegis ingest unavailable: {type(exc).__name__}")
        return DeliveryResult(False, True, error=type(exc).__name__)

    if 200 <= response.status_code < 300:
        return DeliveryResult(True, False, status_code=response.status_code)

    detail = (response.text or "")[:300]
    logger.warning(f"Aegis ingest rejected Kraken event: HTTP {response.status_code}")
    retryable = response.status_code in (408, 425, 429) or response.status_code >= 500
    return DeliveryResult(
        False,
        retryable,
        status_code=response.status_code,
        error=detail or f"HTTP {response.status_code}",
    )
