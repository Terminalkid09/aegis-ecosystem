from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, distinct, desc, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload
from datetime import datetime, timezone
from typing import List, Optional

from app.models.models import AttackEvent, AttackCommand, CredentialAttempt, MalwareSample
from app.schemas.schemas import SensorEventIn
from app.services.geoip import geoip_service
from app.services.aegis_ingest import enqueue_attack_event
from app.services.telegram import telegram_service
from app.core.security import hash_credential
from app.core.redaction import CONSOLE_REDACTION_NOTE, redact_command, redact_commands
from loguru import logger


async def ingest_sensor_event(db: AsyncSession, payload: SensorEventIn) -> AttackEvent:
    # Sensor retries must be idempotent: session_id is the natural key.
    existing = await get_event_by_session(db, payload.session_id)
    if existing is not None:
        logger.info(f"Duplicate sensor event ignored: {payload.session_id}")
        return existing

    geo = geoip_service.lookup(payload.attacker_ip)

    event = AttackEvent(
        session_id=payload.session_id,
        attacker_ip=payload.attacker_ip,
        attacker_port=payload.attacker_port,
        sensor_type=payload.sensor_type,
        sensor_port=payload.sensor_port,
        country=geo.get("country"),
        city=geo.get("city"),
        latitude=geo.get("latitude"),
        longitude=geo.get("longitude"),
        asn=geo.get("asn"),
        isp=geo.get("isp"),
        # Native/container lab traffic is evidence, not a production attack.
        threat_tags="lab" if payload.context == "lab" else None,
    )
    db.add(event)
    await db.flush()

    if payload.username or payload.password:
        db.add(CredentialAttempt(
            event_id=event.id,
            username=payload.username,
            password=hash_credential(payload.password) if payload.password else None,
            success=bool(payload.credential_success),
            ntlm_hash=payload.ntlm_hash if hasattr(payload, "ntlm_hash") else None,
        ))

    # K3: literal secrets in captured commands are masked before storage,
    # outbox, event bus, Telegram and SIEM. Order and command structure stay.
    commands = redact_commands(payload.commands or [])
    for cmd in commands:
        db.add(AttackCommand(event_id=event.id, command=cmd))
    sanitized_payload = payload.model_copy(update={"commands": commands})

    # Stessa transazione dell'evento: se il commit fallisce non esiste né
    # l'attacco locale né una consegna orfana. Il worker la spedisce dopo.
    enqueue_attack_event(db, event, sanitized_payload)

    try:
        await db.commit()
    except IntegrityError:
        # Two retries can race between the SELECT and the INSERT.
        await db.rollback()
        duplicate = await get_event_by_session(db, payload.session_id)
        if duplicate is None:
            raise
        return duplicate
    await db.refresh(event, ["credentials", "commands", "malware_samples"])

    from app.core.event_bus import event_bus
    event_dict = {
        "id": event.id,
        "session_id": event.session_id,
        "attacker_ip": event.attacker_ip,
        "attacker_port": event.attacker_port,
        "sensor_type": event.sensor_type,
        "sensor_port": event.sensor_port,
        "timestamp_start": str(event.timestamp_start),
        "country": event.country,
        "city": event.city,
        "asn": event.asn,
        "isp": event.isp,
        "is_known_threat": event.is_known_threat,
        "threat_tags": event.threat_tags,
        "username": payload.username,
        "commands": commands,
    }
    await event_bus.emit_async("attack.ingested", attack_event=event_dict)

    # L'invio ad Aegis è demandato alla outbox: un Brain spento non perde
    # l'evento e non blocca la risposta al sensore.
    try:
        # La password in chiaro e il materiale NTLM non devono mai uscire dal
        # percorso di ingest. Telegram riceve solo i campi che servono
        # all'alert: il dump completo includeva anche `password` e `ntlm_hash`,
        # anche se il formatter non li stampava.
        await telegram_service.send_alert({
            **sanitized_payload.model_dump(exclude={"password", "ntlm_hash"}),
            "country": geo.get("country"),
            "city": geo.get("city"),
        })
    except Exception as e:
        logger.error(f"Telegram alert failed: {e}")

    from app.services.siem import siem_logger
    siem_logger.log_attack({
        "session_id": payload.session_id,
        "attacker_ip": payload.attacker_ip,
        "sensor_type": payload.sensor_type,
        "commands": commands,
        "country": geo.get("country"),
        "city": geo.get("city")
    })

    return event


async def record_malware_sample(db: AsyncSession, event_id: int, filename: str, sha256: str, path: str, size: int):
    """Store a malware sample reference in the database."""
    sample = MalwareSample(
        event_id=event_id,
        filename=filename,
        sha256=sha256,
        path=path,
        size=size,
    )
    db.add(sample)
    await db.commit()


def attack_context_condition(context: Optional[str]):
    """SQL condition for the additive sensor|lab context filter.

    ``lab`` means native/container lab traffic recorded as threat_tags='lab';
    ``sensor`` is every other captured session (including legacy NULL tags).
    """
    if context == "lab":
        return AttackEvent.threat_tags == "lab"
    if context == "sensor":
        return or_(AttackEvent.threat_tags.is_(None), AttackEvent.threat_tags != "lab")
    return None


async def get_events(
    db: AsyncSession,
    skip: int = 0,
    limit: int = 50,
    sensor_type: Optional[str] = None,
    attacker_ip: Optional[str] = None,
    context: Optional[str] = None,
) -> List[AttackEvent]:
    q = (
        select(AttackEvent)
        .options(
            selectinload(AttackEvent.credentials),
            selectinload(AttackEvent.commands),
            selectinload(AttackEvent.malware_samples),
        )
        .order_by(desc(AttackEvent.timestamp_start))
    )
    if sensor_type:
        q = q.where(AttackEvent.sensor_type == sensor_type)
    if attacker_ip:
        q = q.where(AttackEvent.attacker_ip == attacker_ip)
    condition = attack_context_condition(context)
    if condition is not None:
        q = q.where(condition)
    q = q.offset(skip).limit(limit)
    result = await db.execute(q)
    return list(result.scalars().all())


async def get_event_by_session(db: AsyncSession, session_id: str) -> Optional[AttackEvent]:
    q = (
        select(AttackEvent)
        .options(
            selectinload(AttackEvent.credentials),
            selectinload(AttackEvent.commands),
            selectinload(AttackEvent.malware_samples),
        )
        .where(AttackEvent.session_id == session_id)
        # Fresh relationships even when the same AsyncSession loaded the event
        # earlier (timeline after new artifacts in tests or long transactions).
        .execution_options(populate_existing=True)
    )
    result = await db.execute(q)
    event = result.scalar_one_or_none()
    return event


async def get_session_timeline(db: AsyncSession, session_id: str) -> Optional[dict]:
    """Ordered, redacted view of one captured session (K3 timeline).

    Commands are ordered by row id; the ``timestamp`` column is the insert
    time, not a per-action sensor capture time, and the payload says so.
    Stored passwords are keyed hashes: the timeline reports only presence.
    """
    event = await get_event_by_session(db, session_id)
    if event is None:
        return None

    def _ts(value) -> Optional[str]:
        if value is None:
            return None
        moment = value if getattr(value, "tzinfo", None) else value.replace(tzinfo=timezone.utc)
        return moment.isoformat()

    context = "lab" if event.threat_tags == "lab" else "sensor"
    rows: list[tuple[tuple, dict]] = []
    for cred in sorted(event.credentials or [], key=lambda item: (item.id or 0)):
        rows.append((
            (_ts(cred.timestamp) or "", 1, cred.id or 0),
            {
                "kind": "credential",
                "timestamp": _ts(cred.timestamp),
                "data": {
                    "username": cred.username,
                    "success": bool(cred.success),
                    "password_present": bool(cred.password),
                    "password_hash_present": bool(cred.password),
                    "ntlm_hash_present": bool(cred.ntlm_hash),
                },
            },
        ))
    for cmd in sorted(event.commands or [], key=lambda item: (item.id or 0)):
        raw_command = cmd.command or ""
        safe_command = redact_command(raw_command)[:512]
        rows.append((
            (_ts(cmd.timestamp) or "", 2, cmd.id or 0),
            {
                "kind": "command",
                "timestamp": _ts(cmd.timestamp),
                "data": {
                    "command": safe_command,
                    "redacted": safe_command != raw_command,
                },
            },
        ))
    for sample in sorted(event.malware_samples or [], key=lambda item: (item.id or 0)):
        rows.append((
            (_ts(sample.timestamp) or "", 3, sample.id or 0),
            {
                "kind": "artifact",
                "timestamp": _ts(sample.timestamp),
                "data": {
                    "filename": sample.filename,
                    "sha256": sample.sha256,
                    "size": sample.size,
                },
            },
        ))
    rows.sort(key=lambda pair: pair[0])
    items = [{
        "sequence": 0,
        "kind": "session",
        "timestamp": _ts(event.timestamp_start),
        "data": {
            "session_id": event.session_id,
            "attacker_ip": event.attacker_ip,
            "attacker_port": event.attacker_port,
            "sensor_type": event.sensor_type,
            "sensor_port": event.sensor_port,
            "context": context,
            "threat_tags": event.threat_tags,
            "ended_at": _ts(event.timestamp_end),
        },
    }]
    for sequence, (_sort, item) in enumerate(rows, start=1):
        items.append({"sequence": sequence, **item})
    timeline = {
        "session_id": event.session_id,
        "started_at": _ts(event.timestamp_start),
        "ended_at": _ts(event.timestamp_end),
        "ordering": "sequence ascending: session, then timestamp, then kind (credential, command, artifact), then row id",
        "provenance": {
            "source": context,
            "sensor_type": event.sensor_type,
            "context": context,
            "capture_model": (
                "per-action timestamps are row insert times; sensors do not yet send "
                "a per-command capture timestamp"
            ),
            "redaction": "literal secret values in commands are masked with ***; stored passwords are keyed hashes and NTLM material is stored only as presence in this view",
            "observed": [
                "session_id, attacker IP/port and sensor from the sensor payload",
                "command text and credential presence captured by sensors",
                "artifact metadata from the stored record",
                "row insertion order and insertion timestamps recorded by Kraken",
            ],
            "inferred": [
                "context (sensor or lab) from threat_tags",
                "redacted flag from comparing the stored command with redaction output",
                "per-action timestamps are row insert times, not sensor capture times",
            ],
            "not_observed": [
                "per-command sensor capture timestamps",
                "sensor-side packet order independent of ingest arrival order",
                "high-interaction guest telemetry merged into session items (see vm_telemetry for a candidate-only correlation)",
            ],
        },
        "vm_telemetry": None,
        "items": items,
    }
    try:
        from app.services import deception_vm

        timeline["vm_telemetry"] = deception_vm.correlate_session_with_vm(
            started_at=timeline["started_at"],
            ended_at=timeline["ended_at"],
            sensor_type=event.sensor_type,
            sensor_port=event.sensor_port,
        )
    except Exception:
        # VM correlation is additive: a broken VM runtime must not break the
        # captured session timeline.
        timeline["vm_telemetry"] = {
            "status": "unavailable",
            "correlated": False,
            "confidence": "none",
            "match_basis": [],
            "reason": "VM correlation unavailable",
            "note": "VM correlation could not be computed for this session",
            "serial": {
                "available": False,
                "bytes": 0,
                "returned_bytes": 0,
                "tail": "",
                "redacted": False,
                "reason": "VM correlation unavailable",
            },
            "provenance": {
                "source": "deception-vm-session-correlation",
                "observed": [],
                "inferred": [],
                "not_observed": ["high-interaction VM correlation"],
                "redaction": CONSOLE_REDACTION_NOTE,
            },
        }
    return timeline


async def get_dashboard_stats(db: AsyncSession) -> dict:
    today = datetime.now(timezone.utc).date()

    total = (await db.scalar(select(func.count(AttackEvent.id)))) or 0
    today_count = (await db.scalar(
        select(func.count(AttackEvent.id))
        .where(func.date(AttackEvent.timestamp_start) == today)
    )) or 0
    unique_ips = (await db.scalar(
        select(func.count(distinct(AttackEvent.attacker_ip)))
    )) or 0

    top_countries = [
        {"country": r[0], "count": r[1]}
        for r in (await db.execute(
            select(AttackEvent.country, func.count(AttackEvent.id).label("c"))
            .where(AttackEvent.country.isnot(None))
            .group_by(AttackEvent.country)
            .order_by(desc("c"))
            .limit(10)
        )).all()
    ]

    top_sensors = [
        {"sensor": r[0], "count": r[1]}
        for r in (await db.execute(
            select(AttackEvent.sensor_type, func.count(AttackEvent.id).label("c"))
            .group_by(AttackEvent.sensor_type)
            .order_by(desc("c"))
        )).all()
    ]

    attacks_over_time = [
        {"day": str(r[0]), "count": r[1]}
        for r in (await db.execute(
            select(
                func.date(AttackEvent.timestamp_start).label("day"),
                func.count(AttackEvent.id).label("c"),
            )
            .group_by("day")
            .order_by("day")
            .limit(30)
        )).all()
    ]

    geo_points = [
        {"lat": r[0], "lng": r[1], "country": r[2], "ip": r[3]}
        for r in (await db.execute(
            select(
                AttackEvent.latitude,
                AttackEvent.longitude,
                AttackEvent.country,
                AttackEvent.attacker_ip,
            )
            .where(AttackEvent.latitude.isnot(None))
            .limit(500)
        )).all()
    ]

    return {
        "total_attacks": total,
        "attacks_today": today_count,
        "unique_ips": unique_ips,
        "top_countries": top_countries,
        "top_sensors": top_sensors,
        "attacks_over_time": attacks_over_time,
        "geo_points": geo_points,
    }
