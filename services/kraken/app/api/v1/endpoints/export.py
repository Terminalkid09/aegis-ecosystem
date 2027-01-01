from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.session import get_db
from app.services.attack_service import get_events, get_dashboard_stats, get_session_timeline
from app.services.audit import record_audit
from app.services.report import generate_report_pdf
from app.api.v1.endpoints.deps import require_permission
from app.core.limiter import limiter
from app.core.rbac import role_of
import csv
import json
import io

router = APIRouter(prefix="/export", tags=["export"])


@router.get("/csv")
@limiter.limit("30/minute")
async def export_csv(request: Request, db: AsyncSession = Depends(get_db), _=Depends(require_permission("events:export"))):
    events = await get_events(db, limit=10000)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["session_id", "attacker_ip", "attacker_port", "sensor_type",
                     "timestamp_start", "country", "city", "asn", "is_known_threat"])
    for e in events:
        writer.writerow([
            e.session_id, e.attacker_ip, e.attacker_port, e.sensor_type,
            e.timestamp_start, e.country, e.city, e.asn, e.is_known_threat,
        ])
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=kraken_events.csv"},
    )


@router.get("/json")
@limiter.limit("30/minute")
async def export_json(request: Request, db: AsyncSession = Depends(get_db), _=Depends(require_permission("events:export"))):
    events = await get_events(db, limit=10000)
    data = [
        {
            "session_id": e.session_id,
            "attacker_ip": e.attacker_ip,
            "attacker_port": e.attacker_port,
            "sensor_type": e.sensor_type,
            "timestamp_start": str(e.timestamp_start),
            "country": e.country,
            "city": e.city,
            "asn": e.asn,
            "is_known_threat": e.is_known_threat,
        }
        for e in events
    ]
    return Response(
        content=json.dumps(data, indent=2, default=str),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=kraken_events.json"},
    )


@router.get("/pdf")
@limiter.limit("30/minute")
async def export_pdf(request: Request, db: AsyncSession = Depends(get_db), _=Depends(require_permission("events:export"))):
    stats = await get_dashboard_stats(db)
    events = await get_events(db, limit=20)
    events_dicts = [
        {
            "timestamp_start": str(e.timestamp_start),
            "attacker_ip": e.attacker_ip,
            "sensor_type": e.sensor_type,
            "country": e.country,
            "city": e.city,
        }
        for e in events
    ]
    pdf_bytes = generate_report_pdf(stats, events_dicts)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=kraken_report.pdf"},
    )


@router.get("/sessions/{session_id}")
@limiter.limit("30/minute")
async def export_session(
    request: Request,
    session_id: str = Path(..., min_length=1, max_length=64),
    db: AsyncSession = Depends(get_db),
    user=Depends(require_permission("events:export")),
):
    """Downloadable redacted JSON view of one captured session."""
    timeline = await get_session_timeline(db, session_id)
    if not timeline:
        raise HTTPException(status_code=404, detail="Session not found.")
    items = timeline.get("items") or []
    credentials = [
        {
            "username": item["data"].get("username"),
            "success": item["data"].get("success"),
            "password_present": item["data"].get("password_present"),
            "ntlm_hash_present": item["data"].get("ntlm_hash_present"),
        }
        for item in items
        if item.get("kind") == "credential"
    ]
    payload = {
        "export_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "session_id": session_id,
        "summary": {
            "items": len(items),
            "commands": sum(1 for item in items if item.get("kind") == "command"),
            "credentials": len(credentials),
            "artifacts": sum(1 for item in items if item.get("kind") == "artifact"),
        },
        "secrets_policy": (
            "Passwords and NTLM material are stored as keyed hashes or presence only; "
            "commands and VM serial excerpts pass best-effort redaction."
        ),
        "credentials": credentials,
        "timeline": timeline,
    }
    await record_audit(
        db,
        actor=user.username,
        actor_role=role_of(user),
        action="export.session",
        target_type="attack_event",
        target_id=session_id,
        detail={
            "format": "json",
            "items": len(items),
            "credentials": len(credentials),
        },
    )
    await db.commit()
    safe_id = (
        "".join(
            ch for ch in session_id
            if ch.isascii() and (ch.isalnum() or ch in "._-")
        )[:64]
        or "session"
    )
    return Response(
        content=json.dumps(payload, indent=2, default=str),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="kraken_session_{safe_id}.json"',
        },
    )
