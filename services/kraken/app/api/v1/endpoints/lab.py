"""Wave 7 lab API: topology templates, validation and native lab control."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from loguru import logger
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints.deps import require_permission
from app.core.rbac import role_of
from app.db.session import get_db
from app.models.models import LabRun
from app.services.audit import record_audit
from app.services.lab_bridge import persist_lab_events
from app.services.lab_runtime import (
    MAX_COMMANDS,
    MAX_CONCURRENT_CONNECTIONS,
    MAX_CONNECTIONS_PER_LISTENER,
    MAX_EVENTS,
    MAX_HTTP_HEAD,
    MAX_LINE,
    MAX_RUN_SECONDS,
    LabError,
    lab_runtime,
)
from app.services.lab_topology import (
    LAB_ACTIONS,
    TopologyError,
    list_templates,
    load_template,
    topology_to_dict,
    validate_topology_data,
)

router = APIRouter(prefix="/lab", tags=["Lab"])


class LabStartRequest(BaseModel):
    template: Optional[str] = Field(None, max_length=64)
    topology: Optional[dict[str, Any]] = None
    save_topology: bool = False


@router.get("/templates")
async def lab_templates(_user=Depends(require_permission("ops:read"))):
    return {
        "templates": list_templates(),
        "limits": {
            "max_networks": 4,
            "max_hosts": 8,
            "max_listeners": 16,
            "max_events": MAX_EVENTS,
            "max_concurrent_connections": MAX_CONCURRENT_CONNECTIONS,
            "max_connections_per_listener": MAX_CONNECTIONS_PER_LISTENER,
            "max_run_seconds": MAX_RUN_SECONDS,
            "max_commands_per_connection": MAX_COMMANDS,
            "max_http_head_bytes": MAX_HTTP_HEAD,
            "max_line_bytes": MAX_LINE,
            "protocols": ["ssh", "http", "telnet", "ftp"],
            "assertion_actions": list(LAB_ACTIONS),
        },
        "isolation": {
            "bind": "127.77.0.x loopback aliases only",
            "routing": False,
            "outbound": False,
            "process_isolation": False,
            "cpu_ram_storage_limits": False,
            "lab_default": "off",
        },
    }


async def _persist_lab_snapshot(
    db: AsyncSession, events: list[dict[str, Any]], *, run_id: str,
    topology_name: str | None,
) -> dict[str, int]:
    try:
        return await persist_lab_events(
            db, events, run_id=run_id, topology_name=topology_name,
        )
    except Exception:
        await db.rollback()
        logger.exception("Lab event persistence failed for run {}", run_id)
        return {"sessions": 0, "persisted": 0, "skipped": 0, "error": 1}


async def _reconcile_stale_runs(db: AsyncSession) -> list[str]:
    """Close native LabRun rows left running after TTL expiry or restart.

    Called before a new run starts and from /lab/stop.  A run that expired by
    TTL keeps its in-memory snapshot until the next start, so its captured
    sessions are persisted here once (claim_finalization prevents duplicates).
    """
    if lab_runtime.running:
        return []
    rows = (await db.execute(
        select(LabRun).where(LabRun.mode == "native", LabRun.status == "running")
    )).scalars().all()
    if not rows:
        return []
    status_payload = lab_runtime.status()
    last = status_payload.get("last_run") or {}
    events = lab_runtime.events()
    reconciled: list[str] = []
    for row in rows:
        if not lab_runtime.claim_finalization(row.run_id):
            continue
        matches = last.get("run_id") == row.run_id
        last_status = last.get("status") if matches else None
        new_status = "expired" if last_status == "expired" else "aborted"
        ingest = {"sessions": 0, "persisted": 0, "skipped": 0}
        if new_status == "expired" and events:
            ingest = await _persist_lab_snapshot(
                db, events, run_id=row.run_id, topology_name=row.scenario_id,
            )
            row = (await db.execute(
                select(LabRun).where(LabRun.id == row.id)
            )).scalars().first()
            if row is None:
                continue
        finished_at = datetime.now(timezone.utc)
        if matches and last.get("stopped_at"):
            try:
                finished_at = datetime.fromisoformat(last["stopped_at"])
            except (TypeError, ValueError):
                pass
        row.status = new_status
        row.finished_at = finished_at
        row.evidence = {
            **(row.evidence or {}),
            "summary": last if matches else {},
            "assertions": (status_payload.get("assertions") or []) if matches else [],
            "events": len(events) if matches else 0,
            "ingest": ingest,
            "reconciled": True,
        }
        reconciled.append(row.run_id)
    return reconciled


@router.get("/templates/{name}")
async def lab_template_detail(name: str, _user=Depends(require_permission("ops:read"))):
    try:
        topology = load_template(name)
    except TopologyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return topology_to_dict(topology)


@router.post("/validate")
async def lab_validate(payload: dict[str, Any], _user=Depends(require_permission("lab:validate"))):
    try:
        topology = validate_topology_data(payload, where="topology")
    except TopologyError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {
        "valid": True,
        "topology": topology_to_dict(topology),
        "listener_count": topology.listener_count,
    }


@router.get("/status")
async def lab_status(_user=Depends(require_permission("ops:read"))):
    return lab_runtime.status()


@router.post("/start")
async def lab_start(
    payload: LabStartRequest,
    db: AsyncSession = Depends(get_db),
    admin=Depends(require_permission("lab:control")),
):
    if payload.save_topology:
        raise HTTPException(
            status_code=422,
            detail="'save_topology' is not supported",
        )
    if bool(payload.template) == bool(payload.topology):
        raise HTTPException(
            status_code=422,
            detail="Provide exactly one of 'template' or 'topology'.",
        )
    template_name: str | None = None
    try:
        if payload.template:
            template_name = payload.template
            topology = load_template(payload.template)
        else:
            topology = validate_topology_data(payload.topology, where="topology")
    except TopologyError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    if not lab_runtime.running:
        reconciled: list[str] = []
        try:
            reconciled = await _reconcile_stale_runs(db)
            if reconciled:
                await db.commit()
        except Exception:
            await db.rollback()
            for stale_id in reconciled:
                lab_runtime.release_finalization(stale_id)
            logger.exception("Lab stale run reconciliation before start failed")
    try:
        status = await lab_runtime.start(topology, template=template_name)
    except LabError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    run = LabRun(
        run_id=status["run_id"],
        topology_id=None,
        scenario_id=topology.name[:64],
        mode="native",
        status="running",
        evidence={
            "template": template_name,
            "topology_version": 2,
            "hosts": len(topology.hosts),
            "listeners": topology.listener_count,
        },
    )
    db.add(run)
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="lab.start",
        target_type="lab_run", target_id=status["run_id"],
        detail={
            "template": template_name or "",
            "hosts": len(topology.hosts),
            "listeners": topology.listener_count,
        },
    )
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        await lab_runtime.stop(status="aborted")
        raise HTTPException(status_code=503, detail="Lab run could not be recorded; lab stopped.")
    return status


@router.post("/stop")
async def lab_stop(
    db: AsyncSession = Depends(get_db),
    admin=Depends(require_permission("lab:control")),
):
    result = await lab_runtime.stop(status="completed")
    was_running = bool(result.pop("was_running", False))
    events_snapshot = result.pop("events_snapshot", [])
    topology_name = result.pop("topology_name", None)
    run_id = result.get("run_id")
    ingest = {"sessions": 0, "persisted": 0, "skipped": 0}
    run = None
    if run_id:
        run = (await db.execute(
            select(LabRun).where(LabRun.run_id == run_id)
        )).scalars().first()
    claimed = False
    if was_running and run_id:
        claimed = lab_runtime.claim_finalization(run_id)
        ingest = await _persist_lab_snapshot(
            db, events_snapshot, run_id=run_id, topology_name=topology_name,
        )
        result["ingested_sessions"] = ingest["persisted"]
        run = (await db.execute(
            select(LabRun).where(LabRun.run_id == run_id)
        )).scalars().first()
        if run is not None:
            run.status = "completed"
            run.finished_at = datetime.now(timezone.utc)
            run.evidence = {
                **(run.evidence or {}),
                "summary": result.get("last_run") or {},
                "assertions": result.get("assertions") or [],
                "events": len(events_snapshot),
                "ingest": ingest,
            }
    elif run is not None and run.status == "running":
        last = result.get("last_run") or {}
        matches = last.get("run_id") == run_id
        last_status = last.get("status") if matches else None
        if lab_runtime.claim_finalization(run_id):
            claimed = True
            if last_status == "completed":
                new_status = "completed"
            elif last_status == "expired":
                new_status = "expired"
            else:
                new_status = "aborted"
            finished_at = datetime.now(timezone.utc)
            if matches and last.get("stopped_at"):
                try:
                    finished_at = datetime.fromisoformat(last["stopped_at"])
                except (TypeError, ValueError):
                    pass
            if new_status in ("expired", "completed") and events_snapshot:
                ingest = await _persist_lab_snapshot(
                    db, events_snapshot, run_id=run_id,
                    topology_name=topology_name or run.scenario_id,
                )
                result["ingested_sessions"] = ingest["persisted"]
                run = (await db.execute(
                    select(LabRun).where(LabRun.run_id == run_id)
                )).scalars().first()
            if run is not None:
                run.status = new_status
                run.finished_at = finished_at
                run.evidence = {
                    **(run.evidence or {}),
                    "summary": last if matches else {},
                    "assertions": (result.get("assertions") or []) if matches else [],
                    "events": len(events_snapshot) if matches else 0,
                    "ingest": ingest,
                    "reconciled": True,
                }
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="lab.stop",
        target_type="lab_run", target_id=run_id or "",
        detail={
            "was_running": was_running,
            "ingested_sessions": ingest.get("persisted", 0),
            "ingest_error": bool(ingest.get("error")),
        },
    )
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        if claimed:
            lab_runtime.release_finalization(run_id)
        raise
    return result


@router.get("/events")
async def lab_events(
    limit: int = Query(200, ge=1, le=500),
    _user=Depends(require_permission("data:read")),
):
    events = lab_runtime.events()
    if len(events) > limit:
        events = events[-limit:]
    return {"run_id": lab_runtime.run_id, "events": events, "count": len(events)}


@router.get("/evidence")
async def lab_evidence(_user=Depends(require_permission("data:read"))):
    return lab_runtime.evidence()


@router.get("/history")
async def lab_history(
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    rows = (await db.execute(
        select(LabRun).where(LabRun.mode == "native").order_by(LabRun.started_at.desc()).limit(limit)
    )).scalars().all()
    return [{
        "run_id": row.run_id,
        "topology": row.scenario_id,
        "status": row.status,
        "evidence": row.evidence or {},
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "finished_at": row.finished_at.isoformat() if row.finished_at else None,
    } for row in rows]
