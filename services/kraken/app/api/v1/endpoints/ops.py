"""Operational views and fleet control for the Kraken UI.

This module deliberately does not proxy the Brain and does not execute lab
scenarios. It stores metadata, issues per-node credentials and signs the
desired sensor configuration. A revoked node loses access on its next request;
no key is ever returned after creation.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.datastructures import UploadFile as StarletteUploadFile

from app.core.config import settings
from app.core.limiter import limiter
from app.db.session import get_db
from app.models.models import (
    AnalysisJob, AttackEvent, AuditLog, Campaign, LabRun, MalwareSample, SensorNode,
    SensorTelemetry, Topology,
)
from app.services.file_analysis import (
    ENGINE_AEGIS,
    ENGINE_DETONATION,
    ENGINE_KRAKEN,
    delete_stored_sample,
    normalize_engines,
    run_analysis_job,
    store_upload,
)
from app.services.analysis_export import (
    CANONICALIZATION,
    INTEGRITY_SCHEMA,
    MAX_BUNDLE_JOBS,
    MAX_REPORT_EXPORT_BYTES,
    ReportExportError,
    build_analysis_bundle,
    build_analysis_diff,
    build_export_envelope,
    export_envelope_json,
    export_envelope_markdown,
    export_iocs_csv,
    export_iocs_stix,
    report_sha256,
    report_verdict,
    safe_export_filename,
)
from app.api.v1.endpoints.deps import require_permission
from app.core.rbac import role_of
from app.services.audit import record_audit
from app.api.pagination import set_pagination_headers

router = APIRouter(prefix="/ops", tags=["Operations"])


class CampaignCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    description: str = Field("", max_length=4000)
    status: str = Field("active", pattern=r"^(active|archived)$")
    fingerprint: Optional[str] = Field(None, max_length=128)


class SensorCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    site: str = Field("default", pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    config: Dict[str, Any] = Field(default_factory=dict)


class HeartbeatIn(BaseModel):
    applied_version: int = Field(0, ge=0)
    health: Dict[str, Any] = Field(default_factory=dict)


class TopologyCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    description: str = Field("", max_length=4000)
    spec: Dict[str, Any] = Field(default_factory=dict)


class LabRunCreate(BaseModel):
    scenario_id: str = Field(..., min_length=2, max_length=64)
    topology_id: Optional[int] = None
    mode: str = Field("shadow", pattern=r"^shadow$")


class LabRunFinish(BaseModel):
    status: str = Field("completed", pattern=r"^(completed|failed|aborted)$")
    evidence: Dict[str, Any] = Field(default_factory=dict)


class AnalysisBundleRequest(BaseModel):
    job_ids: List[str] = Field(..., min_length=2, max_length=MAX_BUNDLE_JOBS)


_MAX_VERDICT_FILTER_SCAN = 5000
_VERDICT_FILTER_PATTERN = (
    "^(|malicious|suspicious|clean|benign|unknown|indicators_observed|"
    "no_indicators_in_declared_checks|inconclusive)$"
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _signing_key() -> bytes:
    raw = (settings.SENSOR_CONFIG_SIGNING_KEY or settings.SECRET_KEY or "").encode()
    if len(raw) < 32:
        raise HTTPException(status_code=503, detail="Sensor signing key is not configured")
    return raw


def signed_config(node: SensorNode) -> Dict[str, Any]:
    payload = {
        "node_id": node.node_id,
        "version": int(node.config_version or 1),
        "config": node.config or {},
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    signature = hmac.new(_signing_key(), encoded, hashlib.sha256).hexdigest()
    return {**payload, "signature": signature}


def _node_out(node: SensorNode) -> Dict[str, Any]:
    return {
        "node_id": node.node_id,
        "name": node.name,
        "site": node.site,
        "status": node.status,
        "config_version": node.config_version,
        "applied_version": node.applied_version,
        "last_seen": node.last_seen.isoformat() if node.last_seen else None,
        "revoked": node.revoked_at is not None,
        "config": node.config or {},
    }


async def _node_or_404(db: AsyncSession, node_id: str) -> SensorNode:
    node = (await db.execute(select(SensorNode).where(SensorNode.node_id == node_id))).scalars().first()
    if node is None:
        raise HTTPException(status_code=404, detail="Sensor node not found")
    return node


async def _authenticate_node(node: SensorNode, raw_key: str) -> None:
    if node.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sensor node revoked")
    if not raw_key or not hmac.compare_digest(_hash_key(raw_key), node.key_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid sensor key")


@router.get("/summary")
async def summary(db: AsyncSession = Depends(get_db), _user=Depends(require_permission("ops:read"))):
    async def count(model):
        return int((await db.execute(select(func.count()).select_from(model))).scalar() or 0)

    nodes = (await db.execute(select(SensorNode))).scalars().all()
    return {
        "campaigns": await count(Campaign),
        "sensor_nodes": len(nodes),
        "sensor_nodes_online": len([n for n in nodes if n.status == "online"]),
        "sensor_nodes_revoked": len([n for n in nodes if n.revoked_at is not None]),
        "topologies": await count(Topology),
        "lab_runs": await count(LabRun),
        "samples": await count(MalwareSample),
        "analysis_jobs": await count(AnalysisJob),
    }


def _job_out(job: AnalysisJob) -> Dict[str, Any]:
    created_at = job.created_at
    expires_at = None
    if created_at is not None:
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        expires_at = (created_at + timedelta(days=settings.FILE_ANALYSIS_RETENTION_DAYS)).isoformat()
    return {
        "job_id": job.job_id, "sha256": job.sha256, "filename": job.filename,
        "size": job.size, "status": job.status, "report": job.report or {},
        "error": job.error,
        "created_at": created_at.isoformat() if created_at else None,
        "expires_at": expires_at,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
    }


@router.get("/runtime/vm-preflight")
async def runtime_vm_preflight(_user=Depends(require_permission("ops:read"))):
    """Read-only host readiness for VM-backed profiles (K3b)."""
    from app.services.vm_preflight import run_vm_preflight

    return run_vm_preflight()


@router.get("/backup-status")
async def backup_status(_user=Depends(require_permission("ops:read"))):
    """Read-only backup freshness, RPO age and failure/checksum validation."""
    from scripts.backup_status import evaluate_backup_status

    return evaluate_backup_status(
        settings.BACKUP_STATUS_FILE,
        rpo_target_seconds=settings.BACKUP_RPO_SECONDS,
    )


@router.get("/analysis-capabilities")
async def analysis_capabilities(_user=Depends(require_permission("ops:read"))):
    """Scan engines available on this deployment (drives the analysis UI)."""
    from app.services import static_triage
    from app.services.vm_preflight import run_vm_preflight

    det_configured = settings.detonation_configured()
    det_provider = settings.detonation_provider()
    aegis_configured = settings.aegis_total_configured()
    vm = run_vm_preflight()
    managed_profiles = {
        "runtime_implemented": bool(vm.get("runtime_implemented")),
        "host_ready": bool(vm.get("host_ready", vm.get("available"))),
        "reasons": list(vm.get("reasons") or []),
        "profiles": vm["profiles"],
        "provisioning": vm["provisioning"],
        "egress_policy": vm["egress_policy"],
        "snapshot_id": vm.get("snapshot_id"),
        "fallback": "none: static analysis stays available; no in-process sandbox fallback is provided",
    }
    dynamic_profile = vm["profiles"]["dynamic_analysis"]
    if det_configured:
        dynamic_reason = None
    elif det_provider == "native":
        dynamic_reason = (
            "Kraken native dynamic analysis is not available. "
            f"Managed VM profiles are not available on this host: {dynamic_profile['reason']}. "
            "No fallback to an in-process simulation or static mode is used."
        )
    else:
        dynamic_reason = (
            "Configure CAPEv2 (CAPE_URL) or a detonation worker (DETONATION_URL). "
            f"Managed VM profiles are not available on this host: {dynamic_profile['reason']}. "
            "No fallback to an in-process simulation or static mode is used."
        )
    default = [ENGINE_KRAKEN]
    if det_configured:
        default.append(ENGINE_DETONATION)
    return {
        "managed_vm_profiles": managed_profiles,
        "engines": [
            {
                "id": ENGINE_KRAKEN,
                "label": "Kraken static",
                "description": (
                    "Always-on local static triage: bounded C/C++ and script/source "
                    "checks, JSON/YAML/XML/CSS/SQL/batch/config parsers, PE/ELF/Mach-O "
                    "headers, PDF/OLE/OOXML/archive inspection, strings/IOC extraction, "
                    "explicit experimental risk scoring and candidate Sigma. "
                    "Samples are never executed or compiled."
                ),
                "available": bool(settings.FILE_ANALYSIS_ENABLED),
                "required": True,
                "reason": None if settings.FILE_ANALYSIS_ENABLED else "File analysis is disabled",
                "coverage": static_triage.capability_summary(),
            },
            {
                "id": ENGINE_AEGIS,
                "label": "Aegis deep static",
                "description": "Adds YARA, disassembly, PE/ELF/Mach-O/Office/PDF/archive parsers and deep IOC extraction. Static only, no execution.",
                "available": aegis_configured,
                "required": False,
                "reason": None if aegis_configured else "Set AEGIS_TOTAL_URL and AEGIS_TOTAL_KEY on Kraken",
            },
            {
                "id": ENGINE_DETONATION,
                "label": settings.detonation_label(),
                "description": (
                    "Runs the sample through Kraken's managed VM runtime contract "
                    "(isolated disposable guest, egress denied by default) or an explicitly "
                    "configured legacy external provider, and imports process tree, DNS history, "
                    "behaviour and ATT&CK techniques. The sample never runs in the web process "
                    "and there is no fallback to an in-process simulation or static mode."
                    if det_provider == "native"
                    else "Submits the sample to the explicitly configured external sandbox worker or CAPEv2 and imports process tree, DNS history, behaviour and ATT&CK techniques. This is not the managed VM profile and never falls back to an in-process simulation."
                ),
                "available": det_configured,
                "required": False,
                "reason": dynamic_reason,
                "managed_vm_profile": "dynamic_analysis",
                "managed_vm_status": dynamic_profile["status"],
                "managed_vm_reason": dynamic_profile["reason"],
            },
        ],
        "default": default,
        "limits": {
            "max_file_bytes": settings.FILE_ANALYSIS_MAX_BYTES,
        },
    }


@router.post(
    "/analysis-jobs",
    status_code=202,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {"type": "string", "format": "binary"},
                            "engines": {"type": "string"},
                        },
                    }
                }
            },
        }
    },
)
@limiter.limit(settings.RATE_LIMIT_DEFAULT)
async def create_analysis_job(
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin=Depends(require_permission("samples:upload")),
):
    # Auth and the rate limiter run before the multipart body is read.
    # Declaring File/Form fields makes FastAPI parse the body before
    # dependencies, so unauthenticated or over-limit requests would spool up
    # to 64 MiB. Parse the form here instead, after both checks have passed.
    if not settings.FILE_ANALYSIS_ENABLED:
        raise HTTPException(status_code=503, detail="File analysis is disabled")
    try:
        form = await request.form(max_files=1, max_fields=4)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid multipart upload")
    try:
        file = form.get("file")
        engines = form.get("engines")
        if not isinstance(file, StarletteUploadFile):
            raise HTTPException(status_code=422, detail="file is required")
        if engines is not None and not isinstance(engines, str):
            raise HTTPException(status_code=422, detail="engines must be a comma-separated list")
        requested: Optional[list[str]] = None
        if engines is not None:
            try:
                requested = normalize_engines(engines)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc))
            if ENGINE_AEGIS in requested and not settings.aegis_total_configured():
                raise HTTPException(status_code=400, detail="Aegis deep static engine is not configured")
            if ENGINE_DETONATION in requested and not settings.detonation_configured():
                detail = (
                    f"{settings.detonation_label()} is not available"
                    if settings.detonation_provider() == "native"
                    else f"{settings.detonation_label()} is not configured"
                )
                raise HTTPException(status_code=400, detail=detail)
        job_id = f"analysis-{uuid.uuid4().hex[:12]}"
        try:
            path, sha, size = await store_upload(file, job_id)
        except ValueError as exc:
            raise HTTPException(status_code=413, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Object storage unavailable: {exc}")
        upload_filename = (file.filename or "upload.bin")[:255]
    finally:
        await form.close()
    initial_report = {"requested_engines": requested} if requested is not None else {}
    job = AnalysisJob(
        job_id=job_id, sha256=sha,
        filename=upload_filename, size=size,
        storage_path=path, status="queued", report=initial_report,
    )
    db.add(job)
    try:
        await record_audit(
            db, actor=admin.username, actor_role=role_of(admin), action="analysis_job.create",
            target_type="analysis_job", target_id=job_id,
            detail={
                "sha256": sha,
                "filename": upload_filename[:120],
                "size": size,
                "engines": requested or [],
            },
        )
        await db.commit()
    except Exception:
        # Without the DB row the stored object is unreachable and retention
        # cannot find it; remove it before propagating the failure.
        try:
            await db.rollback()
        except Exception:
            pass
        await delete_stored_sample(path)
        raise
    await db.refresh(job)
    # Fast path for latency; the durable DB row plus worker lease is what
    # recovers the job if this process exits before the task starts or ends.
    asyncio.create_task(run_analysis_job(job.job_id))
    return _job_out(job)


@router.get("/analysis-jobs")
async def list_analysis_jobs(
    response: Response,
    offset: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=200),
    status_filter: str = Query(
        "", alias="status", max_length=24,
        pattern="^(|completed|failed|queued|running|deleted)$",
    ),
    verdict_filter: str = Query(
        "", alias="verdict", max_length=64, pattern=_VERDICT_FILTER_PATTERN,
    ),
    expiry: str = Query("", max_length=8, pattern="^(|active|soon|expired)$"),
    q: Optional[str] = Query(None, max_length=128),
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    """List analysis jobs with optional status, verdict, expiry and text filters.

    Pagination is declared in X-Total-Count/X-Page/X-Page-Size. Text ``q`` is
    matched literally (case-insensitive substring of filename, sha256 or job_id)
    and filters are applied before counting so the total always matches the
    filtered set.
    """
    filters = []
    if status_filter:
        filters.append(AnalysisJob.status == status_filter)
    retention_cutoff = _utcnow() - timedelta(days=settings.FILE_ANALYSIS_RETENTION_DAYS)
    if expiry == "expired":
        filters.append(AnalysisJob.created_at <= retention_cutoff)
    elif expiry == "active":
        filters.append(AnalysisJob.created_at > retention_cutoff)
    elif expiry == "soon":
        filters.append(and_(
            AnalysisJob.created_at > retention_cutoff,
            AnalysisJob.created_at <= retention_cutoff + timedelta(days=7),
        ))
    query_text = (q or "").strip()
    if query_text:
        escaped = query_text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        filters.append(or_(
            AnalysisJob.filename.ilike(pattern, escape="\\"),
            AnalysisJob.sha256.ilike(pattern, escape="\\"),
            AnalysisJob.job_id.ilike(pattern, escape="\\"),
        ))
    rows_stmt = select(AnalysisJob)
    if filters:
        rows_stmt = rows_stmt.where(*filters)
    ordered_stmt = rows_stmt.order_by(AnalysisJob.created_at.desc(), AnalysisJob.id.desc())
    if verdict_filter:
        # Bound the scan before loading reports into memory, then reject oversize scans.
        candidates = (await db.execute(
            ordered_stmt.limit(_MAX_VERDICT_FILTER_SCAN + 1)
        )).scalars().all()
        if len(candidates) > _MAX_VERDICT_FILTER_SCAN:
            raise HTTPException(
                status_code=422,
                detail="verdict filter is too broad; narrow it with status or q",
            )
        matched = [job for job in candidates if report_verdict(job.report) == verdict_filter]
        total = len(matched)
        rows = matched[offset:offset + limit]
    else:
        total_stmt = select(func.count(AnalysisJob.id))
        if filters:
            total_stmt = total_stmt.where(*filters)
        total = int((await db.execute(total_stmt)).scalar() or 0)
        rows = (await db.execute(ordered_stmt.offset(offset).limit(limit))).scalars().all()
    set_pagination_headers(response, total=total, offset=offset, limit=limit)
    return [_job_out(job) for job in rows]


@router.post("/analysis-jobs/export-bundle")
async def export_analysis_bundle(
    body: AnalysisBundleRequest,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_permission("data:read")),
):
    """Download up to 10 reports as a deterministic ZIP with manifest digests."""
    job_ids: List[str] = []
    seen: set[str] = set()
    for raw in body.job_ids:
        job_id = raw.strip() if isinstance(raw, str) else ""
        if not job_id or len(job_id) > 120:
            raise HTTPException(
                status_code=422,
                detail="job_ids must contain non-empty identifiers up to 120 characters",
            )
        if job_id in seen:
            raise HTTPException(status_code=422, detail="job_ids must be unique")
        seen.add(job_id)
        job_ids.append(job_id)
    jobs = []
    for job_id in job_ids:
        job = await _analysis_job_or_404(db, job_id)
        state_error = _analysis_export_state_error(job)
        if state_error:
            raise HTTPException(status_code=409, detail=f"{job_id}: {state_error}")
        jobs.append(job)
    try:
        bundle = build_analysis_bundle([_job_out(job) for job in jobs])
    except ReportExportError as exc:
        code = 413 if "size limit" in str(exc) else 422
        raise HTTPException(status_code=code, detail=f"Analysis bundle cannot be exported: {exc}")
    manifest = bundle["manifest"]
    manifest_digest = bundle["manifest_sha256"]
    await record_audit(
        db, actor=user.username, actor_role=role_of(user),
        action="analysis_job.export_bundle", target_type="analysis_job_bundle",
        target_id=f"bundle-{len(job_ids)}",
        detail={
            "count": len(job_ids),
            "job_ids": job_ids,
            "manifest_sha256": manifest_digest,
            "reports": [
                {"job_id": item["job_id"], "report_sha256": item["report_sha256"]}
                for item in manifest["jobs"]
            ],
        },
    )
    await db.commit()
    filename = f"kraken-analysis-bundle-{manifest_digest[:12]}.zip"
    return Response(
        content=bundle["content"],
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Kraken-Bundle-Manifest-SHA256": manifest_digest,
            "X-Kraken-Bundle-Count": str(len(job_ids)),
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.get("/analysis-jobs/{job_id}")
async def get_analysis_job(job_id: str, db: AsyncSession = Depends(get_db),
                           _user=Depends(require_permission("data:read"))):
    job = (await db.execute(
        select(AnalysisJob).where(AnalysisJob.job_id == job_id)
    )).scalars().first()
    if job is None:
        raise HTTPException(status_code=404, detail="Analysis job not found")
    return _job_out(job)


def _analysis_export_state_error(job: AnalysisJob) -> Optional[str]:
    if job.status == "deleted":
        return "Analysis job was deleted; no report is available"
    if job.status in ("queued", "running"):
        return f"Analysis job is not finished (status={job.status})"
    if not isinstance(job.report, dict) or not job.report:
        return "Analysis job has no report to export"
    return None


async def _analysis_job_or_404(db: AsyncSession, job_id: str) -> AnalysisJob:
    job = (await db.execute(
        select(AnalysisJob).where(AnalysisJob.job_id == job_id)
    )).scalars().first()
    if job is None:
        raise HTTPException(status_code=404, detail="Analysis job not found")
    return job


@router.get("/analysis-jobs/{job_id}/integrity")
async def analysis_job_integrity(
    job_id: str,
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    """Return the canonical report digest used to verify downloads in the UI."""
    job = await _analysis_job_or_404(db, job_id)
    state_error = _analysis_export_state_error(job)
    if state_error:
        raise HTTPException(status_code=409, detail=state_error)
    try:
        digest = report_sha256(job.report)
    except ReportExportError as exc:
        code = 413 if "size limit" in str(exc) else 422
        raise HTTPException(status_code=code, detail=f"Analysis report digest cannot be computed: {exc}")
    return {
        "schema": INTEGRITY_SCHEMA,
        "job_id": job.job_id,
        "sample_sha256": _text_hex(job.sha256),
        "algorithm": "sha256",
        "canonicalization": CANONICALIZATION,
        "report_sha256": digest,
    }


def _text_hex(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text if len(text) == 64 and all(ch in "0123456789abcdef" for ch in text) else ""


@router.get("/analysis-jobs/{job_id}/export")
async def export_analysis_job(
    job_id: str,
    format: str = Query("json", pattern="^(json|markdown|md|ioc-csv|stix)$"),
    db: AsyncSession = Depends(get_db),
    user=Depends(require_permission("data:read")),
):
    """Download one stored report as JSON, Markdown, IOC CSV or STIX 2.1."""
    job = await _analysis_job_or_404(db, job_id)
    state_error = _analysis_export_state_error(job)
    if state_error:
        raise HTTPException(status_code=409, detail=state_error)
    fmt = {"md": "markdown", "ioc-csv": "ioc-csv", "stix": "stix"}.get(format, format)
    if fmt not in ("json", "markdown", "ioc-csv", "stix"):
        fmt = "json"
    meta = _job_out(job)
    meta.pop("report", None)
    meta.pop("error", None)
    try:
        envelope = build_export_envelope(meta, job.report)
        digest = envelope["integrity"]["report_sha256"]
        if fmt == "markdown":
            content = export_envelope_markdown(envelope)
            media_type = "text/markdown"
        elif fmt == "ioc-csv":
            content = export_iocs_csv(envelope)
            media_type = "text/csv"
        elif fmt == "stix":
            content = export_iocs_stix(envelope)
            media_type = "application/stix+json"
        else:
            content = export_envelope_json(envelope)
            media_type = "application/json"
        if len(content.encode("utf-8")) > MAX_REPORT_EXPORT_BYTES * 2:
            raise ReportExportError("export output exceeds the size limit")
    except ReportExportError as exc:
        code = 413 if "size limit" in str(exc) else 422
        raise HTTPException(status_code=code, detail=f"Analysis report cannot be exported: {exc}")
    await record_audit(
        db, actor=user.username, actor_role=role_of(user), action="analysis_job.export",
        target_type="analysis_job", target_id=job.job_id,
        detail={
            "format": fmt,
            "sha256": job.sha256,
            "report_sha256": digest,
            "schema": envelope["schema"],
        },
    )
    await db.commit()
    filename = safe_export_filename(job.job_id, fmt)
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Kraken-Report-SHA256": digest,
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.get("/analysis-jobs/{job_id}/compare/{other_job_id}")
async def compare_analysis_jobs(
    job_id: str,
    other_job_id: str,
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    """Compare two finished analysis jobs without exposing sample binaries."""
    left = await _analysis_job_or_404(db, job_id)
    right = await _analysis_job_or_404(db, other_job_id)
    for job in (left, right):
        state_error = _analysis_export_state_error(job)
        if state_error:
            raise HTTPException(status_code=409, detail=f"{job.job_id}: {state_error}")
    try:
        return build_analysis_diff(_job_out(left), _job_out(right))
    except ReportExportError as exc:
        raise HTTPException(status_code=422, detail=f"Analysis reports cannot be compared: {exc}")


@router.delete("/analysis-jobs/{job_id}")
async def delete_analysis_job(job_id: str, db: AsyncSession = Depends(get_db),
                              admin=Depends(require_permission("samples:delete"))):
    job = (await db.execute(
        select(AnalysisJob).where(AnalysisJob.job_id == job_id)
    )).scalars().first()
    if job is None:
        raise HTTPException(status_code=404, detail="Analysis job not found")
    removed = await delete_stored_sample(job.storage_path)
    if not removed:
        raise HTTPException(status_code=500, detail="Sample deletion could not be verified")
    job.storage_path = None
    job.status = "deleted"
    job.report = {"deleted": True}
    job.finished_at = _utcnow()
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="analysis_job.delete",
        target_type="analysis_job", target_id=job.job_id, detail={"sha256": job.sha256},
    )
    await db.commit()
    return {"status": "deleted", "job_id": job.job_id, "verified": True}


@router.get("/campaigns")
async def list_campaigns(
    response: Response,
    offset: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("ops:read")),
):
    """List campaigns; pagination declared in X-Total-Count/X-Page/X-Page-Size."""
    total = int((await db.execute(select(func.count(Campaign.id)))).scalar() or 0)
    rows = (await db.execute(
        select(Campaign).order_by(Campaign.created_at.desc()).offset(offset).limit(limit)
    )).scalars().all()
    set_pagination_headers(response, total=total, offset=offset, limit=limit)
    return [{
        "id": row.id, "name": row.name, "description": row.description,
        "status": row.status, "fingerprint": row.fingerprint,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    } for row in rows]


@router.post("/campaigns", status_code=201)
async def create_campaign(payload: CampaignCreate, db: AsyncSession = Depends(get_db),
                          admin=Depends(require_permission("ops:manage"))):
    campaign = Campaign(**payload.model_dump())
    db.add(campaign)
    try:
        await db.flush()
        await record_audit(
            db, actor=admin.username, actor_role=role_of(admin), action="campaign.create",
            target_type="campaign", target_id=str(campaign.id), detail={"name": payload.name[:128]},
        )
        await db.commit()
    except Exception:
        await db.rollback()
        raise HTTPException(status_code=409, detail="Campaign name already exists")
    await db.refresh(campaign)
    return {"id": campaign.id, "name": campaign.name, "status": campaign.status}


@router.get("/sensors")
async def list_sensors(
    response: Response,
    offset: int = Query(0, ge=0),
    limit: int = Query(500, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("ops:read")),
):
    """List sensor nodes; pagination declared in X-Total-Count/X-Page/X-Page-Size."""
    total = int((await db.execute(select(func.count(SensorNode.id)))).scalar() or 0)
    rows = (await db.execute(
        select(SensorNode).order_by(SensorNode.created_at.desc())
        .offset(offset).limit(limit)
    )).scalars().all()
    set_pagination_headers(response, total=total, offset=offset, limit=limit)
    return [_node_out(node) for node in rows]


@router.post("/sensors", status_code=201)
async def create_sensor(payload: SensorCreate, db: AsyncSession = Depends(get_db),
                        admin=Depends(require_permission("ops:manage"))):
    raw_key = f"ks_{secrets.token_urlsafe(32)}"
    node = SensorNode(
        node_id=f"node-{uuid.uuid4().hex[:12]}",
        name=payload.name,
        site=payload.site,
        status="pending",
        key_hash=_hash_key(raw_key),
        config=payload.config,
        config_version=1,
    )
    db.add(node)
    await db.flush()
    # The key is never written to the audit trail: only the node metadata is.
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="sensor.create",
        target_type="sensor", target_id=node.node_id,
        detail={"name": payload.name[:128], "site": payload.site},
    )
    await db.commit()
    await db.refresh(node)
    # Returned exactly once. The database only contains the hash.
    return {**_node_out(node), "sensor_key": raw_key}


@router.get("/sensors/telemetry")
async def sensor_fleet_telemetry(
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("ops:read")),
):
    """Latest runner telemetry per sensor node (K3).

    Shows listener state and reason, connections, ingest success/drops, peak
    ingest latency and last error.  A node that stopped reporting is marked
    ``stale``; a known sensor missing from the profile (or the report) is
    listed as ``disabled`` so an off sensor is never silent.
    """
    now = datetime.now(timezone.utc)
    stale_after = int(settings.SENSOR_TELEMETRY_STALE_S)
    rows = (await db.execute(
        select(SensorTelemetry).order_by(SensorTelemetry.node_id, SensorTelemetry.sensor)
    )).scalars().all()
    nodes: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        node = nodes.get(row.node_id)
        if node is None:
            reported = row.reported_at
            if reported is not None and reported.tzinfo is None:
                reported = reported.replace(tzinfo=timezone.utc)
            age = max(0.0, (now - reported).total_seconds()) if reported else None
            node = {
                "node_id": row.node_id,
                "profile": row.profile,
                "version": row.version,
                "reported_at": reported.isoformat() if reported else None,
                "age_seconds": round(age, 1) if age is not None else None,
                "status": "online" if (age is not None and age <= stale_after) else "stale",
                "enabled": [],
                "sensors": [],
            }
            nodes[row.node_id] = node
        if row.enabled:
            node["enabled"].append(row.sensor)
        node_stale = node["status"] == "stale"
        reason = row.listener_reason or (None if row.enabled else "not in profile")
        if row.enabled and node_stale and not reason:
            reason = "telemetry stale"
        node["sensors"].append({
            "sensor": row.sensor,
            "listener_up": bool(row.listener_up),
            "node_status": node["status"],
            "status": (
                "disabled" if not row.enabled
                else ("stale" if node_stale else ("listening" if row.listener_up else "down"))
            ),
            "reason": reason,
            "connections": row.connections,
            "events_ingested": row.events_ingested,
            "events_dropped": row.events_dropped,
            "last_event_at": row.last_event_at.isoformat() if row.last_event_at else None,
            "last_ingest_at": row.last_ingest_at.isoformat() if row.last_ingest_at else None,
            "last_error": row.last_error,
            "ingest_latency_seconds": row.ingest_latency_seconds,
            "max_ingest_latency_seconds": row.max_ingest_latency_seconds,
        })
    for node in nodes.values():
        reported_sensors = {item["sensor"] for item in node["sensors"]}
        node["enabled"].sort()
        for name in ("ssh", "http", "ftp", "telnet", "smb", "rdp", "smtp", "mysql", "redis"):
            if name in reported_sensors:
                continue
            # Sensors the runner never reported get null counters: zero would
            # invent measurements that were not observed.
            node["sensors"].append({
                "sensor": name, "listener_up": False, "status": "disabled",
                "node_status": node["status"],
                "reason": "not in profile", "connections": None, "events_ingested": None,
                "events_dropped": None, "last_event_at": None, "last_ingest_at": None,
                "last_error": None, "ingest_latency_seconds": None,
                "max_ingest_latency_seconds": None,
            })
        node["sensors"].sort(key=lambda item: item["sensor"])
    return {
        "stale_after_s": stale_after,
        "nodes": [nodes[key] for key in sorted(nodes)],
    }


@router.get("/sensors/{node_id}/config")
async def sensor_config(node_id: str, x_sensor_key: str = Header("", alias="X-Sensor-Key"),
                        db: AsyncSession = Depends(get_db)):
    node = await _node_or_404(db, node_id)
    await _authenticate_node(node, x_sensor_key)
    return signed_config(node)


@router.post("/sensors/{node_id}/heartbeat")
async def sensor_heartbeat(node_id: str, payload: HeartbeatIn,
                           x_sensor_key: str = Header("", alias="X-Sensor-Key"),
                           db: AsyncSession = Depends(get_db)):
    node = await _node_or_404(db, node_id)
    await _authenticate_node(node, x_sensor_key)
    node.last_seen = _utcnow()
    node.applied_version = payload.applied_version
    node.status = "online" if payload.applied_version >= node.config_version else "degraded"
    # Health is intentionally not persisted in a free-form column: the node
    # already has an explicit applied version and last_seen, which are the two
    # facts the UI needs to distinguish desired from applied.
    await db.commit()
    return {"status": node.status, "desired": signed_config(node),
            "applied_version": node.applied_version, "health": payload.health}


@router.post("/sensors/{node_id}/revoke")
async def revoke_sensor(node_id: str, db: AsyncSession = Depends(get_db),
                        admin=Depends(require_permission("ops:manage"))):
    node = await _node_or_404(db, node_id)
    node.revoked_at = _utcnow()
    node.status = "revoked"
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="sensor.revoke",
        target_type="sensor", target_id=node.node_id,
    )
    await db.commit()
    return {"status": "revoked", "node_id": node.node_id}


@router.get("/topologies")
async def list_topologies(
    response: Response,
    offset: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("ops:read")),
):
    """List topologies; pagination declared in X-Total-Count/X-Page/X-Page-Size."""
    total = int((await db.execute(select(func.count(Topology.id)))).scalar() or 0)
    rows = (await db.execute(
        select(Topology).order_by(Topology.created_at.desc()).offset(offset).limit(limit)
    )).scalars().all()
    set_pagination_headers(response, total=total, offset=offset, limit=limit)
    return [{
        "id": row.id, "name": row.name, "description": row.description,
        "spec": row.spec or {}, "active": row.active,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    } for row in rows]


@router.post("/topologies", status_code=201)
async def create_topology(payload: TopologyCreate, db: AsyncSession = Depends(get_db),
                          admin=Depends(require_permission("ops:manage"))):
    topology = Topology(**payload.model_dump(), active=True)
    db.add(topology)
    try:
        await db.flush()
        await record_audit(
            db, actor=admin.username, actor_role=role_of(admin), action="topology.create",
            target_type="topology", target_id=str(topology.id), detail={"name": payload.name[:128]},
        )
        await db.commit()
    except Exception:
        await db.rollback()
        raise HTTPException(status_code=409, detail="Topology name already exists")
    await db.refresh(topology)
    return {"id": topology.id, "name": topology.name}


@router.get("/lab-runs")
async def list_lab_runs(
    response: Response,
    offset: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    """List lab runs; pagination declared in X-Total-Count/X-Page/X-Page-Size."""
    total = int((await db.execute(select(func.count(LabRun.id)))).scalar() or 0)
    rows = (await db.execute(
        select(LabRun).order_by(LabRun.started_at.desc()).offset(offset).limit(limit)
    )).scalars().all()
    set_pagination_headers(response, total=total, offset=offset, limit=limit)
    return [{
        "run_id": row.run_id, "scenario_id": row.scenario_id, "mode": row.mode,
        "status": row.status, "topology_id": row.topology_id, "evidence": row.evidence or {},
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "finished_at": row.finished_at.isoformat() if row.finished_at else None,
    } for row in rows]


@router.post("/lab-runs", status_code=201)
async def create_lab_run(payload: LabRunCreate, db: AsyncSession = Depends(get_db),
                         admin=Depends(require_permission("lab:control"))):
    if payload.topology_id is not None:
        topology = (await db.execute(select(Topology).where(Topology.id == payload.topology_id))).scalars().first()
        if topology is None:
            raise HTTPException(status_code=404, detail="Topology not found")
    run = LabRun(
        run_id=f"lab-{uuid.uuid4().hex[:12]}",
        topology_id=payload.topology_id,
        scenario_id=payload.scenario_id,
        mode="shadow",  # 4.2 ships shadow runs only; active mode is out of scope.
        status="running",
        evidence={},
    )
    db.add(run)
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="lab_run.create",
        target_type="lab_run", target_id=run.run_id,
        detail={"scenario_id": payload.scenario_id[:64], "topology_id": payload.topology_id},
    )
    await db.commit()
    await db.refresh(run)
    return {"run_id": run.run_id, "mode": run.mode, "status": run.status}


@router.post("/lab-runs/{run_id}/finish")
async def finish_lab_run(run_id: str, payload: LabRunFinish, db: AsyncSession = Depends(get_db),
                         admin=Depends(require_permission("lab:control"))):
    run = (await db.execute(select(LabRun).where(LabRun.run_id == run_id))).scalars().first()
    if run is None:
        raise HTTPException(status_code=404, detail="Lab run not found")
    if run.mode != "shadow":
        raise HTTPException(status_code=409, detail="Only shadow runs can be finished here")
    run.status = payload.status
    run.evidence = payload.evidence
    run.finished_at = _utcnow()
    await record_audit(
        db, actor=admin.username, actor_role=role_of(admin), action="lab_run.finish",
        target_type="lab_run", target_id=run.run_id, detail={"status": payload.status},
    )
    await db.commit()
    return {"run_id": run.run_id, "status": run.status}


@router.get("/samples")
async def list_samples(
    response: Response,
    sha256: Optional[str] = Query(None, max_length=64),
    sensor_type: Optional[str] = Query(None, max_length=32),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("data:read")),
):
    """List malware samples; pagination declared in X-Total-Count/X-Page/X-Page-Size."""
    query = select(MalwareSample, AttackEvent.sensor_type).join(
        AttackEvent, AttackEvent.id == MalwareSample.event_id)
    count_query = select(func.count(MalwareSample.id)).join(
        AttackEvent, AttackEvent.id == MalwareSample.event_id)
    if sha256:
        query = query.where(MalwareSample.sha256 == sha256)
        count_query = count_query.where(MalwareSample.sha256 == sha256)
    if sensor_type:
        query = query.where(AttackEvent.sensor_type == sensor_type)
        count_query = count_query.where(AttackEvent.sensor_type == sensor_type)
    total = int((await db.execute(count_query)).scalar() or 0)
    rows = (await db.execute(
        query.order_by(MalwareSample.timestamp.desc()).offset(offset).limit(limit)
    )).all()
    set_pagination_headers(response, total=total, offset=offset, limit=limit)
    # `path` is deliberately absent: the Aegis UI and Kraken overview must not
    # expose a filesystem location of captured malware.
    return [{
        "id": sample.id, "event_id": sample.event_id, "filename": sample.filename,
        "sha256": sample.sha256, "size": sample.size, "sensor_type": sensor,
        "timestamp": sample.timestamp.isoformat() if sample.timestamp else None,
    } for sample, sensor in rows]


@router.get("/audit")
async def list_audit(
    response: Response,
    action: Optional[str] = Query(None, max_length=64),
    actor: Optional[str] = Query(None, max_length=64),
    outcome: Optional[str] = Query(None, max_length=16),
    offset: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _admin=Depends(require_permission("audit:read")),
):
    """Read the audit trail (admin only); pagination in X-Total-Count headers."""
    conditions = []
    if action:
        conditions.append(AuditLog.action == action)
    if actor:
        conditions.append(AuditLog.actor == actor)
    if outcome:
        conditions.append(AuditLog.outcome == outcome)
    count_query = select(func.count(AuditLog.id))
    query = select(AuditLog)
    for condition in conditions:
        count_query = count_query.where(condition)
        query = query.where(condition)
    total = int((await db.execute(count_query)).scalar() or 0)
    rows = (await db.execute(
        query.order_by(AuditLog.occurred_at.desc(), AuditLog.id.desc())
        .offset(offset).limit(limit)
    )).scalars().all()
    set_pagination_headers(response, total=total, offset=offset, limit=limit)
    return [{
        "id": row.id,
        "occurred_at": row.occurred_at.isoformat() if row.occurred_at else None,
        "actor": row.actor,
        "actor_role": row.actor_role,
        "action": row.action,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "outcome": row.outcome,
        "detail": row.detail or {},
    } for row in rows]


@router.get("/storage")
async def storage_overview(
    db: AsyncSession = Depends(get_db),
    _user=Depends(require_permission("ops:read")),
):
    """Read-only storage usage, quota, next expiries and last retention cycle."""
    from app.services.retention import storage_status

    return await storage_status(db)
