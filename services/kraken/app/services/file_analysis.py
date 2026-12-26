"""Asynchronous file intelligence for uploaded files and ZIP archives.

Static analysis is always bounded and local. Samples are stored through the
object-store abstraction (local volume or S3/MinIO), and each job has its own
key. A background worker claims queued/running jobs with a Redis lease, so a
process restart does not leave a job stranded. An optional external detonator
can add process tree and DNS history; without it the report says static-only.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import threading
import uuid
import weakref
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import UploadFile
from loguru import logger
from sqlalchemy import select, update

from app.core.config import settings
from app.db.session import AsyncSessionLocal
from app.models.models import AnalysisJob
from app.services import object_store, static_triage
from app.services.detonation import DetonationError, detonate_sample
from app.services.aegis_ingest import enqueue_detonation_event
from app.services.aegis_scan import AegisScanError, scan_with_aegis

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
_URL = re.compile(r"https?://[^\s\"'<>]{4,512}", re.I)
_SHA256 = re.compile(r"\b[a-f0-9]{64}\b", re.I)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w.-]+\.[a-z]{2,24}\b", re.I)

_STATIC_LIMITATION = (
    "static-only: no process tree or DNS history; configure DETONATION_URL "
    "to import behaviour from an isolated detonator"
)

ENGINE_KRAKEN = "kraken"
ENGINE_AEGIS = "aegis"
ENGINE_DETONATION = "detonation"
ALLOWED_ENGINES = frozenset({ENGINE_KRAKEN, ENGINE_AEGIS, ENGINE_DETONATION})


def default_engines() -> list[str]:
    """Legacy default: Kraken static plus detonation only when configured."""
    engines = [ENGINE_KRAKEN]
    if settings.DETONATION_ENABLED:
        engines.append(ENGINE_DETONATION)
    return engines


def normalize_engines(raw: Any) -> list[str]:
    """Validate a requested engine list; Kraken static is always required."""
    if raw is None:
        return default_engines()
    if isinstance(raw, str):
        items = [part.strip().lower() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, (list, tuple)):
        items = [str(part).strip().lower() for part in raw if str(part).strip()]
    else:
        raise ValueError("engines must be a comma-separated list")
    unknown = [item for item in items if item not in ALLOWED_ENGINES]
    if unknown:
        raise ValueError(f"unknown scan engine: {unknown[0]}")
    deduped: list[str] = []
    for item in items:
        if item not in deduped:
            deduped.append(item)
    if not deduped:
        raise ValueError("at least one scan engine is required")
    if ENGINE_KRAKEN not in deduped:
        raise ValueError("Kraken static is the required base engine")
    return deduped


def storage_dir() -> str:
    return object_store.local_root()


async def store_upload(upload: UploadFile, job_id: Optional[str] = None) -> tuple[str, str, int]:
    return await object_store.store_upload(upload, job_id or uuid.uuid4().hex)


async def delete_stored_sample(path: Optional[str]) -> bool:
    return await object_store.delete_stored_sample(path)


def _indicators(raw: bytes) -> Dict[str, list[str]]:
    text = "\n".join(
        part.decode("utf-8", "replace")
        for part in re.findall(rb"[ -~]{4,}", raw[:8 * 1024 * 1024])[:20000]
    )
    values: Dict[str, set[str]] = {"ips": set(), "domains": set(), "urls": set(),
                                   "sha256": set(), "emails": set()}
    for match in _IP.findall(text):
        values["ips"].add(match)
    for match in _DOMAIN.findall(text):
        if match.lower().endswith((".exe", ".dll", ".bin", ".txt", ".csv", ".zip")):
            continue
        values["domains"].add(match)
    for match in _URL.findall(text):
        values["urls"].add(match)
    for match in _SHA256.findall(text):
        values["sha256"].add(match.lower())
    for match in _EMAIL.findall(text):
        values["emails"].add(match)
    return {key: sorted(items)[:200] for key, items in values.items()}


def _zip_manifest(path: str) -> list[dict[str, Any]]:
    if not zipfile.is_zipfile(path):
        return []
    entries: list[dict[str, Any]] = []
    total = 0
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist()[:500]:
                name = os.path.normpath(info.filename)
                if name.startswith("..") or os.path.isabs(name):
                    continue
                total += max(0, int(info.file_size or 0))
                if total > settings.MALWARE_MAX_SESSION_BYTES:
                    break
                entries.append({"name": name[:512], "size": int(info.file_size or 0),
                                "compressed_size": int(info.compress_size or 0)})
    except (OSError, zipfile.BadZipFile):
        return []
    return entries


def _candidate_sigma(sha: str, filename: str, indicators: Dict[str, list[str]]) -> str:
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", filename or "sample")[:80]
    domains = indicators.get("domains", [])[:5]
    lines = [
        "title: Kraken candidate file indicator",
        f"id: kraken-candidate-{sha[:12]}",
        "status: experimental",
        "description: Generated from bounded static analysis; requires analyst review.",
        "logsource:",
        "  product: kraken",
        "detection:",
        "  selection:",
        f"    file_name|endswith: \"{safe_name}\"",
    ]
    if domains:
        lines += ["  network:", "    dst_domain|contains:"]
        lines += [f"      - \"{domain}\"" for domain in domains]
        lines += ["  condition: selection or network"]
    else:
        lines += ["  condition: selection"]
    lines += [
        "falsepositives:",
        "  - Legitimate file with the same name",
        "level: low",
        "tags:",
        "  - attack.t1204",
    ]
    return "\n".join(lines) + "\n"


def _error_analysis_report(
    filename: str,
    sha256: str,
    size: int,
    message: str,
    *,
    requested: Optional[list[str]] = None,
) -> Dict[str, Any]:
    """Structured report for an analysis failure; never a no-indicator result."""
    text = str(message or "analysis failed")[:500]
    triage = static_triage.make_error_report(
        text, filename=filename, file_type="binary", sha256=sha256 or "", size=int(size or 0)
    )
    triage["tool"] = {"name": static_triage.TOOL_NAME, "version": settings.APP_VERSION}
    report: Dict[str, Any] = {
        "filename": (filename or "")[:255],
        "sha256": sha256 or "",
        "size": int(size or 0),
        "file_type": triage.get("file_type", "binary"),
        "analysis_status": "error",
        "verdict": "inconclusive",
        "verdict_reason": triage["verdict_reason"],
        "confidence": "low",
        "confidence_reason": triage["confidence_reason"],
        "static_triage": triage,
        "coverage": triage["coverage"],
        "zip_entries": [],
        "iocs": {"ips": [], "domains": [], "urls": [], "sha256": [], "emails": []},
        "process_tree": [],
        "dns_history": [],
        "candidate_sigma": "",
        "provenance": "static-only; static triage error; no execution, network or sandbox detonation",
        "limitations": [f"static triage error: {text}", _STATIC_LIMITATION],
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "error": text,
        "engine": triage["engine"],
        "detonation": {"status": "not_run"},
    }
    if requested is not None:
        report["requested_engines"] = requested
    return report


def analyze_sample(path: str, filename: str) -> Dict[str, Any]:
    """Pure, bounded static analysis. Never executes the sample."""
    st = os.stat(path)
    max_prefix = settings.FILE_ANALYSIS_MAX_BYTES + 1
    digest = hashlib.sha256()
    chunks: list[bytes] = []
    kept = 0
    # Hash the complete stored sample while retaining only the bounded prefix
    # needed by the bounded static triage.  Hashing only the prefix would give
    # a wrong SHA-256 for samples larger than FILE_ANALYSIS_MAX_BYTES.
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            if kept < max_prefix:
                part = chunk[: max_prefix - kept]
                chunks.append(part)
                kept += len(part)
    raw = b"".join(chunks)
    sha = digest.hexdigest()
    try:
        indicators = _indicators(raw)
        triage = static_triage.triage_sample(
            raw, filename, indicators, sha256=sha, size=st.st_size
        )
    except Exception as exc:
        logger.exception("Static triage failed for %s", filename)
        return _error_analysis_report(
            filename, sha, st.st_size, f"{type(exc).__name__}: {exc}"
        )
    triage["tool"] = {"name": static_triage.TOOL_NAME, "version": settings.APP_VERSION}
    triage["engine"] = triage.get("engine") or {
        "name": static_triage.TOOL_NAME,
        "version": static_triage.ENGINE_VERSION,
    }
    if str(triage.get("file_type", "")).startswith("source_"):
        # C/C++ identifiers such as ``calc.add`` are not domains: for source
        # files keep only domains extracted from string literals by the triage.
        allowed_domains = set((triage.get("network_literals") or {}).get("domains") or [])
        indicators["domains"] = sorted(
            domain for domain in indicators.get("domains", []) if domain in allowed_domains
        )
    limitations = [_STATIC_LIMITATION]
    if triage["status"] != "complete":
        limitations.insert(0, f"static triage {triage['status']}: {triage['verdict_reason']}")
    limitations.extend(triage.get("unknowns") or [])
    return {
        "filename": filename[:255],
        "sha256": sha,
        "size": st.st_size,
        "file_type": triage["file_type"],
        # K4: analysis state and technical judgment stay separate fields.
        "analysis_status": triage["status"],
        "verdict": triage["verdict"],
        "verdict_reason": triage["verdict_reason"],
        "confidence": triage["confidence"],
        "confidence_reason": triage["confidence_reason"],
        "static_triage": triage,
        "engine": triage.get("engine"),
        "coverage": triage["coverage"],
        "zip_entries": _zip_manifest(path),
        "iocs": indicators,
        "process_tree": [],
        "dns_history": [],
        "candidate_sigma": _candidate_sigma(sha, filename, indicators),
        "provenance": "static-only; no execution, network or sandbox detonation",
        "limitations": limitations,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "error": triage.get("error"),
    }


def _merge_iocs(base: Dict[str, list[str]], extra: Dict[str, Any]) -> Dict[str, list[str]]:
    merged = {key: set(base.get(key) or []) for key in ("ips", "domains", "urls", "sha256", "emails")}
    for key in merged:
        values = extra.get(key) if isinstance(extra, dict) else None
        if isinstance(values, list):
            merged[key].update(str(value)[:512] for value in values if str(value).strip())
    return {key: sorted(values)[:200] for key, values in merged.items()}


def _merge_detonation(report: Dict[str, Any], detonation: Dict[str, Any]) -> Dict[str, Any]:
    report["process_tree"] = detonation.get("process_tree") or []
    report["dns_history"] = detonation.get("dns_history") or []
    report["iocs"] = _merge_iocs(report.get("iocs") or {}, detonation.get("iocs") or {})
    report["mitre"] = detonation.get("mitre") or []
    report["behavior"] = detonation.get("behavior") or []
    report["detonation"] = {
        "status": detonation.get("status"),
        "verdict": detonation.get("verdict"),
        "score": detonation.get("score"),
        "provenance": detonation.get("provenance"),
    }
    provenance = str(detonation.get("provenance") or "detonation:http")
    aegis = report.get("aegis") if isinstance(report.get("aegis"), dict) else {}
    prefix = "static+aegis-static+" if aegis.get("status") == "completed" else "static+"
    report["provenance"] = f"{prefix}{provenance}"
    report["confidence"] = "medium" if detonation.get("verdict") in ("malicious", "suspicious") else "low"
    report["limitations"] = []
    return report


async def _get_lock_client():
    try:
        from app.db.redis import get_redis
        return await get_redis()
    except Exception:
        return None


_ANALYSIS_SEMAPHORES: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, tuple[int, asyncio.Semaphore]]" = weakref.WeakKeyDictionary()


def _analysis_semaphore() -> asyncio.Semaphore:
    """One bounded execution semaphore per event loop (per process)."""
    loop = asyncio.get_running_loop()
    limit = max(1, int(settings.FILE_ANALYSIS_MAX_CONCURRENT))
    cached = _ANALYSIS_SEMAPHORES.get(loop)
    if cached is None or cached[0] != limit:
        cached = (limit, asyncio.Semaphore(limit))
        _ANALYSIS_SEMAPHORES[loop] = cached
    return cached[1]


_ANALYSIS_EXECUTORS: dict[int, ThreadPoolExecutor] = {}
_ANALYSIS_EXECUTORS_LOCK = threading.Lock()


def _analysis_executor() -> ThreadPoolExecutor:
    """Worker pool bounded by the same limit as the async semaphore.

    A timed-out ``wait_for`` cannot stop a running analysis thread. Bounding
    the pool itself keeps abandoned threads from exceeding the configured
    concurrency (and memory) when jobs time out.
    """
    limit = max(1, int(settings.FILE_ANALYSIS_MAX_CONCURRENT))
    with _ANALYSIS_EXECUTORS_LOCK:
        executor = _ANALYSIS_EXECUTORS.get(limit)
        if executor is None:
            executor = ThreadPoolExecutor(
                max_workers=limit, thread_name_prefix="kraken-analysis"
            )
            _ANALYSIS_EXECUTORS[limit] = executor
        return executor


async def run_analysis_job(
    job_id: str,
    session_factory=AsyncSessionLocal,
    lock_client=None,
) -> bool:
    """Run one job under the concurrency bound and a Redis lease."""
    async with _analysis_semaphore():
        return await _run_analysis_job_locked(job_id, session_factory, lock_client)


async def _run_analysis_job_locked(
    job_id: str,
    session_factory=AsyncSessionLocal,
    lock_client=None,
) -> bool:
    """Run one job under a Redis lease. False means another worker owns it."""
    lock = lock_client if lock_client is not None else await _get_lock_client()
    lock_key = f"kraken:analysis:lock:{job_id}"
    acquired = False
    if lock is not None:
        try:
            # The lease must outlive static analysis *and* the optional
            # detonator, otherwise a second worker can claim the same job
            # while the first is still waiting for a 120 s detonation.
            lease = int(settings.FILE_ANALYSIS_TIMEOUT_S) + 30
            if settings.DETONATION_ENABLED:
                lease += int(settings.DETONATION_TIMEOUT_S)
            if settings.aegis_total_configured():
                lease += int(settings.AEGIS_TOTAL_TIMEOUT_S)
            acquired = bool(await lock.set(lock_key, "1", nx=True, ex=max(60, lease)))
        except Exception:
            acquired = False
        if not acquired:
            return False
    try:
        async with session_factory() as db:
            job = (await db.execute(
                select(AnalysisJob).where(AnalysisJob.job_id == job_id)
            )).scalars().first()
            if job is None or job.status == "deleted" or job.status == "completed":
                return True
            if not settings.FILE_ANALYSIS_ENABLED:
                await db.execute(
                    update(AnalysisJob)
                    .where(AnalysisJob.job_id == job_id, AnalysisJob.status != "deleted")
                    .values(
                        status="failed",
                        error="file analysis is disabled by FILE_ANALYSIS_ENABLED",
                        finished_at=datetime.now(timezone.utc),
                    )
                )
                await db.commit()
                return True
            meta = job.report if isinstance(job.report, dict) else {}
            legacy_engines = "requested_engines" not in meta
            try:
                requested = normalize_engines(None if legacy_engines else meta.get("requested_engines"))
            except ValueError:
                requested = default_engines()
            claimed = await db.execute(
                update(AnalysisJob)
                .where(
                    AnalysisJob.job_id == job_id,
                    AnalysisJob.status.notin_(("deleted", "completed")),
                )
                .values(status="running")
            )
            await db.commit()
            if not claimed.rowcount:
                return True
            try:
                await db.refresh(job)
                await db.commit()  # end the read transaction before analysis
            except Exception:
                await db.rollback()
                return True
            if not job.storage_path:
                await db.execute(
                    update(AnalysisJob)
                    .where(AnalysisJob.job_id == job_id, AnalysisJob.status != "deleted")
                    .values(
                        status="failed",
                        error="stored sample is missing",
                        finished_at=datetime.now(timezone.utc),
                    )
                )
                await db.commit()
                return True
            final_status = "failed"
            final_error: Optional[str] = "analysis failed"
            final_report = job.report
            try:
                loop = asyncio.get_running_loop()
                async with object_store.materialize(job.storage_path) as local_path:
                    report = await asyncio.wait_for(
                        loop.run_in_executor(
                            _analysis_executor(), analyze_sample, local_path, job.filename
                        ),
                        timeout=settings.FILE_ANALYSIS_TIMEOUT_S,
                    )
                    report["requested_engines"] = requested
                    static_error = report.get("analysis_status") == "error"
                    aegis_ok = False
                    if ENGINE_AEGIS in requested and not static_error:
                        try:
                            aegis_report = await scan_with_aegis(
                                local_path, job.filename, report["sha256"]
                            )
                            report["aegis"] = aegis_report
                            if aegis_report.get("iocs"):
                                report["iocs"] = _merge_iocs(
                                    report.get("iocs") or {}, aegis_report["iocs"]
                                )
                            aegis_ok = True
                        except AegisScanError as exc:
                            logger.warning("Aegis deep static failed for %s: %s", job_id, exc)
                            report["aegis"] = {"status": "failed", "reason": str(exc)[:500]}
                        except Exception as exc:
                            logger.exception("Aegis deep static crashed for %s", job_id)
                            report["aegis"] = {
                                "status": "failed",
                                "reason": f"Aegis deep static failed: {type(exc).__name__}",
                            }
                    if ENGINE_DETONATION in requested and not static_error:
                        if settings.DETONATION_ENABLED:
                            try:
                                detonation = await detonate_sample(
                                    local_path, job.filename, report["sha256"]
                                )
                                if detonation.get("status") == "completed":
                                    _merge_detonation(report, detonation)
                                else:
                                    report["detonation"] = detonation
                                    report["limitations"] = [
                                        f"static-only: detonation {detonation.get('status')}"
                                    ]
                            except DetonationError as exc:
                                logger.warning("Detonation failed for %s: %s", job_id, exc)
                                report["detonation"] = {"status": "failed", "reason": str(exc)[:500]}
                                report["limitations"] = [f"static-only: detonation failed: {exc}"]
                        else:
                            report["detonation"] = {"status": "disabled"}
                    elif static_error:
                        report["detonation"] = {"status": "not_run"}
                    elif legacy_engines and not settings.DETONATION_ENABLED:
                        report["detonation"] = {"status": "disabled"}
                    else:
                        report["detonation"] = {"status": "not_requested"}
                    if aegis_ok and (report.get("detonation") or {}).get("status") != "completed":
                        report["provenance"] = "static+aegis-static"
                if report.get("analysis_status") == "error":
                    final_status = "failed"
                    final_error = str(
                        report.get("error")
                        or (report.get("static_triage") or {}).get("error")
                        or "static triage error"
                    )[:500]
                else:
                    final_status = "completed"
                    final_error = None
                final_report = report
            except asyncio.TimeoutError:
                final_status = "failed"
                final_error = "analysis timeout"
                final_report = _error_analysis_report(
                    job.filename, job.sha256, job.size, final_error, requested=requested
                )
            except Exception as exc:
                logger.exception("File analysis failed for %s", job_id)
                final_status = "failed"
                final_error = str(exc)[:500]
                final_report = _error_analysis_report(
                    job.filename, job.sha256, job.size, final_error, requested=requested
                )
            finished_at = datetime.now(timezone.utc)
            updated = await db.execute(
                update(AnalysisJob)
                .where(AnalysisJob.job_id == job_id, AnalysisJob.status != "deleted")
                .values(
                    status=final_status,
                    error=final_error,
                    report=final_report,
                    finished_at=finished_at,
                )
            )
            if updated.rowcount and final_status == "completed" and final_report is not None:
                job.status = "completed"
                job.error = None
                job.report = final_report
                job.finished_at = finished_at
                enqueue_detonation_event(db, job, final_report)
            await db.commit()
        return True
    finally:
        if acquired and lock is not None:
            try:
                await lock.delete(lock_key)
            except Exception:
                pass


async def recover_pending_analysis_jobs(
    session_factory=AsyncSessionLocal,
    lock_client=None,
    limit: int = 20,
    skip_ids: Optional[set[str]] = None,
) -> list[tuple[str, asyncio.Task]]:
    """Schedule queued and previously-running jobs; the Redis lease deduplicates."""
    async with session_factory() as db:
        rows = (await db.execute(
            select(AnalysisJob.job_id)
            .where(AnalysisJob.status.in_(("queued", "running")))
            .order_by(AnalysisJob.created_at)
            .limit(max(1, int(limit)))
        )).scalars().all()
    skip = skip_ids or set()
    tasks: list[tuple[str, asyncio.Task]] = []
    for job_id in rows:
        if job_id in skip:
            continue
        task = asyncio.create_task(
            run_analysis_job(job_id, session_factory, lock_client),
            name=f"analysis:{job_id}",
        )
        tasks.append((job_id, task))
    return tasks


async def analysis_worker_loop(
    stop_event: asyncio.Event,
    session_factory=AsyncSessionLocal,
    interval: Optional[float] = None,
) -> None:
    """Poll the database and keep one in-process task per job.

    The DB row is the durable queue; Redis is only the cross-process lease.
    A crash loses the task, not the job: the next process finds it in `queued`
    or `running` and retries it.
    """
    in_flight: set[str] = set()
    pause = max(0.1, float(interval if interval is not None else settings.FILE_ANALYSIS_POLL_INTERVAL_S))
    while not stop_event.is_set():
        try:
            scheduled = await recover_pending_analysis_jobs(
                session_factory=session_factory, skip_ids=set(in_flight)
            )
            for job_id, task in scheduled:
                in_flight.add(job_id)
                task.add_done_callback(lambda _t, jid=job_id: in_flight.discard(jid))
        except Exception:
            logger.exception("Analysis recovery loop failed")
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=pause)
        except asyncio.TimeoutError:
            pass
