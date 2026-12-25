"""Retention operativa (Fase 7).

Job schedulato che rispetta i valori configurabili già presenti
(RETENTION_*_DAYS), con dry-run, conferma per purge manuale distruttiva,
audit della purge e verifica backup.

Uso:
- automatico: lifespan di app.main avvia un task giornaliero con dry_run=False
  solo se RETENTION_ENABLED=true (default false per lab, true per pilot).
- manuale distruttivo: POST /admin/retention/purge?confirm=true (richiede
  BACKUP_VERIFIED flag e audit).
- manuale sicuro: GET /admin/retention/preview

Tutte le cancellazioni sono in transazione, con controllo righe orfane
via FK CASCADE/SET NULL già modellate.
"""
import asyncio
import os
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, Any
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)

async def preview_retention(db: AsyncSession) -> Dict[str, Any]:
    """Conta le righe che verrebbero purgate (dry-run)."""
    from app.database.models import Telemetry, Alert, AuditLog, SyslogEvent, FlowRecord
    from app.services.fleet import retention_cutoffs, purge_statements
    cutoffs = retention_cutoffs(
        telemetry_days=settings.RETENTION_TELEMETRY_DAYS,
        alerts_days=settings.RETENTION_ALERTS_DAYS,
        audit_days=settings.RETENTION_AUDIT_DAYS,
        syslog_days=settings.RETENTION_SYSLOG_DAYS,
        flows_days=settings.RETENTION_FLOWS_DAYS,
    )
    counts = {}
    for table, stmt in purge_statements(cutoffs):
        # Conta invece di cancellare
        model_map = {
            "telemetry": Telemetry,
            "alerts": Alert,
            "audit": AuditLog,
            "syslog": SyslogEvent,
            "flows": FlowRecord,
        }
        model = model_map[table]
        # Estrai la condizione where dallo statement di delete
        # Semplifica: conta con where timestamp < cutoff
        cutoff = cutoffs[table]
        if table == "audit":
            q = select(func.count()).select_from(model).where(model.created_at < cutoff)
        else:
            q = select(func.count()).select_from(model).where(model.timestamp < cutoff)
        result = await db.execute(q)
        counts[table] = result.scalar() or 0
    # SIEM: gli eventi normalizzati hanno una retention propria e si cancellano
    # per partizione (DROP) invece che per riga: senza questa voce il preview
    # direbbe "0" mentre la purge ne elimina milioni.
    try:
        from app.database.models import SiemEvent
        siem_cutoff = datetime.now(timezone.utc) - timedelta(days=settings.SIEM_RETENTION_DAYS)
        counts["siem_events"] = await db.scalar(
            select(func.count()).select_from(SiemEvent).where(SiemEvent.time < siem_cutoff)) or 0
        cutoffs["siem_events"] = siem_cutoff
    except Exception as exc:
        logger.warning(f"Preview retention SIEM non disponibile: {exc}")
    return {"cutoffs": {k: v.isoformat() for k, v in cutoffs.items()}, "counts": counts}

async def run_retention_purge(db: AsyncSession, confirmed: bool = False, backup_verified: bool = False,
                              include_audit: bool = False) -> Dict[str, Any]:
    """Esegue la purge se confermata e backup verificato, altrimenti dry-run.

    Audit: lo schedulatore automatico NON purga mai gli audit log
    (include_audit=False) e NON salta il backup check: le prove forensi e
    l'audit trail si cancellano solo con run manuale esplicito.
    """
    preview = await preview_retention(db)
    if not confirmed:
        return {"dry_run": True, "preview": preview, "purged": 0}
    if not backup_verified:
        # Fase 7: testa backup prima della purge — qui verifichiamo che esista
        # almeno un backup recente (<48h) o che l'operatore abbia esplicitamente
        # confermato con flag. In assenza di verifica la purge non distrugge
        # dati: fail-closed anche se la directory backup non e' disponibile.
        import os
        backup_dir = os.getenv("BACKUP_DIR", "/backups")
        if not os.path.isdir(backup_dir):
            logger.error("Backup dir non disponibile (%s): purge bloccata", backup_dir)
            return {
                "error": f"Backup directory not available: {backup_dir}",
                "dry_run": True,
                "preview": preview,
            }
        try:
            files = [f for f in os.listdir(backup_dir) if f.startswith("aegis_db_")]
            if not files:
                return {"error": "No backup found: run a backup before purging", "dry_run": True, "preview": preview}
            # Controlla data ultimo backup
            latest = max(os.path.getmtime(os.path.join(backup_dir, f)) for f in files)
            age_hours = (datetime.now().timestamp() - latest) / 3600
            if age_hours > 48:
                return {"error": f"Latest backup too old ({age_hours:.1f}h): run a backup before purging", "dry_run": True, "preview": preview}
        except Exception as e:
            logger.error("Backup check failed (%s): purge bloccata", e)
            return {
                "error": f"Backup check failed: {e}",
                "dry_run": True,
                "preview": preview,
            }

    # Esegue purge in transazione con audit
    from app.services.fleet import retention_cutoffs, purge_statements
    from app.core.audit import log_audit
    cutoffs = retention_cutoffs(
        telemetry_days=settings.RETENTION_TELEMETRY_DAYS,
        alerts_days=settings.RETENTION_ALERTS_DAYS,
        audit_days=settings.RETENTION_AUDIT_DAYS,
        syslog_days=settings.RETENTION_SYSLOG_DAYS,
        flows_days=settings.RETENTION_FLOWS_DAYS,
    )
    purged = {}
    for table, stmt in purge_statements(cutoffs):
        if table == "audit" and not include_audit:
            continue
        result = await db.execute(stmt)
        purged[table] = result.rowcount or 0
    # SIEM: DROP delle partizioni scadute (istantaneo, senza WAL) oppure DELETE
    # bounded se la tabella è piatta. Non passa da `purge_statements` perché
    # sono DDL, non DELETE.
    try:
        from app.services import siem_store
        siem = await siem_store.purge_expired(db, settings.SIEM_RETENTION_DAYS)
        if siem.get("partitions_dropped"):
            purged["siem_events_partitions"] = len(siem["partitions_dropped"])
        if siem.get("rows_deleted"):
            purged["siem_events"] = siem["rows_deleted"]
    except Exception as exc:
        # La retention degli agenti non deve fallire perché il SIEM ha un problema.
        logger.warning(f"Retention SIEM fallita: {exc}")
    # Audit F-05: metriche volumi per allarmi capacita' (SOC).
    try:
        import time as _time
        from app.core.metrics import inc, set_gauge, fmt_labels
        set_gauge("aegis_retention_last_run_ts", _time.time())
        for table, count in purged.items():
            inc("aegis_retention_purged_total", count, fmt_labels(table=table))
        for table, count in preview["counts"].items():
            set_gauge("aegis_retention_pending_total", count, fmt_labels(table=table))
    except Exception:
        pass
    # Audit della purge (mai cancellare audit reali qui — solo log)
    try:
        await log_audit(db, action="retention_purge", resource="system", details={"cutoffs": {k: v.isoformat() for k, v in cutoffs.items()}, "purged": purged}, username="system")
    except Exception:
        pass
    await db.commit()
    # Verifica no orfani (le FK sono CASCADE/SET NULL, ma logghiamo)
    try:
        # Conta incident_alerts orfani (dovrebbe essere 0)
        from sqlalchemy import text
        orphans = await db.execute(text("SELECT count(*) FROM incident_alerts WHERE alert_id NOT IN (SELECT id FROM alerts)"))
        orphan_count = orphans.scalar() or 0
        if orphan_count:
            logger.warning(f"Orfani dopo purge: {orphan_count} incident_alerts")
    except Exception:
        pass
    return {"dry_run": False, "purged": purged, "preview": preview}

# Task schedulato giornaliero (chiamato da lifespan se RETENTION_ENABLED)
_retention_task = None

# A1 (shared-state inventory): the purge must run once per deployment,
# not once per worker. A Redis SET NX EX lease enforces that; if Redis
# is unreachable the purge still runs on this worker and says so (a
# maintenance job must not be silently skipped), counted as fallback.
RETENTION_LEASE_KEY = "aegis:retention:lease"
RETENTION_LEASE_TTL_S = 3600
_RELEASE_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
  return redis.call('del', KEYS[1])
end
return 0
"""


async def _scheduled_purge_once() -> str:
    """Run today's purge under the cross-worker lease.

    Returns the outcome: "ran", "skipped" (another worker holds the
    lease) or "fallback" (Redis unreachable, purge ran anyway).
    """
    import redis.asyncio as redis_lib

    from app.core.metrics import fmt_labels, inc
    from app.core.redis_utils import get_redis_url
    from app.database.connection import AsyncSessionLocal

    client = redis_lib.from_url(get_redis_url(), decode_responses=True)
    token = uuid.uuid4().hex
    outcome = "ran"
    acquired = False
    try:
        try:
            acquired = bool(await client.set(
                RETENTION_LEASE_KEY, token, nx=True, ex=RETENTION_LEASE_TTL_S))
        except Exception as exc:
            outcome = "fallback"
            logger.warning(
                "Retention lease unavailable (%s); running purge on this "
                "worker without the lease (explicit fallback)", exc)
        if outcome == "ran" and not acquired:
            inc("aegis_retention_runs_total", 1, fmt_labels(outcome="skipped"))
            logger.info("Retention purge skipped: another worker holds the lease")
            return "skipped"
        async with AsyncSessionLocal() as db:
            # Audit: backup check REALE + audit log mai toccati in automatico.
            result = await run_retention_purge(
                db, confirmed=True, backup_verified=False, include_audit=False,
            )
        if isinstance(result, dict) and result.get("error"):
            inc("aegis_retention_runs_total", 1, fmt_labels(outcome="skipped"))
            logger.warning("Retention purge skipped: %s", result["error"])
            return "skipped"
        inc("aegis_retention_runs_total", 1, fmt_labels(outcome=outcome))
        return outcome
    finally:
        if acquired:
            try:
                await client.eval(_RELEASE_LUA, 1, RETENTION_LEASE_KEY, token)
            except Exception:
                pass  # lease expires on its own; never block the job on release
        await client.aclose()


async def retention_scheduler():
    while True:
        try:
            await asyncio.sleep(24 * 3600)  # giornaliero
            # Qui apriamo una sessione DB per la purge automatica (dry-run=False)
            # ma solo se abilitata e non in test.
            if not getattr(settings, "RETENTION_ENABLED", False):
                continue
            if os.getenv("PYTEST_CURRENT_TEST"):
                continue
            outcome = await _scheduled_purge_once()
            logger.info("Retention purge schedulata completata (outcome=%s)", outcome)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Retention scheduler error: {e}")
            await asyncio.sleep(3600)

def start_retention_task():
    global _retention_task
    if _retention_task is None:
        _retention_task = asyncio.create_task(retention_scheduler())
    return _retention_task

def stop_retention_task():
    global _retention_task
    if _retention_task:
        _retention_task.cancel()
        _retention_task = None
