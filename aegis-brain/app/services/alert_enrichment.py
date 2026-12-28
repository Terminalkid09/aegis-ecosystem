"""Automatic alert enrichment + SentinelX verdicts/proposals.

The loop is deliberately outside the ingest request path (main.py runs
``auto_enrich_new_alerts`` every 15s). Structured alert evidence and text are
both scanned; public IPs and domains are looked up through OSINT providers or
the OSINT cache, verdicts are persisted, and SentinelX turns malicious or
suspicious verdicts into alerts and draft policy proposals.
"""
import asyncio
import ipaddress
import re
from typing import Dict, List

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.database.connection import AsyncSessionLocal
from app.database.models import Alert, ThreatReport
from app.services import sentinelx
from app.services.ai_service import generate_threat_report

logger = get_logger(__name__)

IP_PATTERN = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
DOMAIN_PATTERN = sentinelx.DOMAIN_RE


def _extract_ips(text: str) -> List[str]:
    return list(set(IP_PATTERN.findall(text)))


def is_public_ip(ip: str) -> bool:
    """True solo per IP pubblici validi (audit: prima 172.17-31, loopback,
    link-local, CGNAT e IPv6 passavano all'OSINT esterno)."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    return addr.is_global


def _extract_domains(text: str) -> List[str]:
    return sentinelx.extract_domains(text)


def _is_sentinelx_alert(alert: Alert) -> bool:
    return str(alert.event_type or "").lower().startswith("sentinelx_")


async def enrich_alert(alert_id: int):
    async with AsyncSessionLocal() as db:
        alert = await db.get(Alert, alert_id)
        if not alert:
            return
        # SentinelX-generated alerts are terminal verdicts: enriching them
        # would re-trigger the same rules and create an alert feedback loop.
        if _is_sentinelx_alert(alert):
            return

        ips, domains = sentinelx.extract_alert_indicators(alert)
        osint_data: Dict[str, Dict] = {}
        verdicts: List[Dict] = []

        for ip in sorted(ips):
            try:
                verdict, data = await sentinelx.enrich_ip(db, ip, fetch_missing=True)
                if data:
                    osint_data[ip] = data
                if verdict.get("label") in ("malicious", "suspicious", "known"):
                    verdicts.append(verdict)
            except Exception as exc:
                logger.warning("Enrichment IP %s failed: %s", ip, type(exc).__name__)

        for domain in sorted(domains):
            try:
                verdict, data = await sentinelx.enrich_domain(
                    db, domain, fetch_missing=True
                )
                if data:
                    osint_data[domain] = data
                if verdict.get("label") in ("malicious", "suspicious", "known"):
                    verdicts.append(verdict)
            except Exception as exc:
                logger.warning("Enrichment domain %s failed: %s", domain, type(exc).__name__)

        # Persist caches/reputation before the slower AI call.
        try:
            await db.commit()
        except Exception:
            await db.rollback()
            logger.exception("Enrichment cache commit failed for alert %s", alert_id)

        try:
            analysis = await generate_threat_report(alert, osint_data)
        except Exception:
            analysis = None

        summary = (
            analysis.get("summary", "No analysis generated")
            if isinstance(analysis, dict)
            else "No analysis generated"
        )
        recommended = (
            list(analysis.get("recommended_actions") or [])
            if isinstance(analysis, dict)
            else []
        )
        report = ThreatReport(
            alert_id=alert.id,
            summary=summary,
            confidence=analysis.get("confidence", "medium") if isinstance(analysis, dict) else "low",
            recommended_actions=recommended,
            osint_data=osint_data if osint_data else None,
            ai_analysis=analysis.get("detailed_analysis", None) if isinstance(analysis, dict) else None,
            is_auto_generated=True,
        )
        db.add(report)
        await db.commit()

        rollback_callbacks = []
        try:
            created = await sentinelx.handle_alert_verdicts(
                db, alert, verdicts, rollback_callbacks=rollback_callbacks,
            )
            if created:
                try:
                    await db.commit()
                except Exception:
                    from app.rules.correlation_engine import run_callbacks
                    await run_callbacks(rollback_callbacks)
                    raise
                # Alerts and cooldowns are now committed: a later failure in
                # the report bookkeeping must not release the claims.
                rollback_callbacks.clear()
                try:
                    from app.services.alert_bus import publish_alert
                    for item in created:
                        publish_alert(item)
                except Exception:
                    logger.exception("SentinelX alert bus publish failed for alert %s", alert_id)
                actions = list(report.recommended_actions or [])
                for item in created:
                    ev = item.evidence if isinstance(item.evidence, dict) else {}
                    pid = ev.get("proposed_rule_id")
                    if pid:
                        text = f"Review SentinelX proposed rule {pid} before approval"
                        if text not in actions:
                            actions.append(text)
                if actions != list(report.recommended_actions or []):
                    report.recommended_actions = actions
                    await db.commit()
        except Exception:
            from app.rules.correlation_engine import run_callbacks
            await run_callbacks(rollback_callbacks)
            await db.rollback()
            logger.exception("SentinelX verdict handling failed for alert %s", alert_id)


async def _update_ip_reputation(db: AsyncSession, ip: str, report_data: dict):
    verdict = sentinelx.evaluate_ip_report(ip, report_data)
    await sentinelx._store_ip_reputation(db, ip, report_data, verdict)
    await db.flush()


async def auto_enrich_new_alerts():
    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(Alert).where(
                ~Alert.id.in_(
                    select(ThreatReport.alert_id).where(ThreatReport.is_auto_generated == True)
                ),
                or_(
                    Alert.event_type.is_(None),
                    ~Alert.event_type.like("sentinelx_%"),
                ),
            ).order_by(Alert.timestamp.desc()).limit(10)
        )
        alerts = result.scalars().all()
        for alert in alerts:
            try:
                await enrich_alert(alert.id)
                await asyncio.sleep(0.5)
            except Exception:
                logger.exception("Auto enrichment failed for alert %s", alert.id)
