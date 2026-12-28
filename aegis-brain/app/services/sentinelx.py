"""SentinelX automatic enrichment, verdicts, rules and block proposals.

Rules are configuration data, not schema: overrides live in the existing
``app_settings`` table under ``sentinelx.rules`` (no migration needed).
Proposals reuse the WS-N policy store with actor ``sentinelx`` and always stay
in state ``proposed`` until an admin approves them.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.logging import get_logger
from app.core.severity import SEV_CRITICAL, SEV_HIGH, SEV_LOW, SEV_MEDIUM
from app.database.connection import AsyncSessionLocal
from app.database.models import Agent, Alert, AppSetting, IPReputation, OSINTReport
from app.models.policy import PolicyRule, utc_now
from app.services.osint_service import fetch_domain_info, fetch_ip_info
from app.services.policy.constants import PolicyError
from app.services.policy.service import create_rule as policy_create_rule

logger = get_logger(__name__)

RULES_SETTING_KEY = "sentinelx.rules"
SENTINELX_ACTOR = "sentinelx"
DEFAULT_COOLDOWN_S = 900

IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24})(?![A-Za-z0-9-])"
)
_IGNORED_TLDS = {
    "exe", "dll", "sys", "bin", "tmp", "log", "txt", "json", "yml", "yaml",
    "ps1", "bat", "cmd", "sh", "py", "js", "ts", "tsx", "jsx", "zip", "gz",
    "tar", "png", "jpg", "jpeg", "gif", "svg", "pdf", "doc", "docx", "xls",
    "xlsx", "pptx", "ini", "cfg", "conf", "db", "sqlite", "pcap", "evtx",
    "local", "internal", "lan", "arpa", "lock", "bak", "old", "dat", "cache",
}
_DOMAIN_EVIDENCE_KEYS = {
    "domain", "domains", "dns_qname", "qname", "fqdn", "query", "hostname",
}
_IP_EVIDENCE_KEYS = {
    "ip", "ip_address", "src_ip", "dst_ip", "remote_ip", "remote", "indicator",
}

_EDITABLE_COMMON = ("enabled", "severity", "min_confidence", "auto_propose", "ttl_s")
_VALID_SEVERITIES = {SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL}
_ACTIVE_POLICY_STATES = ("proposed", "approved", "delivering", "applied")

# Built-in rule catalogue. ``match_label`` is the verdict label that fires the
# rule; malicious and suspicious are separate so an admin can enable, disable
# or tune each tier independently.
DEFAULT_RULES: List[Dict[str, Any]] = [
    {
        "id": "SX-IP-MALICIOUS",
        "name": "IP malicious: alert + proposta blocco firewall",
        "description": (
            "Un IP pubblico con verdetto malicious (VirusTotal > 30% o "
            "AbuseIPDB >= 50) genera un alert SentinelX e una proposta di "
            "blocco firewall per l'host coinvolto."
        ),
        "kind": "ip_reputation",
        "match_label": "malicious",
        "enabled": True,
        "severity": SEV_HIGH,
        "min_confidence": 60,
        "auto_propose": True,
        "ttl_s": 3600,
        "proposal_kind": "firewall",
    },
    {
        "id": "SX-IP-SUSPICIOUS",
        "name": "IP suspicious: alert",
        "description": (
            "Un IP pubblico con verdetto suspicious (VirusTotal > 10% o "
            "AbuseIPDB >= 20) genera un alert SentinelX senza proposta."
        ),
        "kind": "ip_reputation",
        "match_label": "suspicious",
        "enabled": True,
        "severity": SEV_MEDIUM,
        "min_confidence": 20,
        "auto_propose": False,
        "ttl_s": 3600,
        "proposal_kind": "firewall",
    },
    {
        "id": "SX-DOMAIN-MALICIOUS",
        "name": "Dominio malicious: alert + proposta blocco DNS",
        "description": (
            "Un dominio con verdetto malicious (VirusTotal, almeno 2 engine) "
            "genera un alert SentinelX e una proposta di blocco DNS."
        ),
        "kind": "domain_reputation",
        "match_label": "malicious",
        "enabled": True,
        "severity": SEV_HIGH,
        "min_confidence": 40,
        "auto_propose": True,
        "ttl_s": 3600,
        "proposal_kind": "dns",
        "dns_action": "block",
    },
    {
        "id": "SX-DOMAIN-SUSPICIOUS",
        "name": "Dominio suspicious: alert",
        "description": (
            "Un dominio con verdetto suspicious (1 engine malicious o "
            "rilevazioni sospette) genera un alert SentinelX senza proposta."
        ),
        "kind": "domain_reputation",
        "match_label": "suspicious",
        "enabled": True,
        "severity": SEV_MEDIUM,
        "min_confidence": 10,
        "auto_propose": False,
        "ttl_s": 3600,
        "proposal_kind": "dns",
        "dns_action": "block",
    },
]

_DEFAULT_BY_ID = {rule["id"]: rule for rule in DEFAULT_RULES}


class SentinelXError(ValueError):
    """Invalid SentinelX configuration input."""


# ── helpers ────────────────────────────────────────────────────────────────


def _as_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        if isinstance(value, bool):
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def is_public_ip(value: Any) -> bool:
    try:
        return ipaddress.ip_address(str(value or "").strip().strip("[]")).is_global
    except ValueError:
        return False


def normalize_domain(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = value.strip().lower().rstrip(".")
    if not text or " " in text or "/" in text or "@" in text:
        return None
    if text.startswith("*."):
        text = text[2:]
    match = DOMAIN_RE.fullmatch(text)
    if not match:
        return None
    tld = match.group(1).lower()
    if tld in _IGNORED_TLDS or tld.isdigit():
        return None
    if len(text) > 253:
        return None
    return text


def extract_domains(text: Any) -> List[str]:
    if not isinstance(text, str) or not text:
        return []
    found: List[str] = []
    for match in DOMAIN_RE.finditer(text):
        raw = match.group(0)
        tld = match.group(1).lower()
        if tld in _IGNORED_TLDS:
            continue
        domain = normalize_domain(raw)
        if domain and domain not in found:
            found.append(domain)
    return found


def extract_ips(text: Any) -> List[str]:
    if not isinstance(text, str) or not text:
        return []
    found: List[str] = []
    for raw in IP_RE.findall(text):
        if is_public_ip(raw) and raw not in found:
            found.append(raw)
    return found


def extract_alert_indicators(alert: Alert) -> Tuple[List[str], List[str]]:
    """Extract public IPs and domains from description, path and evidence."""
    ips: List[str] = []
    domains: List[str] = []

    def _add_ip(value: str) -> None:
        if is_public_ip(value) and value not in ips:
            ips.append(value)

    def _add_domain(value: str) -> None:
        dom = normalize_domain(value)
        if dom and dom not in domains:
            domains.append(dom)

    base_texts = [
        getattr(alert, "description", None) or "",
        getattr(alert, "process_path", None) or "",
    ]
    for text in base_texts:
        for ip in extract_ips(text):
            _add_ip(ip)
        for dom in extract_domains(text):
            _add_domain(dom)

    evidence = getattr(alert, "evidence", None)
    if isinstance(evidence, dict):
        def _walk(obj: Any, key: str = "") -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    _walk(v, str(k))
            elif isinstance(obj, (list, tuple)):
                for v in obj:
                    _walk(v, key)
            elif isinstance(obj, str):
                s = obj.strip()
                if not s or len(s) > 4096:
                    return
                kl = key.lower()
                if kl in _DOMAIN_EVIDENCE_KEYS or kl == "hostname":
                    dom = normalize_domain(s)
                    if dom:
                        _add_domain(dom)
                for dom in extract_domains(s):
                    _add_domain(dom)
                for ip in extract_ips(s):
                    _add_ip(ip)
                if kl in _IP_EVIDENCE_KEYS:
                    for ip in IP_RE.findall(s):
                        _add_ip(ip)

        _walk(evidence)

    return ips, domains


def extract_flow_indicators(data: Dict[str, Any]) -> List[Tuple[str, str, Optional[str]]]:
    """Return (indicator_type, value, role) from a NETWORK_FLOW event.

    role is ``dst`` for an egress destination and ``src`` for an ingress
    source; domains have role ``None``.
    """
    out: List[Tuple[str, str, Optional[str]]] = []
    seen = set()

    def _add(typ: str, value: str, role: Optional[str]) -> None:
        key = (typ, value)
        if key in seen:
            return
        seen.add(key)
        out.append((typ, value, role))

    dst_ip = str(data.get("dst_ip") or "").strip()
    if is_public_ip(dst_ip):
        _add("ip", dst_ip, "dst")
    src_ip = str(data.get("src_ip") or "").strip()
    if is_public_ip(src_ip) and src_ip != dst_ip:
        _add("ip", src_ip, "src")
    for raw in (data.get("dns_qname"), data.get("domain")):
        dom = normalize_domain(raw)
        if dom:
            _add("domain", dom, None)
    return out


# ── verdicts ───────────────────────────────────────────────────────────────


def _sources(report: Any) -> Dict[str, Any]:
    if isinstance(report, dict):
        src = report.get("sources")
        if isinstance(src, dict):
            return src
    return {}


def evaluate_ip_report(ip: str, data: Any) -> Dict[str, Any]:
    sources = _sources(data)
    vt = sources.get("virustotal") if isinstance(sources.get("virustotal"), dict) else {}
    abuse = sources.get("abuseipdb") if isinstance(sources.get("abuseipdb"), dict) else {}
    shodan = sources.get("shodan") if isinstance(sources.get("shodan"), dict) else {}

    has_vt = bool(vt) and "error" not in vt and any(
        key in vt for key in ("malicious", "suspicious", "harmless", "undetected")
    )
    has_abuse = bool(abuse) and "error" not in abuse and "abuseConfidenceScore" in abuse
    has_shodan = bool(shodan) and "error" not in shodan and any(
        shodan.get(key) for key in ("country", "org", "isp")
    )

    vt_malicious = _as_int(vt.get("malicious")) if has_vt else 0
    vt_suspicious = _as_int(vt.get("suspicious")) if has_vt else 0
    vt_total = 0
    if has_vt:
        vt_total = sum(
            _as_int(vt.get(key))
            for key in ("malicious", "suspicious", "harmless", "undetected")
        )
    vt_pct = (100.0 * vt_malicious / vt_total) if vt_total > 0 else 0.0
    abuse_score = _as_float(abuse.get("abuseConfidenceScore")) if has_abuse else 0.0
    abuse_score = max(0.0, min(100.0, abuse_score))

    if not has_vt and not has_abuse:
        label, confidence = "unknown", 0
    else:
        malicious = (has_vt and vt_total > 0 and (vt_malicious / vt_total) > 0.3) or (
            has_abuse and abuse_score >= 50
        )
        suspicious = (has_vt and vt_total > 0 and (vt_malicious / vt_total) > 0.1) or (
            has_abuse and abuse_score >= 20
        )
        label = "malicious" if malicious else "suspicious" if suspicious else "known"
        confidence = int(round(max(vt_pct, abuse_score))) if label != "known" else 0
        confidence = max(0, min(100, confidence))

    return {
        "indicator": ip,
        "indicator_type": "ip",
        "label": label,
        "confidence": confidence,
        "source": "osint" if (has_vt or has_abuse or has_shodan) else "none",
        "evidence": {
            "virustotal": (
                {
                    "malicious": vt_malicious,
                    "suspicious": vt_suspicious,
                    "total": vt_total,
                }
                if has_vt
                else None
            ),
            "abuseipdb": (
                {"abuseConfidenceScore": int(round(abuse_score))} if has_abuse else None
            ),
            "shodan": (
                {"country": shodan.get("country"), "org": shodan.get("org")}
                if has_shodan
                else None
            ),
        },
    }


def evaluate_domain_report(domain: str, data: Any) -> Dict[str, Any]:
    sources = _sources(data)
    vt = sources.get("virustotal") if isinstance(sources.get("virustotal"), dict) else {}
    dns = sources.get("dns") if isinstance(sources.get("dns"), dict) else {}
    has_vt = bool(vt) and "error" not in vt and any(
        key in vt for key in ("malicious", "suspicious", "harmless", "undetected")
    )
    mal = _as_int(vt.get("malicious")) if has_vt else 0
    susp = _as_int(vt.get("suspicious")) if has_vt else 0
    total = (
        sum(_as_int(vt.get(k)) for k in ("malicious", "suspicious", "harmless", "undetected"))
        if has_vt
        else 0
    )
    if not has_vt:
        label, confidence = "unknown", 0
    else:
        confidence = max(0, min(100, mal * 20 + susp * 5))
        if mal >= 2 or (total > 0 and (mal / total) >= 0.2):
            label = "malicious"
        elif mal >= 1 or susp >= 1:
            label = "suspicious"
        else:
            label = "known"
            confidence = 0
    return {
        "indicator": domain,
        "indicator_type": "domain",
        "label": label,
        "confidence": confidence,
        "source": "osint" if has_vt else ("dns" if dns else "none"),
        "evidence": {
            "virustotal": (
                {"malicious": mal, "suspicious": susp, "total": total}
                if has_vt
                else None
            ),
            "dns": {"resolved_ip": dns.get("resolved_ip")} if dns else None,
        },
    }


# ── cached reports and reputation ──────────────────────────────────────────


async def get_cached_report(db: AsyncSession, scan_type: str, target: str) -> Optional[Dict[str, Any]]:
    stmt = (
        select(OSINTReport)
        .where(
            OSINTReport.query == target,
            OSINTReport.source == scan_type,
            OSINTReport.cached_until >= datetime.now(timezone.utc),
        )
        .order_by(OSINTReport.created_at.desc())
    )
    rec = (await db.execute(stmt)).scalars().first()
    return rec.data if rec and isinstance(rec.data, dict) else None


async def save_cached_report(
    db: AsyncSession, scan_type: str, target: str, data: Dict[str, Any],
    ttl_seconds: Optional[int] = None,
) -> None:
    ttl = ttl_seconds if ttl_seconds is not None else int(settings.OSINT_CACHE_TTL)
    rec = OSINTReport(
        query=target,
        source=scan_type,
        data=data,
        cached_until=datetime.now(timezone.utc) + timedelta(seconds=max(60, ttl)),
    )
    db.add(rec)
    await db.flush()


async def _store_ip_reputation(db: AsyncSession, ip: str, report_data: Dict[str, Any],
                               verdict: Dict[str, Any]) -> None:
    rec = (
        await db.execute(select(IPReputation).where(IPReputation.ip_address == ip))
    ).scalars().first()
    label = verdict.get("label") or "unknown"
    confidence = _as_int(verdict.get("confidence"))
    now = datetime.now(timezone.utc)
    if rec:
        # Never downgrade a known bad label to known/unknown on a later lookup.
        if label in ("malicious", "suspicious") or rec.label not in ("malicious", "suspicious"):
            rec.label = label
        rec.confidence = max(_as_int(rec.confidence), confidence)
        rec.source = "auto_osint"
        if report_data:
            rec.details = report_data
        rec.updated_at = now
    else:
        db.add(IPReputation(
            ip_address=ip,
            label=label,
            confidence=confidence,
            source="auto_osint",
            details=report_data or None,
        ))


async def enrich_ip(db: AsyncSession, ip: str, *, fetch_missing: bool = True
                    ) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    data = await get_cached_report(db, "ip", ip)
    fetched = False
    if data is None and fetch_missing:
        try:
            data = await fetch_ip_info(ip, db=db)
        except Exception as exc:  # provider/network failure never drops ingest
            logger.warning("SentinelX IP enrichment failed for %s: %s", ip, type(exc).__name__)
            data = {"target": ip, "error": str(exc), "sources": {}}
        fetched = True
    verdict = evaluate_ip_report(ip, data or {})
    if data is not None:
        if fetched:
            ttl = int(settings.OSINT_CACHE_TTL) if verdict["source"] != "none" else 300
            await save_cached_report(db, "ip", ip, data, ttl_seconds=ttl)
        if verdict["label"] != "unknown" or data.get("sources"):
            await _store_ip_reputation(db, ip, data or {}, verdict)
    return verdict, data


async def enrich_domain(db: AsyncSession, domain: str, *, fetch_missing: bool = True
                        ) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    data = await get_cached_report(db, "domain", domain)
    fetched = False
    if data is None and fetch_missing:
        try:
            data = await fetch_domain_info(domain, db=db)
        except Exception as exc:
            logger.warning("SentinelX domain enrichment failed for %s: %s", domain, type(exc).__name__)
            data = {"target": domain, "error": str(exc), "sources": {}}
        fetched = True
    verdict = evaluate_domain_report(domain, data or {})
    if data is not None and fetched:
        ttl = int(settings.OSINT_CACHE_TTL) if verdict["source"] != "none" else 300
        await save_cached_report(db, "domain", domain, data, ttl_seconds=ttl)
    return verdict, data


async def lookup_cached_ip_verdict(db: AsyncSession, ip: str) -> Optional[Dict[str, Any]]:
    data = await get_cached_report(db, "ip", ip)
    if data is not None:
        verdict = evaluate_ip_report(ip, data)
        if verdict["source"] != "none":
            await _store_ip_reputation(db, ip, data, verdict)
            return verdict
    rec = (
        await db.execute(select(IPReputation).where(IPReputation.ip_address == ip))
    ).scalars().first()
    if rec and (rec.label or "").lower() in ("malicious", "suspicious"):
        return {
            "indicator": ip,
            "indicator_type": "ip",
            "label": str(rec.label).lower(),
            "confidence": _as_int(rec.confidence),
            "source": rec.source or "reputation",
            "evidence": {},
        }
    return None


async def lookup_cached_domain_verdict(db: AsyncSession, domain: str) -> Optional[Dict[str, Any]]:
    data = await get_cached_report(db, "domain", domain)
    if data is None:
        return None
    verdict = evaluate_domain_report(domain, data)
    return verdict if verdict["source"] != "none" else None


# ── rules configuration (app_settings, no migration) ───────────────────────


def _stored_overrides(raw_value: str) -> Dict[str, Dict[str, Any]]:
    if not raw_value:
        return {}
    try:
        parsed = json.loads(raw_value)
    except (TypeError, ValueError):
        logger.warning("Ignoring malformed %s AppSetting value", RULES_SETTING_KEY)
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {str(k): v for k, v in parsed.items() if isinstance(v, dict)}


async def _get_setting_row(db: AsyncSession) -> Optional[AppSetting]:
    return (
        await db.execute(select(AppSetting).where(AppSetting.key == RULES_SETTING_KEY))
    ).scalars().first()


def _merge_rule(base: Dict[str, Any], override: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    rule = {k: (list(v) if isinstance(v, list) else v) for k, v in base.items()}
    if isinstance(override, dict):
        for key in _editable_keys(base):
            if key in override:
                rule[key] = override[key]
    return rule


def _editable_keys(base: Dict[str, Any]) -> Tuple[str, ...]:
    if base.get("kind") == "domain_reputation":
        return _EDITABLE_COMMON + ("dns_action",)
    return _EDITABLE_COMMON


def _public_rule(rule: Dict[str, Any]) -> Dict[str, Any]:
    out = {k: v for k, v in rule.items() if k not in ("kind", "match_label", "proposal_kind")}
    out["kind"] = rule.get("kind")
    out["match_label"] = rule.get("match_label")
    out["proposal_kind"] = rule.get("proposal_kind")
    return out


async def load_rules(db: AsyncSession, *, include_internal: bool = False) -> List[Dict[str, Any]]:
    row = await _get_setting_row(db)
    overrides = _stored_overrides(row.value if row else "")
    rules = []
    for base in DEFAULT_RULES:
        rule = _merge_rule(base, overrides.get(base["id"]))
        rules.append(rule if include_internal else _public_rule(rule))
    return rules


def _validate_changes(base: Dict[str, Any], changes: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(changes, dict) or not changes:
        raise SentinelXError("no rule changes provided")
    allowed = set(_editable_keys(base))
    cleaned: Dict[str, Any] = {}
    for key, value in changes.items():
        if key not in allowed:
            raise SentinelXError(f"field not editable: {key}")
        if key in ("enabled", "auto_propose"):
            if not isinstance(value, bool):
                raise SentinelXError(f"{key} must be a boolean")
            cleaned[key] = value
        elif key == "severity":
            if not isinstance(value, str) or value.upper() not in _VALID_SEVERITIES:
                raise SentinelXError("invalid severity")
            cleaned[key] = value.upper()
        elif key == "min_confidence":
            if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 100):
                raise SentinelXError("min_confidence must be an integer 0..100")
            cleaned[key] = value
        elif key == "ttl_s":
            if isinstance(value, bool) or not isinstance(value, int) or not (60 <= value <= 604800):
                raise SentinelXError("ttl_s must be an integer 60..604800")
            cleaned[key] = value
        elif key == "dns_action":
            if value not in ("block", "sinkhole"):
                raise SentinelXError("dns_action must be block or sinkhole")
            cleaned[key] = value
    return cleaned


async def get_rule(db: AsyncSession, rule_id: str) -> Optional[Dict[str, Any]]:
    rules = await load_rules(db, include_internal=True)
    for rule in rules:
        if rule["id"] == rule_id:
            return rule
    return None


async def update_rule_config(
    db: AsyncSession, rule_id: str, changes: Dict[str, Any], *,
    updated_by: Optional[int] = None, commit: bool = True,
) -> Dict[str, Any]:
    base = _DEFAULT_BY_ID.get(rule_id)
    if base is None:
        raise KeyError(rule_id)
    cleaned = _validate_changes(base, changes)
    row = await _get_setting_row(db)
    overrides = _stored_overrides(row.value if row else "")
    current = _merge_rule(base, overrides.get(rule_id))
    merged = dict(current)
    merged.update(cleaned)
    new_override: Dict[str, Any] = {}
    for key in _editable_keys(base):
        if key in overrides.get(rule_id, {}):
            new_override[key] = merged[key]
        elif merged[key] != base[key]:
            new_override[key] = merged[key]
    if new_override:
        overrides[rule_id] = new_override
    else:
        overrides.pop(rule_id, None)
    payload = json.dumps(overrides, separators=(",", ":"), sort_keys=True)
    if row:
        row.value = payload
        row.updated_by = updated_by
        row.updated_at = datetime.now(timezone.utc)
    else:
        db.add(AppSetting(
            key=RULES_SETTING_KEY, value=payload,
            updated_by=updated_by, updated_at=datetime.now(timezone.utc),
        ))
    await db.flush()
    if commit:
        await db.commit()
    return _public_rule(merged)


async def provider_status(db: AsyncSession) -> Dict[str, bool]:
    out: Dict[str, bool] = {}
    try:
        from app.services.integration_settings import get_key
    except Exception:
        return {"virustotal": False, "abuseipdb": False, "shodan": False}
    for name in ("virustotal", "abuseipdb", "shodan"):
        try:
            out[name] = bool(await get_key(db, name))
        except Exception:
            out[name] = False
    return out


# ── cooldown ───────────────────────────────────────────────────────────────

_REDIS_CLIENT = None
_LOCAL_COOLDOWN: Dict[str, float] = {}


def reset_local_cooldown() -> None:
    _LOCAL_COOLDOWN.clear()


async def _redis_client():
    global _REDIS_CLIENT
    if _REDIS_CLIENT is None:
        import redis.asyncio as redis
        from app.core.redis_utils import get_redis_url

        _REDIS_CLIENT = redis.from_url(
            get_redis_url(), decode_responses=True,
            socket_connect_timeout=0.2, socket_timeout=0.2,
        )
    return _REDIS_CLIENT


async def _claim_cooldown(key: str, ttl: int) -> bool:
    full_key = f"sentinelx:cd:{key}"
    try:
        client = await _redis_client()
        return bool(await client.set(full_key, "1", nx=True, ex=max(1, int(ttl))))
    except Exception:
        now = time.monotonic()
        expires = _LOCAL_COOLDOWN.get(full_key)
        if expires is not None and expires > now:
            return False
        if len(_LOCAL_COOLDOWN) > 1024:
            _LOCAL_COOLDOWN.clear()
        _LOCAL_COOLDOWN[full_key] = now + max(1, int(ttl))
        return True


# ── policy proposals ───────────────────────────────────────────────────────


def _host_cidr(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    return f"{addr}/{addr.max_prefixlen}"


async def _find_active_duplicate(
    db: AsyncSession, *, value: str, provider: str, target: Optional[str],
    selector: Optional[str] = None,
) -> Optional[PolicyRule]:
    now = datetime.now(timezone.utc)
    stmt = select(PolicyRule).where(
        PolicyRule.value == value,
        PolicyRule.provider == provider,
        PolicyRule.action == "block",
        PolicyRule.state.in_(_ACTIVE_POLICY_STATES),
        or_(PolicyRule.expires_at.is_(None), PolicyRule.expires_at > now),
    )
    if target:
        stmt = stmt.where(PolicyRule.target == target)
    if selector:
        stmt = stmt.where(PolicyRule.selector == selector)
    return (await db.execute(stmt.order_by(PolicyRule.created_at.desc()))).scalars().first()


async def _propose_rule(
    db: AsyncSession, rule: Dict[str, Any], verdict: Dict[str, Any], *,
    agent_id: Any, source_alert_id: Optional[int], role: Optional[str],
) -> Tuple[Optional[PolicyRule], Optional[str], Optional[str]]:
    indicator = verdict["indicator"]
    indicator_type = verdict["indicator_type"]
    ttl_s = max(60, _as_int(rule.get("ttl_s"), 3600))
    reason = (
        f"SentinelX {rule['id']}: {indicator_type} {indicator} "
        f"{verdict.get('label')} (confidence {verdict.get('confidence', 0)}%"
        + (f", alert #{source_alert_id}" if source_alert_id else "")
        + ")"
    )
    try:
        if indicator_type == "ip":
            try:
                agent_uuid = uuid.UUID(str(agent_id))
            except (ValueError, AttributeError, TypeError):
                return None, None, "unknown_agent_target"
            if await db.get(Agent, agent_uuid) is None:
                return None, None, "unknown_agent_target"
            existing = await _find_active_duplicate(
                db, value=indicator, provider="aegis_agent", target=str(agent_uuid),
            )
            if existing:
                return existing, "duplicate", None
            scope = "ingress" if role == "src" else "egress"
            match_key = "src_cidr" if scope == "ingress" else "dst_cidr"
            payload = {
                "action": "block",
                "selector": "ip",
                "value": indicator,
                "match": {match_key: _host_cidr(indicator)},
                "ttl_s": ttl_s,
                "scope": scope,
                "reason": reason,
                "provider": "aegis_agent",
                "target_type": "agent",
                "target": str(agent_uuid),
                "incident_id": str(source_alert_id) if source_alert_id else None,
                "ticket_ref": f"SENTINELX:{rule['id']}",
            }
        else:
            action = rule.get("dns_action", "block")
            if action not in ("block", "sinkhole"):
                action = "block"
            existing = await _find_active_duplicate(
                db, value=indicator, provider="dns_sinkhole", target=None,
                selector="domain",
            )
            if existing:
                return existing, "duplicate", None
            payload = {
                "action": action,
                "selector": "domain",
                "value": indicator,
                "ttl_s": ttl_s,
                "scope": "both",
                "reason": reason,
                "provider": "dns_sinkhole",
                "incident_id": str(source_alert_id) if source_alert_id else None,
                "ticket_ref": f"SENTINELX:{rule['id']}",
            }
        created = await policy_create_rule(db, payload, SENTINELX_ACTOR, commit=False)
        return created, "proposed", None
    except PolicyError as exc:
        return None, None, f"policy_refused: {exc}"
    except Exception as exc:
        logger.exception("SentinelX policy proposal failed for %s", indicator)
        return None, None, f"proposal_error: {type(exc).__name__}"


def _match_rules(rules: List[Dict[str, Any]], verdict: Dict[str, Any]) -> List[Dict[str, Any]]:
    label = str(verdict.get("label") or "").lower()
    if label not in ("malicious", "suspicious"):
        return []
    kind = "ip_reputation" if verdict.get("indicator_type") == "ip" else "domain_reputation"
    confidence = _as_int(verdict.get("confidence"))
    matched = []
    for rule in rules:
        if not rule.get("enabled"):
            continue
        if rule.get("kind") != kind:
            continue
        if rule.get("match_label") != label:
            continue
        if confidence < _as_int(rule.get("min_confidence")):
            continue
        matched.append(rule)
    return matched


def _metric(name: str, labels: str = "") -> None:
    try:
        from app.core.metrics import inc
        inc(name, 1, labels)
    except Exception:
        pass


async def _create_verdict_alert(
    db: AsyncSession, rule: Dict[str, Any], verdict: Dict[str, Any], *,
    agent_id: Any, process_name: str, context: Dict[str, Any],
    source_alert_id: Optional[int], role: Optional[str],
) -> List[Alert]:
    created: List[Alert] = []
    indicator = verdict["indicator"]
    indicator_type = verdict["indicator_type"]
    proposal, proposal_outcome, proposal_note = (None, None, None)
    if rule.get("auto_propose"):
        proposal, proposal_outcome, proposal_note = await _propose_rule(
            db, rule, verdict, agent_id=agent_id,
            source_alert_id=source_alert_id, role=role,
        )
    evidence: Dict[str, Any] = {
        "source": "sentinelx",
        "sentinelx_rule_id": rule["id"],
        "indicator": indicator,
        "indicator_type": indicator_type,
        "verdict": {
            "label": verdict.get("label"),
            "confidence": verdict.get("confidence"),
            "source": verdict.get("source"),
            "evidence": verdict.get("evidence") or {},
        },
        "context": context,
    }
    if source_alert_id:
        evidence["source_alert_id"] = source_alert_id
    if proposal is not None:
        evidence["proposed_rule_id"] = proposal.id
        evidence["proposed_state"] = proposal_outcome or "proposed"
        if getattr(proposal, "created_at", None) is not None:
            evidence["proposal_created_at"] = proposal.created_at.isoformat()
    elif proposal_note:
        evidence["proposal_note"] = proposal_note

    if indicator_type == "ip":
        tactic = "Command and Control"
        technique_id = "T1071"
        technique_name = "Application Layer Protocol"
        summary = f"{indicator} ({verdict.get('label')} {verdict.get('confidence', 0)}%)"
    else:
        tactic = "Command and Control"
        technique_id = "T1071.004"
        technique_name = "DNS"
        summary = f"{indicator} ({verdict.get('label')} {verdict.get('confidence', 0)}%)"
    desc = f"[SentinelX {rule['id']}] {indicator_type} {summary}"
    if proposal is not None:
        desc += f" -> proposta {proposal.provider} {proposal.action} ({proposal.state})"
    elif proposal_note:
        desc += f" -> proposta non creata ({proposal_note})"
    alert = Alert(
        agent_id=agent_id,
        severity=rule.get("severity") or SEV_HIGH,
        process_name=(process_name or "network")[:255],
        event_type=f"sentinelx_{indicator_type}_verdict",
        description=desc[:2000],
        mitre_tactic_id=tactic,
        mitre_technique_id=technique_id,
        mitre_tactic_name=tactic,
        mitre_technique_name=technique_name,
        evidence=evidence,
    )
    db.add(alert)
    await db.flush()
    created.append(alert)
    _metric("aegis_sentinelx_alerts_total", f'rule="{rule["id"]}"')
    if proposal is not None:
        outcome = proposal_outcome or "proposed"
        _metric("aegis_sentinelx_proposals_total", f'rule="{rule["id"]}",result="{outcome}"')
    elif proposal_note:
        _metric("aegis_sentinelx_proposals_total", f'rule="{rule["id"]}",result="skipped"')
    return created


async def handle_alert_verdicts(
    db: AsyncSession, alert: Alert, verdicts: Iterable[Dict[str, Any]],
) -> List[Alert]:
    """Turn enrichment verdicts for an alert into SentinelX alerts/proposals."""
    try:
        rules = await load_rules(db, include_internal=True)
    except Exception:
        logger.exception("SentinelX rules could not be loaded")
        return []
    created: List[Alert] = []
    context = {
        "trigger": "alert_enrichment",
        "source_alert_id": alert.id,
        "source_event_type": alert.event_type,
        "process_name": alert.process_name,
        "process_path": alert.process_path,
    }
    for verdict in verdicts:
        matched = _match_rules(rules, verdict)
        if not matched:
            continue
        for rule in matched:
            cooldown_key = (
                f"alert:{rule['id']}:{verdict['indicator']}:{alert.agent_id}"
            )
            if not await _claim_cooldown(cooldown_key, DEFAULT_COOLDOWN_S):
                continue
            if verdict.get("indicator_type") == "ip":
                role = _role_from_evidence(alert, verdict["indicator"])
            else:
                role = None
            try:
                created.extend(await _create_verdict_alert(
                    db, rule, verdict,
                    agent_id=alert.agent_id,
                    process_name=alert.process_name or "unknown",
                    context=context,
                    source_alert_id=alert.id,
                    role=role,
                ))
            except Exception:
                logger.exception(
                    "SentinelX verdict handling failed for %s rule %s",
                    verdict.get("indicator"), rule.get("id"),
                )
    return created


def _role_from_evidence(alert: Alert, indicator: str) -> Optional[str]:
    ev = alert.evidence if isinstance(alert.evidence, dict) else {}
    src = str(ev.get("src_ip") or "")
    dst = str(ev.get("dst_ip") or "")
    if indicator and indicator == src and indicator != dst:
        return "src"
    if indicator and indicator == dst:
        return "dst"
    return None


async def observe_flow(db: AsyncSession, agent_id: Any, data: Dict[str, Any]) -> List[Alert]:
    """Evaluate a NETWORK_FLOW against cached SentinelX verdicts/rules.

    Never calls external providers inline: unknown indicators are enriched in
    a detached background task (cooldown-gated) and picked up on later flows.
    """
    try:
        rules = await load_rules(db, include_internal=True)
    except Exception:
        logger.exception("SentinelX rules could not be loaded for flow")
        return []
    candidates = extract_flow_indicators(data)
    if not candidates:
        return []
    created: List[Alert] = []
    flow_context = {
        "trigger": "network_flow",
        "flow_id": data.get("flow_id"),
        "src_ip": data.get("src_ip"),
        "src_port": data.get("src_port"),
        "dst_ip": data.get("dst_ip"),
        "dst_port": data.get("dst_port"),
        "flow_proto": data.get("flow_proto"),
        "dns_qname": data.get("dns_qname"),
        "owner_process": data.get("owner_process"),
        "agent_id": str(agent_id),
    }
    for indicator_type, indicator, role in candidates:
        try:
            if indicator_type == "ip":
                verdict = await lookup_cached_ip_verdict(db, indicator)
            else:
                verdict = await lookup_cached_domain_verdict(db, indicator)
        except Exception:
            logger.exception("SentinelX cached lookup failed for %s", indicator)
            verdict = None
        if verdict is None:
            await schedule_indicator_enrichment(db, indicator_type, indicator)
            continue
        matched = _match_rules(rules, verdict)
        if not matched:
            continue
        for rule in matched:
            cooldown_key = f"flow:{rule['id']}:{indicator}:{agent_id}"
            if not await _claim_cooldown(cooldown_key, DEFAULT_COOLDOWN_S):
                continue
            try:
                created.extend(await _create_verdict_alert(
                    db, rule, verdict,
                    agent_id=agent_id,
                    process_name=str(data.get("owner_process") or "network-flow"),
                    context=flow_context,
                    source_alert_id=None,
                    role=role,
                ))
            except Exception:
                logger.exception(
                    "SentinelX flow verdict handling failed for %s rule %s",
                    indicator, rule.get("id"),
                )
    return created


async def schedule_indicator_enrichment(
    db: AsyncSession, indicator_type: str, indicator: str,
) -> None:
    """Fetch missing OSINT off the request path when a provider is configured."""
    try:
        providers = await provider_status(db)
        if not any(providers.values()):
            return
    except Exception:
        return
    if not await _claim_cooldown(f"enrich:{indicator_type}:{indicator}", 300):
        return
    try:
        asyncio.create_task(_enrich_indicator_background(indicator_type, indicator))
    except RuntimeError:
        pass


async def _enrich_indicator_background(indicator_type: str, indicator: str) -> None:
    try:
        async with AsyncSessionLocal() as db:
            if indicator_type == "ip":
                await enrich_ip(db, indicator, fetch_missing=True)
            else:
                await enrich_domain(db, indicator, fetch_missing=True)
            await db.commit()
    except Exception:
        logger.exception("SentinelX background enrichment failed for %s", indicator)


async def list_recent_verdicts(db: AsyncSession, limit: int = 50) -> List[Dict[str, Any]]:
    stmt = (
        select(Alert)
        .where(Alert.event_type.like("sentinelx_%"))
        .order_by(Alert.timestamp.desc(), Alert.id.desc())
        .limit(max(1, min(limit, 200)))
    )
    alerts = list((await db.execute(stmt)).scalars().all())
    agent_ids = {a.agent_id for a in alerts if a.agent_id}
    hosts: Dict[str, str] = {}
    if agent_ids:
        rows = await db.execute(
            select(Agent.agent_id, Agent.hostname).where(Agent.agent_id.in_(agent_ids))
        )
        hosts = {str(r[0]): r[1] for r in rows}
    return [
        {
            "id": a.id,
            "timestamp": a.timestamp.isoformat() if a.timestamp else None,
            "severity": a.severity,
            "agent_id": str(a.agent_id),
            "agent_hostname": hosts.get(str(a.agent_id)),
            "process_name": a.process_name,
            "event_type": a.event_type,
            "description": a.description,
            "is_resolved": a.is_resolved,
            "evidence": a.evidence if isinstance(a.evidence, dict) else {},
        }
        for a in alerts
    ]


async def list_proposals(db: AsyncSession, limit: int = 50) -> List[Dict[str, Any]]:
    stmt = (
        select(PolicyRule)
        .where(PolicyRule.created_by == SENTINELX_ACTOR)
        .order_by(PolicyRule.created_at.desc())
        .limit(max(1, min(limit, 200)))
    )
    rules = list((await db.execute(stmt)).scalars().all())
    targets = {r.target for r in rules if r.target_type == "agent" and r.target}
    labels: Dict[str, str] = {}
    for target in targets:
        try:
            agent = await db.get(Agent, uuid.UUID(str(target)))
        except (ValueError, AttributeError):
            agent = None
        if agent is not None:
            labels[str(target)] = agent.hostname or str(agent.agent_id)
    return [
        {
            "id": r.id,
            "action": r.action,
            "selector": r.selector,
            "value": r.value,
            "match": r.match or {},
            "ttl_s": r.ttl_s,
            "scope": r.scope,
            "reason": r.reason,
            "incident_id": r.incident_id,
            "ticket_ref": r.ticket_ref,
            "state": r.state,
            "provider": r.provider,
            "target_type": r.target_type,
            "target": r.target,
            "target_label": labels.get(str(r.target)) if r.target else None,
            "created_by": r.created_by,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
            "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            "last_error": r.last_error,
        }
        for r in rules
    ]
