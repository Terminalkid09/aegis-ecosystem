"""OSINT provider lookups with provenance and secret-safe error handling.

Providers used:
- VirusTotal (IP/domain reputation)
- AbuseIPDB (IP abuse confidence)
- Shodan (IP context: country/org/isp)
- DNS resolution (domain context only, never a reputation verdict)

No provider response is fabricated: missing keys, timeouts, rate limits and
provider errors are preserved as explicit error entries and are never logged
or cached with the API key value.
"""
import asyncio
import ipaddress
import math
import re
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.core.config import settings
from app.core.logging import get_logger
from app.database.connection import AsyncSessionLocal
from app.database.models import OSINTReport
from app.services import osint_extended

logger = get_logger(__name__)

# One bounded attempt per provider; no automatic retry (quota protection).
PROVIDER_TIMEOUT_S = 10.0
_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$"
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(str(ip))
        return True
    except ValueError:
        return False


def _valid_domain(domain: str) -> bool:
    return isinstance(domain, str) and bool(_DOMAIN_RE.fullmatch(domain))


def _error_response(exc: Exception) -> Dict[str, Any]:
    """Never expose request URLs/headers (they can carry provider API keys)."""
    return {"error": "exception", "exception": type(exc).__name__}


def _http_error(status_code: int) -> Dict[str, Any]:
    if status_code == 429:
        return {"error": "rate_limited", "status": status_code}
    if status_code in (401, 403):
        return {"error": "auth_error", "status": status_code}
    if status_code == 404:
        return {"error": "not_found", "status": status_code}
    return {"error": "provider_error", "status": status_code}


def _malformed_response() -> Dict[str, Any]:
    return {"error": "malformed_response"}


VT_COUNT_KEYS = ("malicious", "suspicious", "harmless", "undetected")
_SHODAN_TEXT_KEYS = ("isp", "org", "country_name", "city")


def _valid_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _valid_score(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and 0 <= value <= 100
    )


def has_valid_vt_counts(value: Any) -> bool:
    """True only when present VirusTotal engine counters are non-negative ints."""
    if not isinstance(value, dict):
        return False
    present = [key for key in VT_COUNT_KEYS if key in value]
    if not present:
        return False
    return all(_valid_count(value.get(key)) for key in present)


def has_valid_abuse_score(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    return _valid_score(value.get("abuseConfidenceScore"))


def has_valid_shodan_context(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    return any(
        isinstance(value.get(key), str) and bool(value.get(key).strip())
        for key in _SHODAN_TEXT_KEYS
    )


def source_status(value: Any) -> str:
    """Stable status for one provider payload: ok | <error> | missing."""
    if not isinstance(value, dict) or not value:
        return "missing"
    err = value.get("error")
    if err:
        return str(err)
    return "ok"


def provider_statuses(data: Optional[Dict[str, Any]]) -> Dict[str, str]:
    src = data.get("sources") if isinstance(data, dict) else None
    src = src if isinstance(src, dict) else {}
    return {name: source_status(value) for name, value in src.items()}


def usable_provider_data(data: Optional[Dict[str, Any]]) -> bool:
    statuses = provider_statuses(data)
    src = data.get("sources") if isinstance(data, dict) else None
    src = src if isinstance(src, dict) else {}
    validators = {
        "virustotal": has_valid_vt_counts,
        "abuseipdb": has_valid_abuse_score,
        "shodan": has_valid_shodan_context,
    }
    # DNS is context, not reputation evidence; a failed DNS lookup alone is
    # not usable OSINT data. A 200 payload with malformed fields is not usable
    # either, even if it has no explicit error key.
    for name, status in statuses.items():
        if name == "dns" or status != "ok":
            continue
        validator = validators.get(name)
        if validator is None or validator(src.get(name)):
            return True
    return False


async def get_cached_result(db: AsyncSession, scan_type: str, target: str) -> Optional[Dict[str, Any]]:
    stmt = (
        select(OSINTReport)
        .where(
            OSINTReport.query == target,
            OSINTReport.source == scan_type,
            OSINTReport.cached_until >= datetime.now(timezone.utc)
        )
        .order_by(OSINTReport.created_at.desc())
    )
    result = await db.execute(stmt)
    rec = result.scalars().first()
    if not rec or not isinstance(rec.data, dict):
        return None
    data = dict(rec.data)
    cached_until = rec.cached_until.isoformat() if rec.cached_until else None
    created_at = rec.created_at.isoformat() if rec.created_at else None
    fetched_raw = data.get("fetched_at")
    age = None
    try:
        if fetched_raw:
            age = max(0, int((datetime.now(timezone.utc) - datetime.fromisoformat(str(fetched_raw))).total_seconds()))
    except (TypeError, ValueError):
        age = None
    data["_cache"] = {
        "hit": True,
        "cached_until": cached_until,
        "created_at": created_at,
        "age_seconds": age,
    }
    return data


def cache_ttl_for(data: Optional[Dict[str, Any]]) -> int:
    """Full TTL only when at least one provider returned usable data."""
    return int(settings.OSINT_CACHE_TTL) if usable_provider_data(data) else 60


async def save_osint_result(db: AsyncSession, scan_type: str, target: str, data: Dict[str, Any], ttl_seconds: Optional[int] = None):
    ttl = ttl_seconds if ttl_seconds is not None else cache_ttl_for(data)
    cached_until = datetime.now(timezone.utc) + timedelta(seconds=max(30, int(ttl)))
    rec = OSINTReport(query=target, source=scan_type, data=data, cached_until=cached_until)
    db.add(rec)
    await db.commit()
    return rec


async def _provider_key(db: Optional[AsyncSession], name: str) -> str:
    """Chiave effettiva: env vince, poi override DB (integration_settings)."""
    if db is None:
        from app.services.integration_settings import get_key
        async with AsyncSessionLocal() as session:
            return await get_key(session, name)
    from app.services.integration_settings import get_key
    return await get_key(db, name)


async def _shodan_lookup(client: httpx.AsyncClient, ip: str,
                         db: Optional[AsyncSession] = None) -> Dict[str, Any]:
    key = await _provider_key(db, "shodan")
    if not key:
        return {"error": "api_key_not_configured"}
    url = f"https://api.shodan.io/shodan/host/{ip}?key={key}"
    try:
        r = await client.get(url, timeout=PROVIDER_TIMEOUT_S)
        if r.status_code == 200:
            data = r.json()
            if not has_valid_shodan_context(data):
                return _malformed_response()
            return {
                "isp": data.get("isp") or "Unknown",
                "org": data.get("org") or "Unknown",
                "country": data.get("country_name") or "Unknown",
                "city": data.get("city") or "Unknown"
            }
        return _http_error(r.status_code)
    except Exception as exc:
        return _error_response(exc)


async def _abuseipdb_lookup(client: httpx.AsyncClient, ip: str,
                            db: Optional[AsyncSession] = None) -> Dict[str, Any]:
    key = await _provider_key(db, "abuseipdb")
    if not key:
        return {"error": "api_key_not_configured"}
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": key, "Accept": "application/json"}
    try:
        r = await client.get(url, headers=headers, params={"ipAddress": ip}, timeout=PROVIDER_TIMEOUT_S)
        if r.status_code == 200:
            payload = r.json()
            data = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(data, dict) or not _valid_score(data.get("abuseConfidenceScore")):
                return _malformed_response()
            total_reports = data.get("totalReports", 0)
            if not _valid_count(total_reports):
                return _malformed_response()
            return {
                "abuseConfidenceScore": data.get("abuseConfidenceScore"),
                "totalReports": total_reports,
                "lastReportedAt": data.get("lastReportedAt", "N/A")
            }
        return _http_error(r.status_code)
    except Exception as exc:
        return _error_response(exc)


async def _virustotal_lookup(client: httpx.AsyncClient, ip: str,
                             db: Optional[AsyncSession] = None) -> Dict[str, Any]:
    key = await _provider_key(db, "virustotal")
    if not key:
        return {"error": "api_key_not_configured"}
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": key, "Accept": "application/json"}
    try:
        r = await client.get(url, headers=headers, timeout=PROVIDER_TIMEOUT_S)
        if r.status_code == 200:
            payload = r.json()
            data = payload.get("data") if isinstance(payload, dict) else None
            attrs = data.get("attributes") if isinstance(data, dict) else None
            last_stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else None
            if not has_valid_vt_counts(last_stats):
                return _malformed_response()
            return {
                "malicious": last_stats.get("malicious", 0),
                "suspicious": last_stats.get("suspicious", 0),
                "harmless": last_stats.get("harmless", 0),
                "undetected": last_stats.get("undetected", 0),
                "reputation": attrs.get("reputation", 0),
                "country": attrs.get("country", ""),
                "as_owner": attrs.get("as_owner", ""),
            }
        return _http_error(r.status_code)
    except Exception as exc:
        return _error_response(exc)


async def _extended_lookup(
    client: httpx.AsyncClient, indicator: str, indicator_type: str,
    db: Optional[AsyncSession], *, allow_dnsbl: bool,
) -> tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
    """Optional extended sources, omitted from `sources` unless active/matched."""
    urlscan_key = await _provider_key(db, "urlscan")
    otx_key = await _provider_key(db, "otx")
    configured = {"urlscan": bool(urlscan_key), "otx": bool(otx_key)}
    extended_sources: Dict[str, Dict[str, Any]] = {}
    urlscan: Optional[Dict[str, Any]] = None
    otx: Optional[Dict[str, Any]] = None
    if urlscan_key:
        urlscan = await osint_extended.urlscan_lookup(client, indicator, indicator_type, urlscan_key)
        extended_sources["urlscan"] = urlscan
    if otx_key:
        otx = await osint_extended.otx_lookup(client, indicator, indicator_type, otx_key)
        extended_sources["otx"] = otx
    if indicator_type == "ip":
        local = await asyncio.to_thread(osint_extended.local_feed_match_ip, indicator)
    else:
        local = await asyncio.to_thread(osint_extended.local_feed_match_domain, indicator)
    if local.get("matched"):
        extended_sources["local_feeds"] = {
            "matched": True,
            "feeds": [record.get("feed") for record in local.get("records", [])],
            "records": local.get("records", []),
            "files": local.get("files", []),
        }
    spamhaus: Optional[Dict[str, Any]] = None
    if allow_dnsbl and bool(getattr(settings, "OSINT_SPAMHAUS_DNSBL_ENABLED", False)):
        spamhaus = await osint_extended.spamhaus_dnsbl_lookup(indicator)
        extended_sources["spamhaus_dnsbl"] = spamhaus
    summary = osint_extended.extended_provider_flags(configured)
    summary["local_feeds"].update({
        "matched": bool(local.get("matched")),
        "files": local.get("files", []),
        "records": len(local.get("records", [])),
    })
    summary["urlscan"]["status"] = (
        source_status(urlscan) if urlscan is not None else "api_key_not_configured"
    )
    summary["otx"]["status"] = source_status(otx) if otx is not None else "api_key_not_configured"
    summary["spamhaus_dnsbl"]["status"] = (
        source_status(spamhaus) if spamhaus is not None else (
            "disabled" if allow_dnsbl else "not_applicable"
        )
    )
    return extended_sources, summary


async def fetch_ip_info(ip: str, db: Optional[AsyncSession] = None) -> Dict[str, Any]:
    if not _valid_ip(ip):
        return {"target": ip, "error": "invalid_ip", "sources": {}}
    async with httpx.AsyncClient() as client:
        shodan, abuse, vt = await asyncio.gather(
            _shodan_lookup(client, ip, db), _abuseipdb_lookup(client, ip, db),
            _virustotal_lookup(client, ip, db),
        )
        sources = {"shodan": shodan, "abuseipdb": abuse, "virustotal": vt}
        extended_sources, extended_summary = await _extended_lookup(
            client, ip, "ip", db, allow_dnsbl=True,
        )
        sources.update(extended_sources)
        return {
            "target": ip,
            "fetched_at": _now_iso(),
            "sources": sources,
            "provider_status": {k: source_status(v) for k, v in sources.items()},
            "extended_sources": extended_summary,
        }


async def _virustotal_domain_lookup(client: httpx.AsyncClient, domain: str,
                                    db: Optional[AsyncSession] = None) -> Dict[str, Any]:
    key = await _provider_key(db, "virustotal")
    if not key:
        return {"error": "api_key_not_configured"}
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": key, "Accept": "application/json"}
    try:
        r = await client.get(url, headers=headers, timeout=PROVIDER_TIMEOUT_S)
        if r.status_code == 200:
            payload = r.json()
            data = payload.get("data") if isinstance(payload, dict) else None
            attrs = data.get("attributes") if isinstance(data, dict) else None
            last_stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else None
            if not has_valid_vt_counts(last_stats):
                return _malformed_response()
            return {
                "malicious": last_stats.get("malicious", 0),
                "suspicious": last_stats.get("suspicious", 0),
                "harmless": last_stats.get("harmless", 0),
                "undetected": last_stats.get("undetected", 0),
                "reputation": attrs.get("reputation", 0),
                "registrar": attrs.get("registrar", ""),
                "creation_date": str(attrs.get("creation_date", "")),
            }
        return _http_error(r.status_code)
    except Exception as exc:
        return _error_response(exc)


async def fetch_domain_info(domain: str, db: Optional[AsyncSession] = None) -> Dict[str, Any]:
    """Fetch domain reputation even when DNS resolution fails.

    A malicious or sinkholed domain often does not resolve: the VirusTotal
    lookup must still run and be usable by SentinelX enrichment.
    """
    if not _valid_domain(domain):
        return {"target": domain, "error": "invalid_domain", "sources": {}}
    import socket
    dns: Dict[str, Any]
    try:
        ip = await asyncio.wait_for(
            asyncio.to_thread(socket.gethostbyname, domain), timeout=2.0
        )
        dns = {"resolved_ip": ip}
    except Exception as exc:
        dns = {"error": "resolve_failed", "exception": type(exc).__name__}
    async with httpx.AsyncClient() as client:
        vt = await _virustotal_domain_lookup(client, domain, db)
        extended_sources, extended_summary = await _extended_lookup(
            client, domain, "domain", db, allow_dnsbl=False,
        )
    sources = {"dns": dns, "virustotal": vt}
    sources.update(extended_sources)
    return {
        "target": domain,
        "fetched_at": _now_iso(),
        "sources": sources,
        "provider_status": {k: source_status(v) for k, v in sources.items()},
        "extended_sources": extended_summary,
    }
