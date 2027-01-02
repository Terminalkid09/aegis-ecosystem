from fastapi import APIRouter, Depends, HTTPException, Query, status, BackgroundTasks
from app.core.deps import get_current_user
from app.services import osint_service
from app.services import osint_extended
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.database.connection import get_db
from app.database.models import OSINTReport
from app.core.logging import get_logger
import ipaddress
import re
from typing import List
from pydantic import BaseModel

logger = get_logger(__name__)
router = APIRouter(tags=["OSINT"])

class BatchLookupRequest(BaseModel):
    ips: List[str]

@router.get("/ip/{ip_address}")
async def ip_lookup(ip_address: str, force: bool = False, db: AsyncSession = Depends(get_db), user=Depends(get_current_user)):
    # Audit S2: l'endpoint era anonimo e, con IP non in cache, eseguiva la
    # chiamata REALE ai provider (VT/Shodan/AbuseIPDB): quota consumabile da
    # chiunque e uso della piattaforma come probe gratuito. Ora serve un
    # utente autenticato (il risultato in cache era già pubblico).
    try:
        ipaddress.ip_address(ip_address)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid IP address format")

    if not force:
        cached = await osint_service.get_cached_result(db, "ip", ip_address)
        if cached: return {"cached": True, "data": cached}
    
    data = await osint_service.fetch_ip_info(ip_address, db)
    await osint_service.save_osint_result(db, "ip", ip_address, data)
    return {"cached": False, "data": data}

@router.get("/domain/{domain}")
async def domain_lookup(domain: str, force: bool = False, db: AsyncSession = Depends(get_db), user=Depends(get_current_user)):
    # Audit S2: come /ip — nessuna enrichment live per anonimi.
    domain_regex = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
    if not domain_regex.match(domain):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid domain format")

    if not force:
        cached = await osint_service.get_cached_result(db, "domain", domain)
        if cached: return {"cached": True, "data": cached}

    data = await osint_service.fetch_domain_info(domain, db)
    await osint_service.save_osint_result(db, "domain", domain, data)
    return {"cached": False, "data": data}

@router.post("/batch")
async def batch_ip_lookup(payload: BatchLookupRequest, db: AsyncSession = Depends(get_db),
                          # Audit: il batch costa (Shodan/Abuse/VT) e scrive in DB:
                          # solo utenti autenticati, mai anonimi.
                          user=Depends(get_current_user)):
    if len(payload.ips) > 50:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Max 50 IPs per batch")
    results = {}
    for ip in payload.ips[:50]:
        try:
            ipaddress.ip_address(ip)
            cached = await osint_service.get_cached_result(db, "ip", ip)
            if cached:
                results[ip] = {"cached": True, "data": cached}
            else:
                data = await osint_service.fetch_ip_info(ip, db)
                await osint_service.save_osint_result(db, "ip", ip, data)
                results[ip] = {"cached": False, "data": data}
        except ValueError:
            results[ip] = {"error": "Invalid IP"}
    return {"results": results}

@router.post("/enrich")
async def auto_enrich(ip: str = Query(...), background_tasks: BackgroundTasks = None, db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP")
    async def _enrich(ip: str):
        # Fresh session: the request-scoped `db` is closed after response,
        # so background work must open its own (was reusing `db` -> crash).
        from app.database.connection import AsyncSessionLocal
        async with AsyncSessionLocal() as fresh:
            cached = await osint_service.get_cached_result(fresh, "ip", ip)
            if not cached:
                data = await osint_service.fetch_ip_info(ip)
                await osint_service.save_osint_result(fresh, "ip", ip, data)
                logger.info("Auto-enriched IP: %s", ip)
    if background_tasks:
        background_tasks.add_task(_enrich, ip)
        return {"status": "enrichment_scheduled", "ip": ip}
    else:
        await _enrich(ip)
        return {"status": "enriched", "ip": ip}

@router.get("/feeds/status")
async def osint_feed_status(db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    """Configured OSINT/feed capabilities without exposing any key value."""
    configured = {}
    for name in ("virustotal", "abuseipdb", "shodan", "urlscan", "otx"):
        try:
            configured[name] = bool(await osint_service._provider_key(db, name))
        except Exception:
            configured[name] = False
    flags = osint_extended.extended_provider_flags(configured)
    return {
        "providers": {
            name: configured.get(name, False)
            for name in ("virustotal", "abuseipdb", "shodan", "urlscan", "otx")
        },
        "extended": flags,
        "local_first": True,
    }


@router.get("/cve/{cve_id}")
async def cve_lookup(cve_id: str, db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    """Local NVD feed first; optional online NVD only when explicitly enabled."""
    cve = cve_id.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
        raise HTTPException(status_code=400, detail="Invalid CVE id")
    local = osint_extended.lookup_local_cve(cve)
    if local.get("found"):
        return local
    if bool(getattr(osint_extended.settings, "OSINT_NVD_ONLINE_ENABLED", False)):
        online = await osint_extended.nvd_online_lookup(cve)
        if online.get("found"):
            return online
        local["online_error"] = online.get("error")
    return local


@router.get("/history")
async def osint_history(limit: int = Query(10, ge=1, le=100), db: AsyncSession = Depends(get_db), _user = Depends(get_current_user)):
    stmt = select(OSINTReport).order_by(OSINTReport.created_at.desc()).limit(limit)
    result = await db.execute(stmt)
    items = [
        {
            "query": item.query,
            "source": item.source,
            "created_at": item.created_at,
            "cached_until": item.cached_until
        }
        for item in result.scalars().all()
    ]
    return {"items": items}
