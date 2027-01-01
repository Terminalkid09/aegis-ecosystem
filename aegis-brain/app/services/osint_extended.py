"""Local-first extended OSINT sources.

The original IP/domain lookup uses VirusTotal, AbuseIPDB, Shodan and DNS.
This module adds optional sources without making them mandatory:

- local feed directory (`OSINT_LOCAL_FEED_DIR`) parsed for Feodo Tracker,
  CIRCL passive-DNS-style records, Spamhaus local mirrors and NVD CVE entries;
- URLScan.io and AlienVault OTX adapters, called only when an API key is set;
- optional Spamhaus DNSBL query (`OSINT_SPAMHAUS_DNSBL_ENABLED`, default off).

No source is fabricated. Unconfigured providers are omitted from `sources`
to preserve the legacy response contract, and are reported in the additive
`extended_sources` object with an explicit status. Feed files are read-only
local data; nothing is sent to an external provider unless its key is set and
the corresponding adapter is called.
"""
from __future__ import annotations

import asyncio
import csv
import ipaddress
import json
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

import httpx

from app.core.config import settings

EXTENDED_KEYED_PROVIDERS = ("urlscan", "otx")
_EXTENDED_SOURCE_NAMES = ("local_feeds", "urlscan", "otx", "spamhaus_dnsbl")
_MAX_FEED_FILES = 64
_MAX_FEED_BYTES = 16 * 1024 * 1024
_MAX_RECORDS_PER_VALUE = 20
_FEED_HINTS = {
    "feodo": "feodo",
    "spamhaus": "spamhaus",
    "circl": "circl",
    "nvd": "nvd",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def feed_dir() -> Optional[Path]:
    raw = str(getattr(settings, "OSINT_LOCAL_FEED_DIR", "") or "").strip()
    if not raw:
        return None
    path = Path(raw).expanduser()
    return path if path.is_dir() else None


def _feed_kind(name: str) -> str:
    low = name.lower()
    for kind, hint in _FEED_HINTS.items():
        if hint in low:
            return kind
    return "generic"


def _load_json(path: Path) -> Any:
    raw = path.read_bytes()
    if len(raw) > _MAX_FEED_BYTES:
        raise ValueError("feed file too large")
    return json.loads(raw.decode("utf-8-sig"))


def _load_csv(path: Path) -> List[Dict[str, str]]:
    raw = path.read_bytes()
    if len(raw) > _MAX_FEED_BYTES:
        raise ValueError("feed file too large")
    text = raw.decode("utf-8-sig", errors="replace")
    return list(csv.DictReader(text.splitlines()))


def _as_records(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        vulnerabilities = payload.get("vulnerabilities")
        if isinstance(vulnerabilities, list):
            out: List[Dict[str, Any]] = []
            for item in vulnerabilities:
                if isinstance(item, dict):
                    inner = item.get("cve")
                    out.append(inner if isinstance(inner, dict) else item)
            return out
        for key in ("data", "results", "items", "records", "entries", "feed"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        return [payload]
    return []


def _first_text(record: Dict[str, Any], keys: Iterable[str]) -> str:
    for key in keys:
        value = record.get(key)
        if isinstance(value, (str, int, float)) and str(value).strip():
            return str(value).strip()
    return ""


def _record_values(kind: str, record: Dict[str, Any]) -> Tuple[List[str], List[str], bool, bool]:
    """Return (ips, domains, malicious, suspicious) for one feed record."""
    if kind == "spamhaus":
        raw = _first_text(record, ("ip", "ip_address", "address", "domain", "indicator", "value"))
        ips: List[str] = []
        domains: List[str] = []
        if raw:
            try:
                ipaddress.ip_address(raw)
                ips.append(raw)
            except ValueError:
                domains.append(raw.lower())
        return ips, domains, True, False
    if kind == "feodo":
        raw = _first_text(record, ("dst_ip", "ip", "ip_address", "indicator", "value", "host"))
        domains_raw = _first_text(record, ("domain", "hostname"))
        ips = [raw] if raw else []
        domains = [domains_raw.lower()] if domains_raw else []
        return ips, domains, True, False
    # CIRCL passive-DNS records and generic feeds are context by default.
    raw = _first_text(record, ("ip", "ip_address", "answer", "indicator", "value"))
    domain = _first_text(record, ("domain", "hostname", "query", "rrname", "indicator", "value"))
    ips = [raw] if raw else []
    domains = [domain.lower()] if domain else []
    malicious = bool(record.get("malicious") is True)
    suspicious = bool(record.get("suspicious") is True)
    return ips, domains, malicious, suspicious


def load_local_feeds(directory: Optional[Path] = None) -> Dict[str, Any]:
    """Parse configured local feeds; failures are explicit, never fatal."""
    root = directory or feed_dir()
    result: Dict[str, Any] = {
        "directory_configured": bool(root),
        "directory": str(root) if root else None,
        "loaded_files": [],
        "errors": [],
        "ips": {},
        "domains": {},
        "cves": {},
        "counts": {"ip_records": 0, "domain_records": 0, "cve_records": 0},
        "loaded_at": _now_iso(),
    }
    if root is None:
        result["status"] = "not_configured"
        return result
    files: List[Path] = []
    for pattern in ("*.json", "*.jsonl", "*.csv", "*.txt"):
        files.extend(sorted(root.glob(pattern)))
    files = files[:_MAX_FEED_FILES]
    if not files:
        result["status"] = "empty"
        return result
    for path in files:
        if not path.is_file():
            continue
        kind = _feed_kind(path.name)
        try:
            if path.suffix.lower() == ".csv":
                records = _as_records(_load_csv(path))
            elif path.suffix.lower() in (".jsonl", ".ndjson"):
                records = []
                for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                    if line.strip():
                        item = json.loads(line)
                        if isinstance(item, dict):
                            records.append(item)
            elif path.suffix.lower() == ".txt":
                records = [
                    {"indicator": line.strip()}
                    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
                    if line.strip() and not line.strip().startswith("#")
                ]
            else:
                records = _as_records(_load_json(path))
            loaded = 0
            for record in records[:_MAX_FEED_BYTES]:
                if kind == "nvd" or "cve" in str(record.get("id", "")).lower():
                    cve_id = _first_text(record, ("id", "cve_id", "cve"))
                    if cve_id:
                        cve_id = cve_id.upper()
                        descriptions = record.get("descriptions") or record.get("description")
                        text = ""
                        if isinstance(descriptions, list):
                            for item in descriptions:
                                if isinstance(item, dict) and item.get("lang", "en") == "en":
                                    text = str(item.get("value") or "")
                                    break
                        elif isinstance(descriptions, str):
                            text = descriptions
                        metrics = record.get("metrics") if isinstance(record.get("metrics"), dict) else {}
                        severity = _first_text(record, ("severity", "baseSeverity"))
                        if not severity:
                            for metric in metrics.values():
                                if isinstance(metric, dict):
                                    for value in metric.values():
                                        if isinstance(value, dict):
                                            severity = _first_text(value, ("baseSeverity",))
                                            if severity:
                                                break
                                if severity:
                                    break
                        result["cves"][cve_id] = {
                            "id": cve_id,
                            "description": text[:2000],
                            "severity": severity.upper() or "UNKNOWN",
                            "published": _first_text(record, ("published", "published_date")),
                            "source": path.name,
                        }
                        result["counts"]["cve_records"] += 1
                        loaded += 1
                        continue
                ips, domains, malicious, suspicious = _record_values(kind, record)
                feed_name = path.stem[:80]
                for value in ips:
                    try:
                        ipaddress.ip_address(value)
                    except ValueError:
                        domain = value.lower()
                        if not domain or " " in domain:
                            continue
                        bucket = result["domains"].setdefault(domain, [])
                        if len(bucket) < _MAX_RECORDS_PER_VALUE:
                            bucket.append({
                                "feed": feed_name, "kind": kind, "malicious": malicious,
                                "suspicious": suspicious, "source": path.name,
                            })
                            result["counts"]["domain_records"] += 1
                            loaded += 1
                        continue
                    bucket = result["ips"].setdefault(value, [])
                    if len(bucket) < _MAX_RECORDS_PER_VALUE:
                        bucket.append({
                            "feed": feed_name, "kind": kind, "malicious": malicious,
                            "suspicious": suspicious, "source": path.name,
                        })
                        result["counts"]["ip_records"] += 1
                        loaded += 1
                for value in domains:
                    try:
                        ipaddress.ip_address(value)
                        bucket = result["ips"].setdefault(value, [])
                        bucket_name = "ips"
                    except ValueError:
                        if not value or " " in value or "/" in value:
                            continue
                        bucket = result["domains"].setdefault(value, [])
                        bucket_name = "domains"
                    if len(bucket) < _MAX_RECORDS_PER_VALUE:
                        bucket.append({
                            "feed": feed_name, "kind": kind, "malicious": malicious,
                            "suspicious": suspicious, "source": path.name,
                        })
                        if bucket_name == "ips":
                            result["counts"]["ip_records"] += 1
                        else:
                            result["counts"]["domain_records"] += 1
                        loaded += 1
            result["loaded_files"].append({
                "name": path.name, "kind": kind, "records": loaded,
            })
        except Exception as exc:
            result["errors"].append({
                "name": path.name, "error": type(exc).__name__,
            })
    result["status"] = "ok" if result["loaded_files"] else "error"
    return result


def _match(values: Dict[str, List[Dict[str, Any]]], key: str) -> List[Dict[str, Any]]:
    records = values.get(str(key or "").strip().lower() if not _looks_like_ip(key) else str(key).strip())
    return list(records or [])[:_MAX_RECORDS_PER_VALUE]


def _looks_like_ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def local_feed_match_ip(ip: str, directory: Optional[Path] = None) -> Dict[str, Any]:
    data = load_local_feeds(directory)
    records = _match(data["ips"], ip)
    return {
        "matched": bool(records),
        "records": records,
        "files": [item["name"] for item in data["loaded_files"]],
        "status": data["status"],
        "errors": data["errors"],
    }


def local_feed_match_domain(domain: str, directory: Optional[Path] = None) -> Dict[str, Any]:
    data = load_local_feeds(directory)
    records = _match(data["domains"], str(domain or "").strip().lower())
    return {
        "matched": bool(records),
        "records": records,
        "files": [item["name"] for item in data["loaded_files"]],
        "status": data["status"],
        "errors": data["errors"],
    }


def lookup_local_cve(cve_id: str, directory: Optional[Path] = None) -> Dict[str, Any]:
    cve = str(cve_id or "").strip().upper()
    missing = {
        "target": cve, "found": False, "source": "local_nvd_feed",
        "error": "invalid_cve_id",
    }
    if not cve.startswith("CVE-") or not cve[4:].replace("-", "").isdigit():
        return missing
    data = load_local_feeds(directory)
    item = data["cves"].get(cve)
    if item:
        return {"target": cve, "found": True, "source": "local_nvd_feed",
                "feed": item, "loaded_files": [f["name"] for f in data["loaded_files"]]}
    return {
        "target": cve, "found": False, "source": "local_nvd_feed",
        "error": "not_found_local",
        "loaded_files": [f["name"] for f in data["loaded_files"]],
        "online_enabled": bool(getattr(settings, "OSINT_NVD_ONLINE_ENABLED", False)),
    }


async def nvd_online_lookup(cve_id: str) -> Dict[str, Any]:
    """Optional NVD API lookup; only called when OSINT_NVD_ONLINE_ENABLED=true."""
    cve = str(cve_id or "").strip().upper()
    if not cve.startswith("CVE-") or not cve[4:].replace("-", "").isdigit():
        return {"error": "invalid_cve_id"}
    if not bool(getattr(settings, "OSINT_NVD_ONLINE_ENABLED", False)):
        return {"error": "online_disabled"}
    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveId": cve}, timeout=10.0,
            )
            if r.status_code != 200:
                return _http_error(r.status_code)
            payload = r.json()
            vulnerabilities = payload.get("vulnerabilities") if isinstance(payload, dict) else None
            if not isinstance(vulnerabilities, list) or not vulnerabilities:
                return {"error": "not_found"}
            cve_obj = vulnerabilities[0].get("cve") if isinstance(vulnerabilities[0], dict) else None
            if not isinstance(cve_obj, dict):
                return {"error": "malformed_response"}
            descriptions = cve_obj.get("descriptions") if isinstance(cve_obj.get("descriptions"), list) else []
            description = ""
            for item in descriptions:
                if isinstance(item, dict) and item.get("lang", "en") == "en":
                    description = str(item.get("value") or "")
                    break
            return {
                "target": cve,
                "found": True,
                "source": "nvd_api",
                "feed": {
                    "id": cve,
                    "description": description[:2000],
                    "severity": "UNKNOWN",
                    "published": str(cve_obj.get("published") or ""),
                    "source": "nvd_api",
                },
            }
    except Exception as exc:
        return _error_response(exc)


def extended_provider_flags(configured: Dict[str, bool]) -> Dict[str, Any]:
    local = load_local_feeds()
    return {
        "urlscan": {
            "configured": bool(configured.get("urlscan")),
            "requires_key": True,
        },
        "otx": {
            "configured": bool(configured.get("otx")),
            "requires_key": True,
        },
        "local_feeds": {
            "configured": local["directory_configured"],
            "status": local["status"],
            "directory": local["directory"],
            "files": len(local["loaded_files"]),
            "counts": local["counts"],
            "errors": local["errors"][:10],
        },
        "spamhaus_dnsbl": {
            "enabled": bool(getattr(settings, "OSINT_SPAMHAUS_DNSBL_ENABLED", False)),
            "requires_key": False,
            "mode": "dnsbl",
        },
    }


def _http_error(status_code: int) -> Dict[str, Any]:
    if status_code == 429:
        return {"error": "rate_limited", "status": status_code}
    if status_code in (401, 403):
        return {"error": "auth_error", "status": status_code}
    if status_code == 404:
        return {"error": "not_found", "status": status_code}
    return {"error": "provider_error", "status": status_code}


def _error_response(exc: Exception) -> Dict[str, Any]:
    return {"error": "exception", "exception": type(exc).__name__}


def valid_urlscan_result(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and "error" not in value
        and isinstance(value.get("total"), int)
        and not isinstance(value.get("total"), bool)
        and value.get("total") >= 0
    )


def valid_otx_result(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and "error" not in value
        and isinstance(value.get("pulses"), int)
        and not isinstance(value.get("pulses"), bool)
        and value.get("pulses") >= 0
    )


async def urlscan_lookup(client: httpx.AsyncClient, indicator: str, indicator_type: str,
                         key: str) -> Dict[str, Any]:
    if not key:
        return {"error": "api_key_not_configured"}
    scope = "ip" if indicator_type == "ip" else "domain"
    url = "https://urlscan.io/api/v1/search/"
    headers = {"api-key": key, "Accept": "application/json"}
    try:
        r = await client.get(
            url, headers=headers, params={"q": f"{scope}:{indicator}", "size": 100},
            timeout=10.0,
        )
        if r.status_code != 200:
            return _http_error(r.status_code)
        payload = r.json()
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            return {"error": "malformed_response"}
        results = [item for item in payload["results"] if isinstance(item, dict)]
        malicious = 0
        suspicious = 0
        for item in results:
            verdicts = item.get("verdicts") if isinstance(item.get("verdicts"), dict) else {}
            overall = verdicts.get("overall") if isinstance(verdicts.get("overall"), dict) else {}
            if overall.get("malicious") is True:
                malicious += 1
            elif overall.get("score", 0) and float(overall.get("score", 0) or 0) >= 50:
                suspicious += 1
        result = {
            "total": len(results),
            "malicious": malicious,
            "suspicious": suspicious,
            "scope": scope,
        }
        return result if valid_urlscan_result(result) else {"error": "malformed_response"}
    except Exception as exc:
        return _error_response(exc)


async def otx_lookup(client: httpx.AsyncClient, indicator: str, indicator_type: str,
                     key: str) -> Dict[str, Any]:
    if not key:
        return {"error": "api_key_not_configured"}
    section = "IPv4" if indicator_type == "ip" else "domain"
    url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{indicator}/general"
    headers = {"X-OTX-API-KEY": key, "Accept": "application/json"}
    try:
        r = await client.get(url, headers=headers, timeout=10.0)
        if r.status_code != 200:
            return _http_error(r.status_code)
        payload = r.json()
        if not isinstance(payload, dict):
            return {"error": "malformed_response"}
        pulse = payload.get("pulse_info") if isinstance(payload.get("pulse_info"), dict) else {}
        pulses = pulse.get("count")
        if not isinstance(pulses, int) or isinstance(pulses, bool) or pulses < 0:
            return {"error": "malformed_response"}
        reputation = payload.get("reputation")
        return {
            "pulses": pulses,
            "reputation": int(reputation) if isinstance(reputation, (int, float)) and not isinstance(reputation, bool) else 0,
            "validation": payload.get("validation") if isinstance(payload.get("validation"), list) else [],
        }
    except Exception as exc:
        return _error_response(exc)


def spamhaus_dnsbl_query(ip: str, resolver: Optional[Callable[[str], Any]] = None) -> Dict[str, Any]:
    """Return a deterministic DNSBL result. No network unless enabled by caller."""
    try:
        parsed = ipaddress.ip_address(str(ip))
    except ValueError:
        return {"error": "invalid_ip"}
    if not parsed.is_global:
        return {"listed": False, "skipped": "non_global_ip"}
    if parsed.version != 4:
        return {"listed": False, "skipped": "ipv6_not_supported"}
    query = ".".join(reversed(str(parsed).split("."))) + ".zen.spamhaus.org"
    lookup = resolver or (lambda host: socket.gethostbyname_ex(host))
    try:
        answer = lookup(query)
    except Exception as exc:
        # NXDOMAIN/non-listed is the normal negative answer in many resolvers.
        if type(exc).__name__ in ("gaierror", "herror", "socket.gaierror"):
            return {"listed": False, "query_suffix": "zen.spamhaus.org"}
        return {"error": "exception", "exception": type(exc).__name__}
    addresses: List[str] = []
    if isinstance(answer, str):
        addresses = [answer]
    elif isinstance(answer, tuple):
        for item in answer:
            if isinstance(item, (list, tuple)):
                addresses.extend(str(v) for v in item)
            elif isinstance(item, str):
                addresses.append(item)
    elif isinstance(answer, list):
        addresses = [str(v) for v in answer]
    listed = any(addr.startswith("127.0.0.") for addr in addresses)
    codes = sorted({addr for addr in addresses if addr.startswith("127.0.0.")})
    return {
        "listed": listed,
        "codes": codes,
        "query_suffix": "zen.spamhaus.org",
    }


async def spamhaus_dnsbl_lookup(
    ip: str, resolver: Optional[Callable[[str], Any]] = None
) -> Dict[str, Any]:
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(spamhaus_dnsbl_query, ip, resolver), timeout=2.0
        )
    except asyncio.TimeoutError:
        return {"error": "timeout"}
    except Exception as exc:
        return _error_response(exc)
