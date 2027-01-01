"""ATT&CK coverage built from the same engines that evaluate alerts.

Covers static rules, Sigma, correlation and the SentinelX automatic verdict
rules. ``/network-coverage`` is the firewall/DNS view consumed by the Firewall
and DNS policy pages: detection rules, MITRE techniques and operational
capabilities backed by real parsers/providers.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.deps import get_current_user
from app.database.connection import get_db
from app.rules.mitre import technique_name
from app.rules.rule_definitions import STATIC_RULES
from app.rules.sigma import get_engine as get_sigma_engine
from app.services import sentinelx
from app.services.correlation import get_correlation_engine

router = APIRouter(tags=["Detections"])

_PRODUCT_PLATFORM = {
    "windows": "windows", "linux": "linux", "macos": "macos",
    "zeek": "network", "suricata": "network", "firewall": "network",
    "proxy": "network", "webserver": "network", "aegis": "network",
    "kraken": "deception",
}

_SENTINELX_TECHNIQUES = {
    "ip_reputation": ("T1071", "Command and Control"),
    "domain_reputation": ("T1071.004", "Command and Control"),
}


def validation_badge() -> Dict[str, Any]:
    """Explicit scope badge: coverage is an inventory, not a quality claim."""
    return {
        "badge": "BLOCKED",
        "gate": "AUD-29-13",
        "scope": "lab-only",
        "note": (
            "BLOCKED: no labelled operational corpus with provenance/checksum is "
            "evaluated at runtime; static/Sigma/lab results are LAB-ONLY and are "
            "not a production precision/recall claim."
        ),
    }


def _platform_for(logsource: Dict[str, Any]) -> str:
    product = str((logsource or {}).get("product") or "").lower()
    return _PRODUCT_PLATFORM.get(product, "other")


def _technique_entries(ids: List[str]) -> List[Dict[str, str]]:
    return [{"id": tech, "name": technique_name(tech) or tech} for tech in ids if tech]


def _sentinelx_rule_list(sentinelx_rules: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    rules = sentinelx_rules if sentinelx_rules is not None else sentinelx.DEFAULT_RULES
    return [r for r in rules if r.get("enabled", True)]


def coverage(platform: Optional[str] = None,
             sentinelx_rules: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    sigma = get_sigma_engine()
    correlation = get_correlation_engine()
    grouped: Dict[str, Dict[str, Any]] = {}

    def add(tech_id: str, technique: str, tactic: str, platform_name: str,
            rule_id: str, title: str, engine: str):
        key = tech_id or "UNMAPPED"
        entry = grouped.setdefault(key, {
            "technique_id": key, "technique": technique or key,
            "tactic": tactic or "unknown", "platforms": set(),
            "rules": [], "covered": False,
        })
        entry["platforms"].add(platform_name)
        entry["rules"].append({"id": rule_id, "title": title, "engine": engine})
        entry["covered"] = True

    for rule in STATIC_RULES:
        add(rule.mitre_technique_id, rule.mitre_technique, rule.mitre_tactic,
            "endpoint", rule.rule_id, rule.name, "static")
    for rule in sigma.executable_rules():
        platform_name = _platform_for(rule.logsource)
        for technique in rule.mitre_techniques() or ["UNMAPPED"]:
            add(technique, technique_name(technique) or technique, "sigma",
                platform_name, rule.id, rule.title, "sigma")
    for rule in correlation.rules():
        if not rule.executable:
            continue
        for technique in rule.mitre or ["UNMAPPED"]:
            add(technique, technique_name(technique) or technique, "correlation",
                "network", rule.id, rule.title, "correlation")
    for rule in _sentinelx_rule_list(sentinelx_rules):
        mapped = _SENTINELX_TECHNIQUES.get(str(rule.get("kind") or ""))
        if not mapped:
            continue
        tech, tactic = mapped
        add(tech, technique_name(tech) or tech, tactic, "network",
            str(rule.get("id")), str(rule.get("name") or rule.get("id")), "sentinelx")

    items = []
    for entry in grouped.values():
        entry["platforms"] = sorted(entry["platforms"])
        if platform and platform not in entry["platforms"]:
            continue
        items.append(entry)
    items.sort(key=lambda item: item["technique_id"])
    return {
        "platform": platform or "all",
        "items": items,
        "techniques_covered": len([i for i in items if i["covered"] and i["technique_id"] != "UNMAPPED"]),
        "rules_total": sum(len(i["rules"]) for i in items),
        "engines": {
            "sigma": sigma.coverage(),
            "correlation": correlation.coverage(),
            "sentinelx": {"rules_enabled": len(_sentinelx_rule_list(sentinelx_rules))},
        },
        "platforms": ["all", "windows", "linux", "macos", "network", "deception", "endpoint", "other"],
        "validation": validation_badge(),
    }


def _sigma_network_bucket(rule: Any) -> Optional[str]:
    ls = rule.logsource or {}
    product = str(ls.get("product") or "").lower()
    service = str(ls.get("service") or "").lower()
    text = f"{rule.id} {rule.title}".lower()
    is_dns = service == "dns" or "dns" in text
    if product == "firewall":
        return "dns" if is_dns else "firewall"
    if product == "zeek":
        return "dns" if is_dns else None
    if product == "aegis" and service == "flow":
        return "dns" if is_dns else "firewall"
    return None


def _correlation_network_bucket(rule: Any) -> Optional[str]:
    sources = set(rule.source_types or [])
    if not (sources & {"firewall", "flow", "zeek"}):
        return None
    text = f"{rule.id} {rule.title}".lower()
    match_keys = " ".join(str(k).lower() for k in (rule.match or {}).keys())
    if "dns" in text or "query" in match_keys or "rcode_name" in match_keys:
        return "dns"
    return "firewall"


def _network_entry(rule_id: str, title: str, engine: str,
                   techniques: List[str], severity: Optional[str] = None,
                   level: Optional[str] = None) -> Dict[str, Any]:
    return {
        "id": rule_id,
        "title": title,
        "engine": engine,
        "severity": severity or level,
        "mitre": _technique_entries(techniques),
    }


def _capabilities(sentinelx_rules: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    sx_ip = any(
        str(r.get("kind")) == "ip_reputation" and r.get("auto_propose")
        for r in sentinelx_rules
    )
    sx_dns = any(
        str(r.get("kind")) == "domain_reputation" and r.get("auto_propose")
        for r in sentinelx_rules
    )
    return {
        "firewall": [
            {"id": "policy_lifecycle", "available": True,
             "label": "Propose, approve, dry-run, apply with TTL and rollback",
             "detail": "Providers: aegis_agent (endpoint nftables/advfirewall), nftables, pfsense, aws_sg"},
            {"id": "siem_firewall_parsers", "available": True,
             "label": "Firewall log parsers: pfSense filterlog, iptables/ufw, Windows pfirewall",
             "detail": "Blocked connections normalized to network_denied with MITRE mapping"},
            {"id": "flow_firewall_detections", "available": True,
             "label": "Live NETWORK_FLOW Sigma and correlation detections",
             "detail": "Non-standard C2 ports, port sweep, repeated denied destination"},
            {"id": "observed_flows", "available": True,
             "label": "Observed flows with one-click rule prefill and packet capture handoff",
             "detail": "Live flow table fed by agent NETWORK_FLOW and NetFlow exporters"},
            {"id": "sentinelx_firewall_proposals", "available": sx_ip,
             "label": "SentinelX automatic draft firewall proposals (admin approval required)",
             "detail": "Targets the affected enrolled endpoint, egress/ingress host CIDR"},
        ],
        "dns": [
            {"id": "dns_policy_lifecycle", "available": True,
             "label": "DNS sinkhole and NXDOMAIN block rules with dry-run, TTL and rollback",
             "detail": "Provider dns_sinkhole on the Aegis resolver; exact domain and domain_suffix"},
            {"id": "siem_dns_parsers", "available": True,
             "label": "Zeek DNS parser (TSV/JSON) with query, qtype_name, rcode_name, answers",
             "detail": "Abused TLD, long-label tunneling, TXT tunnel and NXDOMAIN burst"},
            {"id": "flow_dns_detections", "available": True,
             "label": "Live NETWORK_FLOW DNS detections",
             "detail": "Abused TLD, long-label tunnel and tunneling burst on agent dns_qname"},
            {"id": "observed_dns_queries", "available": True,
             "label": "Observed DNS queries with sinkhole/block prefill",
             "detail": "Filter by domain; ownership and endpoint hostname from enrolled agents"},
            {"id": "sentinelx_dns_proposals", "available": sx_dns,
             "label": "SentinelX automatic draft DNS proposals (admin approval required)",
             "detail": "Draft block/sinkhole rule in proposed state with dedupe"},
        ],
    }


def network_coverage(sentinelx_rules: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Firewall/DNS detection catalog + capabilities for the console pages."""
    sigma = get_sigma_engine()
    correlation = get_correlation_engine()
    buckets: Dict[str, List[Dict[str, Any]]] = {"firewall": [], "dns": []}

    for rule in sigma.executable_rules():
        bucket = _sigma_network_bucket(rule)
        if bucket:
            buckets[bucket].append(_network_entry(
                rule.id, rule.title, "sigma", rule.mitre_techniques(), level=rule.level,
            ))
    for rule in correlation.executable_rules():
        bucket = _correlation_network_bucket(rule)
        if bucket:
            buckets[bucket].append(_network_entry(
                rule.id, rule.title, "correlation", list(rule.mitre), severity=rule.severity,
            ))
    sx_rules = _sentinelx_rule_list(sentinelx_rules)
    for rule in sx_rules:
        kind = str(rule.get("kind") or "")
        mapped = _SENTINELX_TECHNIQUES.get(kind)
        if not mapped:
            continue
        bucket = "dns" if kind == "domain_reputation" else "firewall"
        buckets[bucket].append(_network_entry(
            str(rule.get("id")), str(rule.get("name") or rule.get("id")),
            "sentinelx", [mapped[0]], severity=str(rule.get("severity") or ""),
        ))

    caps = _capabilities(sx_rules)
    sigma_cov = sigma.coverage()
    corr_cov = correlation.coverage()
    out: Dict[str, Any] = {
        "formats": {
            "firewall": ["pfsense", "iptables", "pfirewall"],
            "dns": ["zeek_dns"],
            "live": ["NETWORK_FLOW"],
        },
        "engines": {
            "sigma_rules_total": sigma_cov.get("rules_total", 0),
            "correlation_rules_total": corr_cov.get("rules_total", 0),
            "sentinelx_rules_enabled": len(sx_rules),
        },
        "generated_from": "live engines, not a static matrix",
        "validation": validation_badge(),
    }
    for bucket in ("firewall", "dns"):
        rules = buckets[bucket]
        tech_ids = sorted({t["id"] for r in rules for t in r["mitre"]})
        out[bucket] = {
            "rules": rules,
            "rule_count": len(rules),
            "techniques": _technique_entries(tech_ids),
            "capabilities": caps[bucket],
        }
    return out


@router.get("/coverage")
async def attack_coverage(
    platform: Optional[str] = Query(None, max_length=32),
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
):
    rules = None
    try:
        rules = await sentinelx.load_rules(db)
    except Exception:
        rules = None
    return coverage(platform, sentinelx_rules=rules)


@router.get("/network-coverage")
async def firewall_dns_coverage(
    db: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
):
    rules = None
    try:
        rules = await sentinelx.load_rules(db)
    except Exception:
        rules = None
    return network_coverage(sentinelx_rules=rules)
