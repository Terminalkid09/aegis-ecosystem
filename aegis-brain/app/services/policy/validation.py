"""WS-N rule validation: invariants 1-5 enforced before any state change."""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Iterable, List

from app.core.config import settings
from app.services.policy.constants import (
    ACTIONS, DNS_ACTIONS, DNS_SELECTORS, ERR_ACTION, ERR_AGENT_TARGET, ERR_ASN,
    ERR_ASN_UNSUPPORTED,
    ERR_AWS_ALLOW_ONLY, ERR_CIDR, ERR_CONTROL_PLANE, ERR_DNS_SINKHOLE_ONLY, ERR_DOMAIN,
    ERR_IP, ERR_MATCH_CIDR, ERR_MATCH_PORTS,     ERR_CATCH_ALL_BLOCK, ERR_ICMP_PORTS, ERR_MATCH_PROCESS, ERR_MATCH_PROTO,
    ERR_MATCH_TYPE, ERR_MATCH_UNKNOWN, ERR_PROVIDER, ERR_PROVIDER_MATCH,
    ERR_PROVIDER_SCOPE, ERR_PROVIDER_SELECTOR, ERR_REASON,
    ERR_SCOPE, ERR_SCOPE_BOTH, ERR_SELECTOR, ERR_SHARED_ASN, ERR_SHARED_CIDR,
    ERR_SINKHOLE, ERR_TARGET_OTHER, ERR_TTL_BOUNDS, ERR_TTL_REQUIRED,
    FIREWALL_PROVIDERS, MATCH_KEYS, PROVIDERS, SCOPES, SELECTORS, TARGET_TYPES,
    TTL_MAX_S, TTL_MIN_S, PolicyError,
)

_ASN_RE = re.compile(r"^AS\d{1,10}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)
_PROTOS = ("", "tcp", "udp", "icmp", "any")


def _networks(raw: str) -> List[ipaddress._BaseNetwork]:
    out = []
    for part in (raw or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            continue
    return out


def protected_cidrs() -> List[ipaddress._BaseNetwork]:
    raw = getattr(settings, "POLICY_PROTECTED_CIDRS", "127.0.0.0/8,::1/128")
    return _networks(raw) or _networks("127.0.0.0/8,::1/128")


def shared_cidrs() -> List[ipaddress._BaseNetwork]:
    raw = getattr(settings, "POLICY_SHARED_INFRA_CIDRS", "")
    return _networks(raw) or _networks(
        "8.8.8.0/24,8.8.4.0/24,1.1.1.0/24,1.0.0.0/24,9.9.9.0/24,"
        "208.67.222.0/24,151.101.0.0/16,104.16.0.0/13,"
        "2606:4700::/32,2001:4860:4860::/48"
    )


def _value_network(selector: str, value: str):
    if selector == "ip":
        addr = ipaddress.ip_address(value)
        return ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
    if selector == "cidr":
        return ipaddress.ip_network(value, strict=False)
    return None


def _overlaps_any(net, pool: Iterable) -> Any:
    for cand in pool:
        if net.version == cand.version and net.overlaps(cand):
            return cand
    return None


def validate_rule(data: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a create payload and return a normalized copy.

    Raises ``PolicyError`` with a stable literal message on every rejection.
    """
    if not isinstance(data, dict):
        raise PolicyError("rule payload must be an object")
    action = str(data.get("action") or "").strip().lower()
    if action not in ACTIONS:
        raise PolicyError(ERR_ACTION % data.get("action"))
    selector = str(data.get("selector") or "").strip().lower()
    if selector not in SELECTORS:
        raise PolicyError(ERR_SELECTOR % data.get("selector"))
    provider = str(data.get("provider") or "").strip().lower()
    if provider not in PROVIDERS:
        raise PolicyError(ERR_PROVIDER % data.get("provider"))
    scope = str(data.get("scope") or "ingress").strip().lower()
    if scope not in SCOPES:
        raise PolicyError(ERR_SCOPE % data.get("scope"))

    ttl = data.get("ttl_s")
    if ttl is None:
        raise PolicyError(ERR_TTL_REQUIRED)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not (TTL_MIN_S <= ttl <= TTL_MAX_S):
        raise PolicyError(ERR_TTL_BOUNDS)
    reason = str(data.get("reason") or "").strip()
    if len(reason) < 8:
        raise PolicyError(ERR_REASON)

    raw_value = data.get("value")
    value = str(raw_value if raw_value is not None else "").strip()
    if selector == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise PolicyError(ERR_IP % raw_value) from None
    elif selector == "cidr":
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise PolicyError(ERR_CIDR % raw_value) from None
    elif selector == "asn":
        if not _ASN_RE.match(value.upper()):
            raise PolicyError(ERR_ASN % raw_value)
        value = value.upper()
    else:
        value = value.lower().lstrip(".") if selector == "domain_suffix" else value.lower()
        if not _DOMAIN_RE.match(value):
            raise PolicyError(ERR_DOMAIN % raw_value)

    match = data.get("match")
    if match is None:
        match = {}
    if not isinstance(match, dict):
        raise PolicyError(ERR_MATCH_TYPE)
    normalized_match: Dict[str, Any] = {}
    for key, val in match.items():
        if key not in MATCH_KEYS:
            raise PolicyError(ERR_MATCH_UNKNOWN % key)
        if val is None or val == "" or val == []:
            continue
        if key in ("src_cidr", "dst_cidr"):
            try:
                normalized_match[key] = str(ipaddress.ip_network(str(val), strict=False))
            except ValueError:
                raise PolicyError(ERR_MATCH_CIDR % (key, val)) from None
        elif key == "proto":
            p = str(val).strip().lower()
            if p not in _PROTOS:
                raise PolicyError(ERR_MATCH_PROTO % val)
            normalized_match[key] = "tcp" if p in ("", "any") else p
        elif key in ("dst_ports", "src_ports"):
            if not isinstance(val, list) or not all(
                isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in val
            ):
                raise PolicyError(ERR_MATCH_PORTS % key)
            normalized_match[key] = list(val)
        elif key == "process":
            raise PolicyError(ERR_MATCH_PROCESS)

    if normalized_match.get("proto") == "icmp" and (
        "src_ports" in normalized_match or "dst_ports" in normalized_match
    ):
        raise PolicyError(ERR_ICMP_PORTS)

    target_type = data.get("target_type")
    target = data.get("target")
    if provider == "aegis_agent":
        if target_type not in TARGET_TYPES or not str(target or "").strip():
            raise PolicyError(ERR_AGENT_TARGET)
        target = str(target).strip()
    elif target_type or target:
        raise PolicyError(ERR_TARGET_OTHER)

    if action == "sinkhole":
        if provider != "dns_sinkhole" or selector not in DNS_SELECTORS:
            raise PolicyError(ERR_SINKHOLE)
    if provider == "dns_sinkhole":
        if action not in DNS_ACTIONS or selector not in DNS_SELECTORS:
            raise PolicyError(ERR_DNS_SINKHOLE_ONLY)
        if normalized_match:
            raise PolicyError("provider dns_sinkhole does not accept match fields")
    if provider in ("pfsense", "aws_sg"):
        if scope == "both":
            raise PolicyError(ERR_PROVIDER_SCOPE % provider)
        if "src_ports" in normalized_match:
            raise PolicyError(ERR_PROVIDER_MATCH % (provider, "src_ports"))
    if provider == "aws_sg" and action != "allow":
        raise PolicyError(ERR_AWS_ALLOW_ONLY)
    if provider in FIREWALL_PROVIDERS and selector not in ("ip", "cidr", "asn"):
        raise PolicyError(ERR_PROVIDER_SELECTOR % provider)

    # A block rule with an IP/CIDR selector and no explicit match must have a
    # direction it can map to; "both" cannot be a single C11 match.
    if provider != "dns_sinkhole" and selector in ("ip", "cidr"):
        has_explicit = "src_cidr" in normalized_match or "dst_cidr" in normalized_match
        if not has_explicit and scope == "both":
            raise PolicyError(ERR_SCOPE_BOTH)

    force_shared = bool(data.get("force_shared_ip") or False)
    if action == "block":
        # A /0 block (selector or explicit match) would deny all traffic and is
        # never a safe single-rule containment action. Refuse it before any
        # state change, including when force_shared_ip is set.
        if selector == "cidr":
            try:
                if ipaddress.ip_network(value, strict=False).prefixlen == 0:
                    raise PolicyError(ERR_CATCH_ALL_BLOCK)
            except ValueError as exc:
                if isinstance(exc, PolicyError):
                    raise
        for key in ("src_cidr", "dst_cidr"):
            if key in normalized_match:
                if ipaddress.ip_network(normalized_match[key], strict=False).prefixlen == 0:
                    raise PolicyError(ERR_CATCH_ALL_BLOCK)
        pools = protected_cidrs()
        net = _value_network(selector, value) if selector in ("ip", "cidr") else None
        if net is not None:
            hit = _overlaps_any(net, pools)
            if hit is not None:
                raise PolicyError(ERR_CONTROL_PLANE % value)
        for key in ("src_cidr", "dst_cidr"):
            if key in normalized_match:
                mnet = ipaddress.ip_network(normalized_match[key], strict=False)
                hit = _overlaps_any(mnet, pools)
                if hit is not None:
                    raise PolicyError(ERR_CONTROL_PLANE % normalized_match[key])
        if selector == "asn" and not force_shared:
            raise PolicyError(ERR_SHARED_ASN)
        shared = shared_cidrs()
        if not force_shared:
            if net is not None:
                hit = _overlaps_any(net, shared)
                if hit is not None:
                    raise PolicyError(ERR_SHARED_CIDR % (value, str(hit)))
            for key in ("src_cidr", "dst_cidr"):
                if key in normalized_match:
                    mnet = ipaddress.ip_network(normalized_match[key], strict=False)
                    hit = _overlaps_any(mnet, shared)
                    if hit is not None:
                        raise PolicyError(ERR_SHARED_CIDR % (normalized_match[key], str(hit)))

    # No provider can express a bare ASN in 5.0 (the C11 match carries
    # CIDRs only). Accepting it would generate an empty-match rule that drops
    # or allows all traffic, so refuse it before any state change.
    if selector == "asn":
        raise PolicyError(ERR_ASN_UNSUPPORTED)

    return {
        "action": action,
        "selector": selector,
        "value": value,
        "match": normalized_match,
        "ttl_s": ttl,
        "scope": scope,
        "reason": reason,
        "provider": provider,
        "target_type": target_type if provider == "aegis_agent" else None,
        "target": target if provider == "aegis_agent" else None,
        "force_shared_ip": force_shared,
        "incident_id": str(data["incident_id"])[:64] if data.get("incident_id") else None,
        "ticket_ref": str(data["ticket_ref"])[:255] if data.get("ticket_ref") else None,
    }


def effective_match(rule_or_data: Any) -> Dict[str, Any]:
    """Applied match for a rule: explicit match wins; selector maps by scope."""
    get = rule_or_data.get if isinstance(rule_or_data, dict) else lambda k, d=None: getattr(rule_or_data, k, d)
    selector = get("selector")
    value = get("value")
    scope = get("scope") or "ingress"
    m = dict(get("match") or {})
    if selector in ("ip", "cidr") and "src_cidr" not in m and "dst_cidr" not in m:
        if scope == "ingress":
            m["src_cidr"] = value
        elif scope == "egress":
            m["dst_cidr"] = value
        else:
            raise PolicyError(ERR_SCOPE_BOTH)
    return m
