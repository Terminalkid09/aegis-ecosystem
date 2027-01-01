"""WS-N constants, state machine and stable rejection messages."""
from __future__ import annotations

ACTIONS = ("block", "allow", "sinkhole")
SELECTORS = ("ip", "cidr", "asn", "domain", "domain_suffix")
PROVIDERS = ("nftables", "pfsense", "aws_sg", "dns_sinkhole", "aegis_agent")
DNS_PROVIDERS = ("dns_sinkhole",)
FIREWALL_PROVIDERS = ("nftables", "pfsense", "aws_sg", "aegis_agent")
DNS_ACTIONS = ("sinkhole", "block")
DNS_SELECTORS = ("domain", "domain_suffix")
SCOPES = ("ingress", "egress", "both")
TARGET_TYPES = ("agent", "group")
STATES = (
    "proposed", "approved", "delivering", "applied",
    "expired", "rolled_back", "failed", "pending_rollback",
)
DEVICE_STATES = ("pending", "applied", "failed", "pending_rollback", "expired")
MATCH_KEYS = ("src_cidr", "dst_cidr", "proto", "dst_ports", "src_ports", "process")

TTL_MIN_S = 60
TTL_MAX_S = 604800

# state -> allowed next states (single place for the state machine)
TRANSITIONS = {
    "proposed": {"approved"},
    "approved": {"delivering", "failed"},
    "delivering": {"applied", "failed", "pending_rollback"},
    "applied": {"rolled_back", "expired", "pending_rollback"},
    "failed": {"rolled_back", "delivering", "pending_rollback", "expired"},
    "pending_rollback": {"rolled_back", "expired"},
    "rolled_back": set(),
    "expired": set(),
}

# Stable error messages: tests and the design document name these literals.
ERR_ACTION = "invalid action %r: allowed block|allow|sinkhole"
ERR_SELECTOR = "invalid selector %r: allowed ip|cidr|asn|domain|domain_suffix"
ERR_PROVIDER = "invalid provider %r: allowed nftables|pfsense|aws_sg|dns_sinkhole|aegis_agent"
ERR_SCOPE = "invalid scope %r: allowed ingress|egress|both"
ERR_TTL_REQUIRED = "ttl_s is required"
ERR_TTL_BOUNDS = "ttl_s must be between 60 and 604800 seconds"
ERR_REASON = "reason is required (min 8 characters)"
ERR_IP = "invalid ip value %r"
ERR_CIDR = "invalid cidr value %r"
ERR_ASN = "invalid asn value %r: expected AS<number>"
ERR_DOMAIN = "invalid domain value %r"
ERR_MATCH_TYPE = "match must be an object"
ERR_MATCH_UNKNOWN = "unknown match field %r"
ERR_MATCH_CIDR = "invalid match.%s %r"
ERR_MATCH_PROTO = "invalid match.proto %r: allowed tcp|udp|icmp|any"
ERR_MATCH_PORTS = "match.%s must be a list of integers 1..65535"
ERR_MATCH_PROCESS = "match.process is not supported by any provider in 5.0"
ERR_CONTROL_PLANE = "rule would block the control plane address or operator range (%s)"
ERR_SHARED_ASN = "shared infrastructure refusal: bare asn selector requires force_shared_ip=true"
ERR_ASN_UNSUPPORTED = "selector asn cannot be resolved to a CIDR by any provider in 5.0; use an ip or cidr rule"
ERR_SHARED_CIDR = "shared infrastructure refusal: %s overlaps shared/CDN range %s; set force_shared_ip=true to override"
ERR_PROVIDER_SELECTOR = "provider %s requires selector ip, cidr or asn"
ERR_SINKHOLE = "sinkhole action requires selector domain|domain_suffix and provider dns_sinkhole"
ERR_DNS_SINKHOLE_ONLY = "provider dns_sinkhole accepts only action sinkhole|block with domain or domain_suffix selector"
ERR_AGENT_TARGET = "provider aegis_agent requires target_type agent|group and a non-empty target"
ERR_TARGET_OTHER = "target is only valid for provider aegis_agent"
ERR_SCOPE_BOTH = "scope both requires an explicit match (src_cidr or dst_cidr); a single provider match is a conjunction"
ERR_AWS_ALLOW_ONLY = "provider aws_sg accepts only action allow: security groups cannot express deny"
ERR_UNKNOWN_TARGET = "unknown target: no agent matches %s %s"
ERR_DNS_SINKHOLE_SCOPE = "provider dns_sinkhole does not use match scope"
ERR_CATCH_ALL_BLOCK = "block rule cannot use a /0 catch-all address or match: it would block all traffic"
ERR_ICMP_PORTS = "match.proto icmp cannot be combined with ports"
ERR_DNS_ACTION_CONFLICT = "active DNS policy already exists for %s with action %s"
ERR_PROVIDER_MATCH = "provider %s does not support match.%s"
ERR_PROVIDER_SCOPE = "provider %s requires scope ingress or egress"


class PolicyError(ValueError):
    """Validation or invariant rejection with a stable literal detail."""


class PolicyStateError(RuntimeError):
    """Invalid state transition or precondition."""
