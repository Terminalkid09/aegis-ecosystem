"""Honest provider/OS support matrix for firewall and DNS policy in 5.0.

The states are deliberately limited to what the Brain providers and the
existing C11 aegis-agent contract can actually express and verify:

- ``supported``: implemented and covered by contract/provider tests.
- ``unsupported``: deliberately refused by validation or the provider.
- ``not_available``: reserved/known gap without an implementation or resolver
  in 5.0 (for example a bare ASN: no provider turns it into a CIDR).

This module reports capabilities only. It never probes or applies live
firewall/DNS state.
"""
from __future__ import annotations

from typing import Any, Dict


def support_matrix() -> Dict[str, Any]:
    return {
        "version": "5.0",
        "states": ["supported", "unsupported", "not_available"],
        "providers": {
            "nftables": {
                "family": "firewall",
                "actions": {
                    "block": "supported",
                    "allow": "supported",
                    "sinkhole": "unsupported",
                },
                "selectors": {
                    "ip": "supported",
                    "cidr": "supported",
                    "asn": "not_available",
                    "domain": "unsupported",
                    "domain_suffix": "unsupported",
                },
                "scope": {
                    "ingress": "supported",
                    "egress": "supported",
                    "both": "supported (requires explicit src_cidr/dst_cidr match)",
                },
                "ip_versions": {
                    "ipv4": "supported",
                    "ipv6": "supported",
                    "mixed_family": "unsupported",
                },
                "match": {
                    "proto": "supported (tcp/udp/icmp)",
                    "src_ports": "supported",
                    "dst_ports": "supported",
                    "process": "unsupported",
                },
                "verification": "provider applies nft -c then nft -f; rollback by handle",
                "requires": "nft binary on the Brain host",
                "dry_run": True,
                "rollback": "supported",
            },
            "pfsense": {
                "family": "firewall",
                "actions": {
                    "block": "supported",
                    "allow": "supported",
                    "sinkhole": "unsupported",
                },
                "selectors": {
                    "ip": "supported",
                    "cidr": "supported",
                    "asn": "not_available",
                    "domain": "unsupported",
                    "domain_suffix": "unsupported",
                },
                "scope": {
                    "ingress": "supported",
                    "egress": "supported",
                    "both": "unsupported",
                },
                "ip_versions": {
                    "ipv4": "supported",
                    "ipv6": "supported",
                    "mixed_family": "unsupported",
                },
                "match": {
                    "proto": "supported (tcp/udp/icmp)",
                    "dst_ports": "supported for tcp/udp",
                    "src_ports": "unsupported",
                    "process": "unsupported",
                },
                "verification": "HTTP 2xx from pfSense API; rollback by tracker/descr lookup",
                "requires": "POLICY_PFSENSE_URL and POLICY_PFSENSE_API_KEY",
                "dry_run": True,
                "rollback": "supported",
            },
            "aws_sg": {
                "family": "firewall",
                "actions": {
                    "block": "unsupported",
                    "allow": "supported",
                    "sinkhole": "unsupported",
                },
                "selectors": {
                    "ip": "supported",
                    "cidr": "supported",
                    "asn": "not_available",
                    "domain": "unsupported",
                    "domain_suffix": "unsupported",
                },
                "scope": {
                    "ingress": "supported",
                    "egress": "supported",
                    "both": "unsupported",
                },
                "ip_versions": {
                    "ipv4": "supported",
                    "ipv6": "supported",
                    "mixed_family": "unsupported",
                },
                "match": {
                    "proto": "supported (tcp/udp/icmp)",
                    "dst_ports": "supported (required for tcp/udp)",
                    "src_ports": "unsupported",
                    "process": "unsupported",
                },
                "verification": "AWS EC2 API 2xx; rollback by Authorize/Revoke with same params",
                "requires": "POLICY_AWS_REGION/ACCESS_KEY/SECRET_KEY/SG_ID",
                "dry_run": True,
                "rollback": "supported",
            },
            "dns_sinkhole": {
                "family": "dns",
                "actions": {
                    "block": "supported",
                    "sinkhole": "supported",
                    "allow": "unsupported",
                },
                "selectors": {
                    "domain": "supported",
                    "domain_suffix": "supported",
                    "ip": "unsupported",
                    "cidr": "unsupported",
                    "asn": "not_available",
                },
                "scope": {
                    "ingress": "unsupported",
                    "egress": "unsupported",
                    "both": "supported",
                },
                "ip_versions": {
                    "ipv4": "supported (sinkhole answer)",
                    "ipv6": "supported (sinkhole answer)",
                    "mixed_family": "not_available",
                },
                "match": {
                    "proto": "unsupported",
                    "src_ports": "unsupported",
                    "dst_ports": "unsupported",
                    "process": "unsupported",
                },
                "verification": "dnsmasq --test then snippet install; rollback deletes snippet and reloads",
                "requires": "dnsmasq binary and POLICY_DNSMASQ_DIR writable",
                "dry_run": True,
                "rollback": "supported",
            },
            "aegis_agent": {
                "family": "firewall",
                "actions": {
                    "block": "supported",
                    "allow": "supported",
                    "sinkhole": "unsupported",
                },
                "selectors": {
                    "ip": "supported",
                    "cidr": "supported",
                    "asn": "not_available",
                    "domain": "unsupported",
                    "domain_suffix": "unsupported",
                },
                "target_types": {
                    "agent": "supported",
                    "group": "supported",
                },
                "scope": {
                    "ingress": "supported",
                    "egress": "supported on Linux; unsupported on Windows",
                    "both": "supported on Linux with explicit match; not_available on Windows",
                },
                "ip_versions": {
                    "ipv4": "supported",
                    "ipv6": "supported on Windows; unsupported on Linux",
                    "mixed_family": "unsupported",
                },
                "os": {
                    "windows": {
                        "scope": {
                            "ingress": "supported",
                            "egress": "unsupported",
                            "both": "not_available",
                        },
                        "ip_versions": {"ipv4": "supported", "ipv6": "supported"},
                    },
                    "linux": {
                        "scope": {
                            "ingress": "supported",
                            "egress": "supported",
                            "both": "supported (requires explicit src_cidr/dst_cidr match)",
                        },
                        "ip_versions": {"ipv4": "supported", "ipv6": "unsupported"},
                    },
                    "other": "not_available",
                },
                "match": {
                    "proto": "supported (tcp/udp/icmp)",
                    "src_ports": "supported",
                    "dst_ports": "supported",
                    "process": "unsupported",
                },
                "verification": "Brain queues C11 command; device ack must report matching ruleset_hash",
                "requires": "authenticated agent command queue and aegis-agent policyapply",
                "dry_run": True,
                "rollback": "requested via POLICY_ROLLBACK; confirmed only by device ack",
            },
        },
    }
