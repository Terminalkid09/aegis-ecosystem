"""Policy hardening: catch-all/ICMP/provider invariants, support matrix, IPv6 contract."""
import pytest
from unittest.mock import AsyncMock

from app.services.policy.aegis_agent import AegisAgentProvider, expected_ruleset_hash
from app.services.policy.constants import PolicyError, ERR_CATCH_ALL_BLOCK, ERR_ICMP_PORTS
from app.services.policy.providers import RuleView
from app.services.policy.support import support_matrix
from app.services.policy.validation import validate_rule

BASE = {
    "action": "block", "selector": "ip", "value": "192.0.2.10",
    "ttl_s": 300, "scope": "egress", "reason": "contain test host",
    "provider": "nftables",
}


def test_catch_all_block_is_refused_by_selector_and_match():
    for payload in (
        {**BASE, "selector": "cidr", "value": "0.0.0.0/0"},
        {**BASE, "selector": "cidr", "value": "::/0", "scope": "egress"},
        {**BASE, "match": {"dst_cidr": "0.0.0.0/0"}},
        {**BASE, "selector": "cidr", "value": "192.0.2.0/24",
         "match": {"src_cidr": "::/0"}, "scope": "both"},
    ):
        with pytest.raises(PolicyError) as exc:
            validate_rule(payload)
        assert str(exc.value) == ERR_CATCH_ALL_BLOCK


def test_icmp_ports_and_provider_scope_match_invariants_are_refused():
    with pytest.raises(PolicyError) as exc:
        validate_rule({**BASE, "match": {"proto": "icmp", "dst_ports": [443]}})
    assert str(exc.value) == ERR_ICMP_PORTS
    for provider in ("pfsense", "aws_sg"):
        with pytest.raises(PolicyError) as exc:
            validate_rule({**BASE, "provider": provider, "scope": "both",
                           "match": {"dst_cidr": "198.51.100.0/24"}})
        assert provider in str(exc.value) and "requires scope ingress or egress" in str(exc.value)
        with pytest.raises(PolicyError) as exc:
            validate_rule({**BASE, "provider": provider, "action": "allow",
                           "match": {"dst_cidr": "198.51.100.0/24",
                                     "src_ports": [12345]}})
        assert provider in str(exc.value) and "src_ports" in str(exc.value)


def test_support_matrix_is_honest_and_explicit():
    matrix = support_matrix()
    assert matrix["states"] == ["supported", "unsupported", "not_available"]
    assert set(matrix["providers"]) == {"nftables", "pfsense", "aws_sg", "dns_sinkhole", "aegis_agent"}
    for provider, spec in matrix["providers"].items():
        for section in ("actions", "selectors", "scope", "ip_versions", "match"):
            assert section in spec, provider
            for state in spec[section].values():
                assert str(state).split(" ")[0] in matrix["states"], (provider, section, state)
    agent = matrix["providers"]["aegis_agent"]
    assert agent["os"]["linux"]["ip_versions"]["ipv6"] == "unsupported"
    assert agent["os"]["windows"]["scope"]["egress"] == "unsupported"
    assert matrix["providers"]["aws_sg"]["actions"]["block"] == "unsupported"
    assert matrix["providers"]["dns_sinkhole"]["actions"]["allow"] == "unsupported"


@pytest.mark.asyncio
async def test_support_matrix_endpoint_requires_auth(client, user_auth_headers):
    r = await client.get("/api/v1/policy/providers/support")
    assert r.status_code == 401
    r = await client.get("/api/v1/policy/providers/support", headers=user_auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["providers"]["aegis_agent"]["os"]["linux"]["ip_versions"]["ipv6"] == "unsupported"


@pytest.mark.asyncio
async def test_linux_ipv6_rule_is_not_reported_as_applicable():
    rule = RuleView.from_any({
        "id": "r1", "action": "block", "selector": "cidr", "value": "2001:db8::/32",
        "match": {"dst_cidr": "2001:db8::/32", "dst_ports": [443], "proto": "tcp"},
        "ttl_s": 300, "scope": "ingress", "provider": "aegis_agent",
        "target_type": "agent", "target": "agent-1", "nonce": "n1",
    })
    assert expected_ruleset_hash(rule, "linux") is None
    assert expected_ruleset_hash(rule, "windows") is not None

    provider = AegisAgentProvider()
    provider._enqueue = AsyncMock(return_value=(True, "queued"))
    result = await provider.apply(rule, [("linux-1", "linux"), ("win-1", "windows")])
    assert result.state == "pending"
    rows = {row["device_id"]: row for row in result.devices}
    assert rows["linux-1"]["status"] == "failed"
    assert "IPv6" in rows["linux-1"]["detail"]
    assert rows["win-1"]["status"] == "pending"
    provider._enqueue.assert_awaited_once()
