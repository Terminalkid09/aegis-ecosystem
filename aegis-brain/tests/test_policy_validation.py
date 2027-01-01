"""WS-N N1: validation invariants, TTL bounds, state machine preconditions."""
import pytest
from sqlalchemy import select

from app.core.config import settings
from app.models.policy import PolicyRuleDevice, PolicyTransition
from app.services.policy import service
from app.services.policy.constants import PolicyError, PolicyStateError
from app.services.policy.validation import validate_rule

BASE = {
    "action": "block", "selector": "ip", "value": "192.0.2.10",
    "ttl_s": 300, "scope": "egress", "reason": "contain test host",
    "provider": "nftables",
}


def test_valid_rule_normalizes_and_accepts_dry_run_fields():
    out = validate_rule(BASE)
    assert out["action"] == "block" and out["selector"] == "ip"
    assert out["ttl_s"] == 300 and out["match"] == {}
    out2 = validate_rule({**BASE, "selector": "cidr", "value": "192.0.2.0/24",
                          "scope": "ingress", "action": "allow"})
    assert out2["value"] == "192.0.2.0/24"


@pytest.mark.parametrize("ttl", [None, 0, 59, 604801, "300", True])
def test_ttl_must_be_present_and_bounded(ttl):
    with pytest.raises(PolicyError) as exc:
        validate_rule({**BASE, "ttl_s": ttl})
    assert str(exc.value) in (
        "ttl_s is required",
        "ttl_s must be between 60 and 604800 seconds",
    )


def test_every_rejection_has_a_stable_literal_message():
    cases = [
        ({**BASE, "action": "drop"}, "invalid action 'drop': allowed block|allow|sinkhole"),
        ({**BASE, "selector": "url"}, "invalid selector 'url': allowed ip|cidr|asn|domain|domain_suffix"),
        ({**BASE, "provider": "ufw"}, "invalid provider 'ufw': allowed nftables|pfsense|aws_sg|dns_sinkhole|aegis_agent"),
        ({**BASE, "scope": "sideways"}, "invalid scope 'sideways': allowed ingress|egress|both"),
        ({**BASE, "reason": "short"}, "reason is required (min 8 characters)"),
        ({**BASE, "value": "not-an-ip"}, "invalid ip value 'not-an-ip'"),
        ({**BASE, "selector": "cidr", "value": "192.0.2.0/33"}, "invalid cidr value '192.0.2.0/33'"),
        ({**BASE, "selector": "asn", "value": "13335"}, "invalid asn value '13335': expected AS<number>"),
        ({**BASE, "selector": "domain", "value": "bad domain"}, "invalid domain value 'bad domain'"),
        ({**BASE, "match": {"bogus": 1}}, "unknown match field 'bogus'"),
        ({**BASE, "match": {"proto": "gre"}}, "invalid match.proto 'gre': allowed tcp|udp|icmp|any"),
        ({**BASE, "match": {"dst_ports": [0]}}, "match.dst_ports must be a list of integers 1..65535"),
        ({**BASE, "match": {"process": "curl"}}, "match.process is not supported by any provider in 5.0"),
        ({**BASE, "scope": "both"}, "scope both requires an explicit match (src_cidr or dst_cidr); a single provider match is a conjunction"),
        ({**BASE, "target_type": "agent", "target": "x"}, "target is only valid for provider aegis_agent"),
        ({**BASE, "provider": "aws_sg"}, "provider aws_sg accepts only action allow: security groups cannot express deny"),
    ]
    for payload, message in cases:
        with pytest.raises(PolicyError) as exc:
            validate_rule(payload)
        assert str(exc.value) == message


def test_control_plane_and_shared_infrastructure_refusals():
    with pytest.raises(PolicyError) as exc:
        validate_rule({**BASE, "value": "127.0.0.1"})
    assert "rule would block the control plane address or operator range (127.0.0.1)" == str(exc.value)

    with pytest.raises(PolicyError) as exc:
        validate_rule({**BASE, "value": "8.8.8.8"})
    assert str(exc.value).startswith("shared infrastructure refusal: 8.8.8.8 overlaps shared/CDN range 8.8.8.0/24")

    with pytest.raises(PolicyError) as exc:
        validate_rule({**BASE, "selector": "asn", "value": "AS13335"})
    assert str(exc.value) == "shared infrastructure refusal: bare asn selector requires force_shared_ip=true"

    # No provider resolves a bare ASN in 5.0: force_shared_ip cannot turn it
    # into a CIDR, so it is refused instead of producing an empty-match rule.
    asn_unsupported = (
        "selector asn cannot be resolved to a CIDR by any provider in 5.0; use an ip or cidr rule"
    )
    with pytest.raises(PolicyError) as exc:
        validate_rule({**BASE, "selector": "asn", "value": "AS13335", "force_shared_ip": True})
    assert str(exc.value) == asn_unsupported
    with pytest.raises(PolicyError) as exc:
        validate_rule({**BASE, "action": "allow", "selector": "asn", "value": "AS13335"})
    assert str(exc.value) == asn_unsupported
    out2 = validate_rule({**BASE, "value": "8.8.8.8", "force_shared_ip": True})
    assert out2["value"] == "8.8.8.8"

    # Protected match field is refused even when the selector value is fine.
    with pytest.raises(PolicyError):
        validate_rule({**BASE, "match": {"dst_cidr": "127.0.0.1/32"},
                       "scope": "egress", "value": "192.0.2.10"})


def test_dns_sinkhole_and_agent_target_validation():
    with pytest.raises(PolicyError) as exc:
        validate_rule({**BASE, "action": "sinkhole", "selector": "domain", "value": "evil.example",
                       "provider": "nftables"})
    assert str(exc.value) == "sinkhole action requires selector domain|domain_suffix and provider dns_sinkhole"
    ok = validate_rule({
        "action": "sinkhole", "selector": "domain_suffix", "value": "evil.example",
        "ttl_s": 600, "scope": "both", "reason": "sinkhole malware domain",
        "provider": "dns_sinkhole",
    })
    assert ok["value"] == "evil.example"

    blocked = validate_rule({
        "action": "block", "selector": "domain_suffix", "value": "malware.example",
        "ttl_s": 600, "scope": "both", "reason": "block malware domain with NXDOMAIN",
        "provider": "dns_sinkhole",
    })
    assert blocked["action"] == "block" and blocked["provider"] == "dns_sinkhole"
    assert blocked["selector"] == "domain_suffix"

    with pytest.raises(PolicyError) as exc:
        validate_rule({
            "action": "allow", "selector": "domain", "value": "allow.example",
            "ttl_s": 600, "scope": "both", "reason": "dns allow is not supported",
            "provider": "dns_sinkhole",
        })
    assert str(exc.value) == (
        "provider dns_sinkhole accepts only action sinkhole|block with domain or domain_suffix selector"
    )
    with pytest.raises(PolicyError) as exc:
        validate_rule({
            "action": "block", "selector": "domain", "value": "evil.example",
            "ttl_s": 600, "scope": "both", "reason": "wrong provider for domain",
            "provider": "aegis_agent", "target_type": "agent", "target": "web-01",
        })
    assert str(exc.value) == "provider aegis_agent requires selector ip, cidr or asn"
    with pytest.raises(PolicyError) as exc:
        validate_rule({
            "action": "block", "selector": "ip", "value": "192.0.2.10",
            "ttl_s": 60, "scope": "ingress", "reason": "agent rule",
            "provider": "aegis_agent",
        })
    assert str(exc.value) == "provider aegis_agent requires target_type agent|group and a non-empty target"


@pytest.mark.asyncio
async def test_state_machine_and_audit_transitions(db_session, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "POLICY_DNSMASQ_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "POLICY_DNSMASQ_RELOAD_CMD", "")
    import shutil
    from pathlib import Path
    if not (shutil.which(settings.POLICY_DNSMASQ_BIN) or Path(settings.POLICY_DNSMASQ_BIN).exists()):
        pytest.skip("dnsmasq binary not installed in this environment")
    rule = await service.create_rule(db_session, {
        "action": "sinkhole", "selector": "domain", "value": "blocked.example",
        "ttl_s": 60, "scope": "both", "reason": "state machine test",
        "provider": "dns_sinkhole",
    }, "admin")
    assert rule.state == "proposed"
    with pytest.raises(PolicyStateError) as exc:
        await service.apply_rule(db_session, rule.id, "admin")
    assert "approve first" in str(exc.value)
    await service.approve_rule(db_session, rule.id, "admin")
    with pytest.raises(PolicyStateError) as exc:
        await service.approve_rule(db_session, rule.id, "admin")
    assert "cannot approve rule in state approved" in str(exc.value)
    await service.apply_rule(db_session, rule.id, "admin")
    rows = (await db_session.execute(
        select(PolicyTransition).where(PolicyTransition.rule_id == rule.id)
        .order_by(PolicyTransition.id)
    )).scalars().all()
    assert [(r.from_state, r.to_state) for r in rows] == [
        (None, "proposed"), ("proposed", "approved"), ("approved", "delivering"), ("delivering", "applied"),
    ]
    devs = (await db_session.execute(
        select(PolicyRuleDevice).where(PolicyRuleDevice.rule_id == rule.id)
    )).scalars().all()
    assert len(devs) == 1 and devs[0].status == "applied" and devs[0].applied_ruleset_hash
    rolled = await service.rollback_rule(db_session, rule.id, "admin")
    assert rolled.state == "rolled_back"


@pytest.mark.asyncio
async def test_failed_provider_leaves_failed_state_with_rollback_token(db_session, monkeypatch):
    monkeypatch.setattr(settings, "POLICY_NFT_BIN", "definitely-not-nft-binary")
    rule = await service.create_rule(db_session, BASE, "admin")
    await service.approve_rule(db_session, rule.id, "admin")
    failed = await service.apply_rule(db_session, rule.id, "admin")
    assert failed.state == "failed"
    assert failed.rollback_token == f"aegis:{rule.id}"
    assert "nft binary not found" in failed.last_error
    rolled = await service.rollback_rule(db_session, rule.id, "admin")
    assert rolled.state == "pending_rollback"  # provider still unavailable, token remains valid
    assert rolled.rollback_token == f"aegis:{rule.id}"
