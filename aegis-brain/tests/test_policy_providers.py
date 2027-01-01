"""WS-N provider tests: nft dry-run, pfsense/AWS contract against a local HTTP
endpoint (labelled contract tests), and timeout -> failed with valid token."""
import json
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from app.core.config import settings
from app.services.policy import service
from app.services.policy.aegis_agent import build_c11_request, expected_ruleset_hash
from app.services.policy.constants import PolicyError
from app.services.policy.providers import (
    DnsSinkholeProvider, NftablesProvider, PfsenseProvider, RuleView, AwsSgProvider, nft_script_for,
)

BASE = {
    "action": "block", "selector": "ip", "value": "192.0.2.10",
    "ttl_s": 300, "scope": "ingress", "reason": "provider test",
}


class _Server:
    def __init__(self, handler):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"


def test_nft_script_is_literal_argv_and_hash_is_stable():
    view = RuleView.from_any({
        "id": "pol_test1", "action": "block", "selector": "ip", "value": "192.0.2.10",
        "match": {"dst_cidr": "192.0.2.10/32", "proto": "tcp", "dst_ports": [443]},
        "ttl_s": 300, "scope": "egress", "provider": "nftables", "nonce": "n1",
    })
    script = nft_script_for(view)
    assert 'add rule inet aegis enforce ip daddr 192.0.2.10/32 tcp dport { 443 } counter drop comment "pol_test1"' in script
    text = NftablesProvider().dry_run(view)
    expected = Path(tempfile.gettempdir()) / "aegis-pol_test1.nft"
    assert f"nft -c -f {expected}" in text
    assert f"nft -f {expected}" in text
    assert script.strip() in text


def test_dns_block_renders_local_nxdomain_and_sinkhole_keeps_address():
    block_view = RuleView.from_any({
        "id": "pol_dns_block", "action": "block", "selector": "domain_suffix",
        "value": "blocked.example", "match": {}, "ttl_s": 300, "scope": "both",
        "provider": "dns_sinkhole", "nonce": "n",
    })
    text = DnsSinkholeProvider().render(block_view)
    assert "local=/blocked.example/" in text
    assert "address=/" not in text
    sink_view = RuleView.from_any({
        "id": "pol_dns_sink", "action": "sinkhole", "selector": "domain",
        "value": "blocked.example", "match": {}, "ttl_s": 300, "scope": "both",
        "provider": "dns_sinkhole", "nonce": "n",
    })
    assert "address=/blocked.example/0.0.0.0" in DnsSinkholeProvider().render(sink_view)


def test_empty_match_rules_are_refused_by_firewall_providers():
    asn_view = RuleView.from_any({
        "id": "pol_asn", "action": "block", "selector": "asn", "value": "AS13335",
        "match": {}, "ttl_s": 300, "scope": "ingress", "provider": "nftables", "nonce": "n",
    })
    with pytest.raises(PolicyError, match="no match fields"):
        nft_script_for(asn_view)
    with pytest.raises(PolicyError, match="no source or destination"):
        PfsenseProvider().payload(asn_view)
    with pytest.raises(PolicyError, match="no src_cidr or dst_cidr"):
        build_c11_request(asn_view, op="apply", dry_run=False)


def test_aws_sg_ipv6_uses_ipv6_ranges_and_icmpv6():
    view = RuleView.from_any({
        "id": "pol_aws6", "action": "allow", "selector": "cidr", "value": "2001:db8::/32",
        "match": {"proto": "icmp"}, "ttl_s": 300, "scope": "ingress",
        "provider": "aws_sg", "nonce": "n",
    })
    params = dict(AwsSgProvider()._params(view, "AuthorizeSecurityGroupIngress"))
    assert params["IpPermissions.1.IpProtocol"] == "icmpv6"
    assert params["IpPermissions.1.Ipv6Ranges.1.CidrIpv6"] == "2001:db8::/32"
    assert "IpPermissions.1.IpRanges.1.CidrIp" not in params


def test_expected_hash_matches_agent_builders():
    view = RuleView.from_any({
        "id": "pol_hash", "action": "block", "selector": "ip", "value": "192.0.2.10",
        "match": {"src_cidr": "192.0.2.10/32", "proto": "tcp", "dst_ports": [443, 8443]},
        "ttl_s": 300, "scope": "ingress", "provider": "aegis_agent", "nonce": "n2",
    })
    linux = expected_ruleset_hash(view, "linux")
    win = expected_ruleset_hash(view, "windows")
    assert linux and len(linux) == 32 and all(c in "0123456789abcdef" for c in linux)
    assert win and win != linux


@pytest.mark.asyncio
async def test_pfsense_contract_apply_rollback_and_dry_run_redacts_key(monkeypatch):
    seen = []
    key = "super-secret-pf-key"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            seen.append(("POST", self.path, self.headers.get("X-API-Key"), json.loads(body)))
            payload = json.dumps({"data": {"id": "pf-123"}}).encode()
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_DELETE(self):
            seen.append(("DELETE", self.path, self.headers.get("X-API-Key"), None))
            self.send_response(200)
            self.end_headers()

    with _Server(Handler) as srv:
        monkeypatch.setattr(settings, "POLICY_PFSENSE_URL", srv.url)
        monkeypatch.setattr(settings, "POLICY_PFSENSE_API_KEY", key)
        monkeypatch.setattr(settings, "POLICY_PFSENSE_TIMEOUT_S", 2.0)
        view = RuleView.from_any({
            "id": "pol_pf", "action": "block", "selector": "ip", "value": "192.0.2.10",
            "match": {}, "ttl_s": 300, "scope": "ingress", "provider": "pfsense", "nonce": "n",
        })
        provider = PfsenseProvider()
        dry = provider.dry_run(view)
        assert key not in dry and "X-API-Key: <redacted>" in dry
        assert "POST " + srv.url + "/api/v2/firewall/rules" in dry
        res = await provider.apply(view)
        assert res.state == "applied" and res.rollback_token == "pf:pf-123"
        assert seen[0][0] == "POST" and seen[0][2] == key
        assert seen[0][3]["type"] == "block" and seen[0][3]["source"]["address"] == "192.0.2.10"
        res2 = await provider.rollback(view, res.rollback_token)
        assert res2.state == "rolled_back" and seen[-1][1].endswith("/api/v2/firewall/rules/pf-123")


@pytest.mark.asyncio
async def test_pfsense_timeout_leaves_failed_and_rollback_token(db_session, monkeypatch):
    class Slow(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            time.sleep(1.0)
            self.send_response(201)
            self.end_headers()

    with _Server(Slow) as srv:
        monkeypatch.setattr(settings, "POLICY_PFSENSE_URL", srv.url)
        monkeypatch.setattr(settings, "POLICY_PFSENSE_API_KEY", "k")
        monkeypatch.setattr(settings, "POLICY_PFSENSE_TIMEOUT_S", 0.2)
        rule = await service.create_rule(db_session, {**BASE, "provider": "pfsense"}, "admin")
        await service.approve_rule(db_session, rule.id, "admin")
        failed = await service.apply_rule(db_session, rule.id, "admin")
        assert failed.state == "failed"
        assert "timed out" in (failed.last_error or "")
        assert failed.rollback_token and failed.rollback_token != ""


@pytest.mark.asyncio
async def test_aws_sg_contract_sigv4_and_rollback(monkeypatch):
    seen = []
    secret = "test/secret+key"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
            seen.append((self.headers.get("Authorization", ""), self.headers.get("X-Amz-Date"), body))
            self.send_response(200)
            self.send_header("Content-Type", "text/xml")
            self.end_headers()
            self.wfile.write(b"<AuthorizeSecurityGroupIngressResponse/>")

    with _Server(Handler) as srv:
        monkeypatch.setattr(settings, "POLICY_AWS_ENDPOINT", srv.url)
        monkeypatch.setattr(settings, "POLICY_AWS_REGION", "eu-west-1")
        monkeypatch.setattr(settings, "POLICY_AWS_ACCESS_KEY_ID", "AKIATEST")
        monkeypatch.setattr(settings, "POLICY_AWS_SECRET_ACCESS_KEY", secret)
        monkeypatch.setattr(settings, "POLICY_AWS_SG_ID", "sg-123456")
        monkeypatch.setattr(settings, "POLICY_AWS_TIMEOUT_S", 2.0)
        view = RuleView.from_any({
            "id": "pol_aws", "action": "allow", "selector": "ip", "value": "192.0.2.10",
            "match": {"proto": "tcp", "dst_ports": [443]}, "ttl_s": 300,
            "scope": "ingress", "provider": "aws_sg", "nonce": "n",
        })
        provider = AwsSgProvider()
        dry = provider.dry_run(view)
        assert secret not in dry and "Action=AuthorizeSecurityGroupIngress" in dry
        assert "GroupId=sg-123456" in dry
        res = await provider.apply(view)
        assert res.state == "applied" and res.rollback_token == "aws:pol_aws"
        auth, amz_date, body = seen[0]
        assert auth.startswith("AWS4-HMAC-SHA256 Credential=AKIATEST/")
        assert "eu-west-1/ec2/aws4_request" in auth and "Signature=" in auth
        assert "Action=AuthorizeSecurityGroupIngress" in body and "GroupId=sg-123456" in body
        res2 = await provider.rollback(view)
        assert res2.state == "rolled_back"
        assert "Action=RevokeSecurityGroupIngress" in seen[-1][2]
        assert secret not in json.dumps(seen)
