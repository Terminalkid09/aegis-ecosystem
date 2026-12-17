#!/usr/bin/env python3
"""WS-N N2 live check: real nftables apply/rollback with a real blocked connection.

Run as root on a Linux host (or in an ephemeral --privileged container) that
has `nft`, `ip` (iproute2) and python3. Creates two network namespaces
(client 10.77.0.2 and server 10.77.1.2) routed through this host, verifies a
TCP connection to the server works, applies a block rule through
NftablesProvider, verifies the connection fails, rolls back and verifies the
connection works again. Cleans up its namespaces and processes on exit.
"""
import os
import subprocess
import sys
import time

os.environ.setdefault("DEBUG", "true")
os.environ.setdefault("JWT_SECRET", "test_jwt_secret_for_testing_only_32_chars_minimum_length")
os.environ.setdefault("AGENT_ENROLL_KEY", "test_enrollment_token_16_chars_min")
os.environ.setdefault("MASTER_KEY_B64", "Q/wCZ5reU82bQpZppUc6Qq80sybBPz4Q276NbMBF97Q=")

REPO_BRAIN = os.environ.get("AEGIS_BRAIN_DIR", os.path.join(os.path.dirname(__file__), "..", "..", "aegis-brain"))
sys.path.insert(0, os.path.abspath(REPO_BRAIN))

import asyncio  # noqa: E402

from app.services.policy.providers import NftablesProvider, RuleView  # noqa: E402

CLIENT = "aegis-client"
SERVER = "aegis-server"


def sh(*argv, check=True):
    res = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)} -> {res.returncode}: {res.stdout}")
    return res


def client_can_connect() -> bool:
    code = (
        "import socket,sys\n"
        "s=socket.socket(); s.settimeout(1.5)\n"
        "try:\n"
        " s.connect(('10.77.1.2',8080)); print('CONNECTED')\n"
        "except Exception as e:\n"
        " print('BLOCKED', type(e).__name__); sys.exit(3)\n"
    )
    res = subprocess.run(
        ["ip", "netns", "exec", CLIENT, sys.executable, "-c", code],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    return res.returncode == 0


def cleanup():
    for ns in (CLIENT, SERVER):
        sh("ip", "netns", "del", ns, check=False)
    sh("nft", "delete", "table", "inet", "aegis", check=False)


async def main() -> int:
    if sh("id", "-u").stdout.strip() != "0":
        print("must run as root", file=sys.stderr)
        return 2
    cleanup()
    sh("ip", "netns", "add", CLIENT)
    sh("ip", "netns", "add", SERVER)
    sh("ip", "link", "add", "vc", "type", "veth", "peer", "name", "vcp")
    sh("ip", "link", "set", "vc", "netns", CLIENT)
    sh("ip", "link", "set", "vcp", "up")
    sh("ip", "addr", "add", "10.77.0.1/24", "dev", "vcp")
    sh("ip", "link", "add", "vs", "type", "veth", "peer", "name", "vsp")
    sh("ip", "link", "set", "vs", "netns", SERVER)
    sh("ip", "link", "set", "vsp", "up")
    sh("ip", "addr", "add", "10.77.1.1/24", "dev", "vsp")
    for ns, dev, addr, gw in (
        (CLIENT, "vc", "10.77.0.2/24", "10.77.0.1"),
        (SERVER, "vs", "10.77.1.2/24", "10.77.1.1"),
    ):
        sh("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
        sh("ip", "netns", "exec", ns, "ip", "addr", "add", addr, "dev", dev)
        sh("ip", "netns", "exec", ns, "ip", "link", "set", dev, "up")
        sh("ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", gw)
    with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
        f.write("1")
    server = subprocess.Popen(
        ["ip", "netns", "exec", SERVER, sys.executable, "-m", "http.server", "8080", "--bind", "0.0.0.0"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(0.8)
        assert client_can_connect(), "baseline connection failed before apply"
        rule = RuleView.from_any({
            "id": "pol_live_nft", "action": "block", "selector": "ip", "value": "10.77.1.2",
            "match": {"dst_cidr": "10.77.1.2/32", "proto": "tcp", "dst_ports": [8080]},
            "ttl_s": 300, "scope": "egress", "provider": "nftables", "nonce": "live",
        })
        provider = NftablesProvider()
        dry = provider.dry_run(rule)
        assert "nft -c -f" in dry and "nft -f" in dry
        applied = await provider.apply(rule)
        assert applied.state == "applied", applied.detail
        table = sh("nft", "list", "table", "inet", "aegis", check=False).stdout
        assert 'comment "pol_live_nft"' in table, table
        assert not client_can_connect(), "connection was NOT blocked after apply"
        print("table before rollback:\n" + table)
        rolled = await provider.rollback(rule)
        print("rollback result:", rolled)
        table_after = sh("nft", "list", "table", "inet", "aegis", check=False).stdout
        print("table after rollback:\n" + table_after)
        assert rolled.state == "rolled_back", rolled.detail
        assert client_can_connect(), "connection still blocked after rollback"
        assert "pol_live_nft" not in table_after, table_after
        print("PASS: baseline connected, rule applied, connection blocked, rollback restored")
        print("ruleset_hash:", applied.ruleset_hash)
        return 0
    finally:
        server.terminate()
        try:
            server.wait(timeout=2)
        except Exception:
            server.kill()
        cleanup()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
