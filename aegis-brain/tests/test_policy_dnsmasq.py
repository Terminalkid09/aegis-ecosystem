"""WS-N N4: real dnsmasq sinkhole test (no mock resolver).

Starts real dnsmasq processes on a free localhost port, applies a rule through
the service, queries the resolver with raw DNS over UDP, rolls back and starts
the resolver again to verify the sinkhole answer is gone. Skipped only when the
dnsmasq binary is absent.
"""
import shutil
import socket
import struct
import subprocess
import time
from pathlib import Path

import pytest

from app.core.config import settings
from app.services.policy import service
from app.services.policy.providers import DnsSinkholeProvider, RuleView


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _start_resolver(binary: str, conf_dir: Path, port: int) -> subprocess.Popen:
    proc = subprocess.Popen(
        [
            binary, "--keep-in-foreground",
            f"--conf-dir={conf_dir},*.conf",
            "--no-resolv", "--no-hosts", "--listen-address=127.0.0.1",
            f"--port={port}", "--bind-interfaces", "--cache-size=0",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(0.5)
    if proc.poll() is not None:
        raise RuntimeError("dnsmasq did not start")
    return proc


def _stop(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def _dns_query(port: int, name: str, qtype: int = 1):
    tid = b"\x12\x34"
    header = tid + b"\x01\x00" + b"\x00\x01" + b"\x00" * 6
    q = b""
    for label in name.split("."):
        b = label.encode()
        q += bytes([len(b)]) + b
    q += b"\x00" + struct.pack("!HH", qtype, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    sock.sendto(header + q, ("127.0.0.1", port))
    data, _ = sock.recvfrom(2048)
    sock.close()
    rcode = data[3] & 0x0F
    ancount = struct.unpack("!H", data[6:8])[0]
    off = 12
    while data[off] != 0:
        if data[off] & 0xC0 == 0xC0:
            off += 2
            break
        off += data[off] + 1
    else:
        off += 1
    off += 4
    answers = []
    for _ in range(ancount):
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            while data[off] != 0:
                off += data[off] + 1
            off += 1
        atype, aclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if atype == 1 and rdlen == 4:
            answers.append(socket.inet_ntoa(rdata))
    return rcode, answers


@pytest.mark.asyncio
async def test_real_dnsmasq_sinkhole_apply_query_rollback_and_bad_syntax(db_session, monkeypatch, tmp_path):
    binary = shutil.which(settings.POLICY_DNSMASQ_BIN)
    if not binary and Path(settings.POLICY_DNSMASQ_BIN).exists():
        binary = settings.POLICY_DNSMASQ_BIN
    if not binary:
        pytest.skip("dnsmasq binary not installed in this environment")
    conf_dir = tmp_path / "dnsmasq.d"
    conf_dir.mkdir()
    port = _free_port()
    monkeypatch.setattr(settings, "POLICY_DNSMASQ_DIR", str(conf_dir))
    monkeypatch.setattr(settings, "POLICY_DNSMASQ_RELOAD_CMD", "")
    monkeypatch.setattr(settings, "POLICY_DNSMASQ_SINKHOLE_IPV4", "192.0.2.55")

    rule = await service.create_rule(db_session, {
        "action": "sinkhole", "selector": "domain_suffix", "value": "blocked.test",
        "ttl_s": 120, "scope": "both", "reason": "real dnsmasq test",
        "provider": "dns_sinkhole",
    }, "admin")
    await service.approve_rule(db_session, rule.id, "admin")
    dry = await service.dry_run_rule(db_session, rule.id)
    assert "dnsmasq --test --conf-file=" in dry["dry_run"]
    applied = await service.apply_rule(db_session, rule.id, "admin")
    assert applied.state == "applied", applied.last_error
    assert (conf_dir / f"aegis-{rule.id}.conf").exists()

    proc1 = _start_resolver(binary, conf_dir, port)
    try:
        rcode, answers = _dns_query(port, "blocked.test")
        assert "192.0.2.55" in answers, (rcode, answers)
        _, sub_answers = _dns_query(port, "sub.blocked.test")
        assert "192.0.2.55" in sub_answers

        # A rule whose snippet fails `dnsmasq --test` leaves the resolver untouched.
        provider = DnsSinkholeProvider()
        original_render = provider.render
        monkeypatch.setattr(DnsSinkholeProvider, "render", lambda self, r: "not valid dnsmasq syntax ===\n")
        bad_view = RuleView.from_any({
            "id": "pol_bad", "action": "sinkhole", "selector": "domain", "value": "bad.test",
            "match": {}, "ttl_s": 60, "scope": "both", "provider": "dns_sinkhole", "nonce": "n",
        })
        bad = await provider.apply(bad_view)
        assert bad.state == "failed" and "syntax check failed" in bad.detail
        assert not (conf_dir / "aegis-pol_bad.conf").exists()
        monkeypatch.setattr(DnsSinkholeProvider, "render", original_render)
        _, still = _dns_query(port, "blocked.test")
        assert "192.0.2.55" in still

        rolled = await service.rollback_rule(db_session, rule.id, "admin")
        assert rolled.state == "rolled_back"
        assert not (conf_dir / f"aegis-{rule.id}.conf").exists()
    finally:
        _stop(proc1)

    # Restart the resolver from the same directory: the sinkhole answer is gone.
    proc2 = _start_resolver(binary, conf_dir, port)
    try:
        rcode, after = _dns_query(port, "blocked.test")
        assert "192.0.2.55" not in after, (rcode, after)
    finally:
        _stop(proc2)


@pytest.mark.asyncio
async def test_real_dnsmasq_block_returns_nxdomain(db_session, monkeypatch, tmp_path):
    binary = shutil.which(settings.POLICY_DNSMASQ_BIN)
    if not binary and Path(settings.POLICY_DNSMASQ_BIN).exists():
        binary = settings.POLICY_DNSMASQ_BIN
    if not binary:
        pytest.skip("dnsmasq binary not installed in this environment")
    conf_dir = tmp_path / "dnsmasq.d"
    conf_dir.mkdir()
    port = _free_port()
    monkeypatch.setattr(settings, "POLICY_DNSMASQ_DIR", str(conf_dir))
    monkeypatch.setattr(settings, "POLICY_DNSMASQ_RELOAD_CMD", "")

    rule = await service.create_rule(db_session, {
        "action": "block", "selector": "domain_suffix", "value": "blocked.test",
        "ttl_s": 120, "scope": "both", "reason": "real dnsmasq block test",
        "provider": "dns_sinkhole",
    }, "admin")
    await service.approve_rule(db_session, rule.id, "admin")
    applied = await service.apply_rule(db_session, rule.id, "admin")
    assert applied.state == "applied", applied.last_error
    content = (conf_dir / f"aegis-{rule.id}.conf").read_text(encoding="utf-8")
    assert "local=/blocked.test/" in content

    proc = _start_resolver(binary, conf_dir, port)
    try:
        rcode, answers = _dns_query(port, "blocked.test")
        assert rcode == 3 and answers == [], (rcode, answers)  # NXDOMAIN
        rcode, answers = _dns_query(port, "sub.blocked.test")
        assert rcode == 3 and answers == [], (rcode, answers)  # NXDOMAIN
        rolled = await service.rollback_rule(db_session, rule.id, "admin")
        assert rolled.state == "rolled_back"
        assert not (conf_dir / f"aegis-{rule.id}.conf").exists()
    finally:
        _stop(proc)
