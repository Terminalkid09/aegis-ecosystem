"""Deception high-interaction VM runtime (K3b): preflight, policy, lifecycle and API."""
from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.models.models import AuditLog
from app.services import deception_vm, vm_preflight
from honeypot import identity


class FakeProc:
    def __init__(self, pid: int = 4242):
        self.pid = pid
        self.returncode = None
        self.terminated = False

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def kill(self):
        self.returncode = -9


def _fake_qcow2(path: Path, payload: bytes = b"base") -> Path:
    path.write_bytes(deception_vm.QCOW2_MAGIC + payload)
    return path


def _enable_deception(monkeypatch, tmp_path, *, base: Path | None = None):
    base = base or _fake_qcow2(tmp_path / "base.qcow2")
    work = tmp_path / "vms"
    monkeypatch.setattr(settings, "DECEPTION_VM_ENABLED", True)
    monkeypatch.setattr(settings, "DECEPTION_VM_BASE_IMAGE", str(base))
    monkeypatch.setattr(settings, "DECEPTION_VM_SEED_ISO", "")
    monkeypatch.setattr(settings, "DECEPTION_VM_WORK_DIR", str(work))
    monkeypatch.setattr(settings, "DECEPTION_VM_BIND_HOST", "127.0.0.1")
    monkeypatch.setattr(settings, "DECEPTION_VM_GUEST_PORT", 22)
    monkeypatch.setattr(settings, "DECEPTION_VM_EXTRA_PORTS", "")
    monkeypatch.setattr(settings, "DECEPTION_VM_MEMORY_MB", 1024)
    monkeypatch.setattr(settings, "DECEPTION_VM_CPUS", 1)
    monkeypatch.setattr(settings, "DECEPTION_VM_TTL_SECONDS", 900)
    qemu_unavailable = {
        "platform": "linux",
        "status": "not_available",
        "available": False,
        "host_ready": True,
        "runtime_implemented": True,
        "reason": "KRAKEN_NATIVE_VM_BASE_IMAGE is not configured; an approved clean guest snapshot is required",
        "reasons": [
            "KRAKEN_NATIVE_VM_BASE_IMAGE is not configured; an approved clean guest snapshot is required"
        ],
        "checks": [
            {"name": "platform", "ok": True, "detail": "Linux"},
            {"name": "kvm_device", "ok": True, "detail": "/dev/kvm present and accessible"},
            {"name": "memory", "ok": True, "detail": "8192 MiB available"},
            {"name": "disk", "ok": True, "detail": "20480 MiB free"},
            {"name": "golden_image", "ok": False, "detail": "base image not configured"},
        ],
        "limits": {"max_concurrent_vms": 1, "vm_timeout_seconds": 300, "vm_ttl_seconds": 900},
        "profiles": {
            "dynamic_analysis": {
                "status": "not available",
                "reason": "KRAKEN_NATIVE_VM_BASE_IMAGE is not configured; an approved clean guest snapshot is required",
            }
        },
        "provisioning": (
            "QEMU/KVM per-session qcow2 overlay from the approved read-only golden guest "
            "snapshot with baked-in Kraken guest agent; no network device (-nic none)"
        ),
        "egress_policy": {
            "mode": "deny_by_default",
            "verified": False,
            "reason": "approved golden manifest egress attestation is not configured",
        },
        "snapshot_id": None,
        "base_image_sha256": None,
    }

    class FakeQemuRuntime:
        def preflight_report(self):
            return qemu_unavailable

    from app.services import qemu_vm_runtime

    monkeypatch.setattr(qemu_vm_runtime, "get_default_qemu_runtime", lambda: FakeQemuRuntime())
    monkeypatch.setattr(deception_vm, "_qemu_bin", lambda: "/usr/bin/qemu-system-x86_64")
    monkeypatch.setattr(deception_vm, "_qemu_img_bin", lambda: "/usr/bin/qemu-img")
    monkeypatch.setattr(
        deception_vm,
        "_qemu_img_info",
        lambda path: {"format": "qcow2", "virtual-size": 4 * 1024 ** 3},
    )
    monkeypatch.setattr(
        deception_vm, "_read_serial_ring", lambda sock_path, timeout=1.5: b""
    )
    return base, work


def _build_qemu_command_policy_test(tmp_path):
    base = tmp_path.resolve()
    cmd = deception_vm.build_qemu_command(
        qemu_bin="/usr/bin/qemu-system-x86_64",
        vm_id="vm-0123456789ab",
        overlay=base / "instances" / "vm-0123456789ab" / "overlay.qcow2",
        seed_iso=base / "seed.iso",
        qmp_sock=base / "instances" / "vm-0123456789ab" / "qmp.sock",
        host_port=40123,
        guest_port=22,
        memory_mb=1024,
        cpus=1,
    )
    return cmd


def test_qemu_launch_policy_is_kvm_loopback_restricted_and_no_host_shares(tmp_path):
    vm = identity.current()["vm"]
    hw = vm["hardware"]
    cmd = _build_qemu_command_policy_test(tmp_path)
    joined = " ".join(cmd)
    base = tmp_path.resolve()
    assert "-machine" in cmd and any("q35,accel=kvm" in part for part in cmd)
    assert f"x-oem-id={hw['acpi_oem_id']},x-oem-table-id={hw['acpi_oem_table_id']}" in joined
    assert "kraken-vm-vm-0123456789ab" in cmd
    assert "restrict=on" in joined
    assert f"net={vm['network_cidr']},host={vm['network_host']},dhcpstart={vm['guest_ip']}" in joined
    assert f"dnssearch={vm['dns_search']}" in joined
    assert "hostfwd=tcp:127.0.0.1:40123-:22" in joined
    assert f"file={base / 'seed.iso'},if=none,id=seed0,format=raw,readonly=on" in joined
    assert "ide-cd,drive=seed0" in joined
    assert f"-cpu host,kvm=off,-hypervisor,model-id={hw['cpu_model']}" in joined
    assert "ide-hd,drive=disk0" in joined and hw["disk_serial"] in joined
    assert f"type=4,manufacturer={hw['cpu_manufacturer']}" in joined
    assert f"version={hw['cpu_model']}" in joined
    assert f"{hw['nic_model']},netdev=net0,mac={hw['nic_mac']}" in joined
    assert f"-device {hw['gpu']}" in joined
    assert hw["system_product"] in joined
    assert "-sandbox on,obsolete=deny,spawn=deny" in joined
    assert "-no-user-config" in cmd
    for forbidden in (
        "if=virtio", "virtio-net-pci", "virtio-blk", "-vga std", "-vga virtio",
        "virtfs", "9p", "virtiofs", "guestfwd", "0.0.0.0", "hostfwd=tcp::",
        "qemu-guest-agent", "mon:stdio", "nographic", "smb,server", "share=", "-smb ",
    ):
        assert forbidden not in joined, forbidden
    assert "-nodefaults" in cmd
    assert "-display" in cmd and "none" in cmd
    ringbuf = f"ringbuf,id={deception_vm.SERIAL_CHARDEV_ID},size={deception_vm.SERIAL_RING_BYTES}"
    assert ringbuf in cmd
    assert f"chardev:{deception_vm.SERIAL_CHARDEV_ID}" in cmd
    assert "-serial file:" not in joined and "serial.log" not in joined
    assert "-qmp" in cmd and f"unix:{base / 'instances' / 'vm-0123456789ab' / 'qmp.sock'},server=on,wait=off" in joined


def test_qemu_launch_policy_adds_only_loopback_extra_forwards(tmp_path):
    base = tmp_path.resolve()
    cmd = deception_vm.build_qemu_command(
        qemu_bin="/usr/bin/qemu-system-x86_64",
        vm_id="vm-0123456789ab",
        overlay=base / "o.qcow2",
        seed_iso=None,
        qmp_sock=base / "q.sock",
        host_port=40123,
        guest_port=22,
        memory_mb=1024,
        cpus=1,
        extra_forwards=[(40124, 3389)],
    )
    joined = " ".join(cmd)
    assert "hostfwd=tcp:127.0.0.1:40123-:22" in joined
    assert "hostfwd=tcp:127.0.0.1:40124-:3389" in joined
    assert "restrict=on" in joined
    assert "0.0.0.0" not in joined
    with pytest.raises(ValueError):
        deception_vm.build_qemu_command(
            qemu_bin="qemu-system-x86_64",
            vm_id="vm-0123456789ab",
            overlay=base / "o.qcow2",
            seed_iso=None,
            qmp_sock=base / "q.sock",
            host_port=40123,
            guest_port=22,
            memory_mb=1024,
            cpus=1,
            extra_forwards=[(0, 3389)],
        )


def test_preflight_validates_extra_ports(monkeypatch, tmp_path):
    _enable_deception(monkeypatch, tmp_path)
    for raw, expected in (
        ("3389", None),
        ("bad", "invalid extra guest port"),
        ("22", "duplicates the primary guest port"),
        ("3389,3389", "duplicate extra guest port"),
        ("70000", "out of range"),
    ):
        monkeypatch.setattr(settings, "DECEPTION_VM_EXTRA_PORTS", raw)
        result = vm_preflight.run_vm_preflight()
        high = result["profiles"]["high_interaction"]
        if expected is None:
            assert high["status"] == "available", high
        else:
            assert high["status"] == "not available", high
            assert expected in high["reason"], high


def test_runtime_lifecycle_publishes_extra_rdp_forward(monkeypatch, tmp_path):
    _enable_deception(monkeypatch, tmp_path)
    monkeypatch.setattr(settings, "DECEPTION_VM_EXTRA_PORTS", "3389")
    mgr = deception_vm.DeceptionVmManager()

    def create_overlay(base_path, overlay_path):
        overlay_path.write_bytes(b"overlay")

    def spawn(cmd, stderr_path):
        stderr_path.write_text("qemu stderr\n")
        return FakeProc()

    ports = iter([43210, 43211])
    monkeypatch.setattr(mgr, "_create_overlay", create_overlay)
    monkeypatch.setattr(mgr, "_spawn", spawn)
    monkeypatch.setattr(mgr, "_wait_qmp_ready", lambda sock, proc: None)
    monkeypatch.setattr(mgr, "_query_guest_status", lambda sock: "running")
    monkeypatch.setattr(deception_vm, "_pick_free_port", lambda: next(ports))
    inst = mgr.start(ttl_seconds=60)
    assert inst["forwards"] == [
        {"host": "127.0.0.1", "port": 43210, "guest_port": 22},
        {"host": "127.0.0.1", "port": 43211, "guest_port": 3389},
    ]
    assert inst["port"] == 43210 and inst["guest_port"] == 22
    mgr.stop(inst["vm_id"])


def test_qemu_launch_policy_omits_seed_when_not_configured(tmp_path):
    base = tmp_path.resolve()
    cmd = deception_vm.build_qemu_command(
        qemu_bin="/usr/bin/qemu-system-x86_64",
        vm_id="vm-0123456789ab",
        overlay=base / "o.qcow2",
        seed_iso=None,
        qmp_sock=base / "q.sock",
        host_port=40123,
        guest_port=3389,
        memory_mb=512,
        cpus=2,
    )
    assert sum(1 for part in cmd if part == "-drive") == 1
    assert "hostfwd=tcp:127.0.0.1:40123-:3389" in " ".join(cmd)
    assert "-smp 2 -m 512" in " ".join(cmd)


def test_preflight_enabled_deception_unlocks_only_high_interaction(monkeypatch, tmp_path):
    _enable_deception(monkeypatch, tmp_path)
    result = vm_preflight.run_vm_preflight()
    assert result["host_ready"] is True
    assert result["available"] is False
    assert result["runtime_implemented"] is True
    assert any("golden" in reason.lower() or "snapshot" in reason.lower() or "base_image" in reason.lower() for reason in result["reasons"])
    high = result["profiles"]["high_interaction"]
    assert high["status"] == "available"
    assert high["reason"] is None
    assert high["runtime_implemented"] is True
    dynamic = result["profiles"]["dynamic_analysis"]
    assert dynamic["status"] == "not available"
    assert any(token in dynamic["reason"].lower() for token in ("golden", "snapshot", "base_image"))
    assert result["deception_vm"]["available"] is True
    assert result["deception_vm"]["enabled"] is True
    assert result["deception_vm"]["configured"] is True
    assert "restrict=on" in result["deception_vm"]["network_policy"]
    assert "golden" in result["provisioning"].lower() or "snapshot" in result["provisioning"].lower()


def test_preflight_enabled_but_missing_base_image_stays_unavailable(monkeypatch, tmp_path):
    _enable_deception(monkeypatch, tmp_path, base=tmp_path / "missing.qcow2")
    result = vm_preflight.run_vm_preflight()
    assert result["host_ready"] is True
    assert result["available"] is False
    assert result["deception_vm"]["implemented"] is False
    high = result["profiles"]["high_interaction"]
    assert high["status"] == "not available"
    assert "base_image" in high["reason"]
    assert result["profiles"]["dynamic_analysis"]["status"] == "not available"


def test_preflight_enabled_rejects_non_loopback_bind_and_bad_limits(monkeypatch, tmp_path):
    _enable_deception(monkeypatch, tmp_path)
    monkeypatch.setattr(settings, "DECEPTION_VM_BIND_HOST", "0.0.0.0")
    monkeypatch.setattr(settings, "DECEPTION_VM_MEMORY_MB", 99999)
    result = vm_preflight.run_vm_preflight()
    high = result["profiles"]["high_interaction"]
    assert high["status"] == "not available"
    assert "bind_host" in high["reason"]
    assert "memory_limit" in high["reason"]


def test_preflight_rejects_image_over_disk_limit(monkeypatch, tmp_path):
    _enable_deception(monkeypatch, tmp_path)
    monkeypatch.setattr(
        deception_vm,
        "_qemu_img_info",
        lambda path: {"format": "qcow2", "virtual-size": deception_vm.MAX_DISK_BYTES + 1},
    )
    result = vm_preflight.run_vm_preflight()
    assert result["deception_vm"]["implemented"] is False
    assert result["profiles"]["high_interaction"]["runtime_implemented"] is False
    assert "exceeds limit" in result["profiles"]["high_interaction"]["reason"]


def _fake_manager(monkeypatch, tmp_path):
    base, work = _enable_deception(monkeypatch, tmp_path)
    mgr = deception_vm.DeceptionVmManager()

    def create_overlay(base_path, overlay_path):
        overlay_path.write_bytes(b"overlay")

    def spawn(cmd, stderr_path):
        stderr_path.write_text("qemu stderr\n")
        return FakeProc()

    monkeypatch.setattr(mgr, "_create_overlay", create_overlay)
    monkeypatch.setattr(mgr, "_spawn", spawn)
    monkeypatch.setattr(mgr, "_wait_qmp_ready", lambda sock, proc: None)
    monkeypatch.setattr(mgr, "_query_guest_status", lambda sock: "running")
    monkeypatch.setattr(deception_vm, "_pick_free_port", lambda: 43210)
    return mgr, base, work


def test_runtime_lifecycle_start_conflict_reset_stop_and_cleanup(monkeypatch, tmp_path):
    mgr, base, work = _fake_manager(monkeypatch, tmp_path)
    inst = mgr.start(ttl_seconds=60)
    vm_id = inst["vm_id"]
    assert inst["status"] == "running"
    assert inst["host"] == "127.0.0.1"
    assert inst["port"] == 43210
    assert inst["ttl_seconds"] == 60
    assert inst["generation"] == 1
    assert inst["memory_mb"] == 1024 and inst["cpus"] == 1
    instance_dir = work / "instances" / vm_id
    assert (instance_dir / "overlay.qcow2").exists()
    assert (instance_dir / "active.json").exists() is False
    assert (work / "active.json").exists()
    assert "base" not in inst  # no secret/host-internal path keys exposed
    assert "qmp_socket" not in inst and "overlay" not in inst

    with pytest.raises(deception_vm.DeceptionVmError) as exc:
        mgr.start(ttl_seconds=60)
    assert exc.value.status_code == 409

    monkeypatch.setattr(
        deception_vm,
        "_read_serial_ring",
        lambda sock_path, timeout=1.5: b"boot serial marker\n",
    )
    serial = mgr.serial(vm_id, max_bytes=128)
    assert "boot serial marker" in serial["tail"]
    assert serial["bytes"] == len(b"boot serial marker\n")
    assert not (instance_dir / "serial.log").exists()

    (instance_dir / "marker.txt").write_text("old overlay marker", encoding="utf-8")
    reset = mgr.reset(vm_id)
    assert reset["vm_id"] == vm_id
    assert reset["generation"] == 2
    assert not (instance_dir / "marker.txt").exists()
    assert (instance_dir / "overlay.qcow2").exists()

    status = mgr.status()
    assert status["active"] is True
    assert status["instance"]["vm_id"] == vm_id
    assert status["instance"]["qemu_status"] == "running"
    assert status["available"] is True
    assert status["runtime_implemented"] is True

    stopped = mgr.stop(vm_id)
    assert stopped["stopped"] is True
    assert stopped["clean"] is True
    assert not instance_dir.exists()
    assert not (work / "active.json").exists()
    status = mgr.status()
    assert status["active"] is False
    assert status["instance"] is None
    assert status["last_stop_reason"] == "api"
    assert base.exists()
    assert base.read_bytes() == deception_vm.QCOW2_MAGIC + b"base"


def test_runtime_ttl_expiry_cleans_instance(monkeypatch, tmp_path):
    mgr, _base, work = _fake_manager(monkeypatch, tmp_path)
    inst = mgr.start(ttl_seconds=60)
    vm_id = inst["vm_id"]
    mgr._ttl_deadline_monotonic = deception_vm.time.monotonic() - 1
    status = mgr.status()
    assert status["active"] is False
    assert status["last_stop_reason"] == "ttl_expired"
    assert not (work / "instances" / vm_id).exists()
    assert not (work / "active.json").exists()


def test_runtime_rejects_invalid_ttl_and_disabled_start(monkeypatch, tmp_path):
    mgr, _base, _work = _fake_manager(monkeypatch, tmp_path)
    with pytest.raises(deception_vm.DeceptionVmError) as exc:
        mgr.start(ttl_seconds=2)
    assert exc.value.status_code == 422
    monkeypatch.setattr(settings, "DECEPTION_VM_ENABLED", False)
    with pytest.raises(deception_vm.DeceptionVmError) as exc:
        mgr.start()
    assert exc.value.status_code == 503
    assert "disabled" in exc.value.detail


def test_runtime_stop_unknown_id_is_404(monkeypatch, tmp_path):
    mgr, _base, _work = _fake_manager(monkeypatch, tmp_path)
    mgr.start(ttl_seconds=60)
    with pytest.raises(deception_vm.DeceptionVmError) as exc:
        mgr.stop("vm-deadbeef0000")
    assert exc.value.status_code == 404
    with pytest.raises(deception_vm.DeceptionVmError) as exc:
        mgr.serial("vm-deadbeef0000")
    assert exc.value.status_code == 404


def test_read_serial_ring_uses_bounded_qmp_ringbuf(monkeypatch):
    calls = []
    payload = b"ring marker\n"
    import base64

    def fake_qmp(sock_path, command, timeout=2.0, arguments=None):
        calls.append((sock_path, command, arguments))
        return base64.b64encode(payload).decode("ascii")

    monkeypatch.setattr(deception_vm, "_qmp_command", fake_qmp)
    data = deception_vm._read_serial_ring(Path("/tmp/qmp.sock"))
    assert data == payload
    assert calls == [
        (
            Path("/tmp/qmp.sock"),
            "ringbuf-read",
            {
                "device": deception_vm.SERIAL_CHARDEV_ID,
                "size": deception_vm.SERIAL_RING_BYTES,
                "format": "base64",
            },
        )
    ]


def _wait_inactive(mgr, timeout: float = 1.0) -> None:
    deadline = deception_vm.time.monotonic() + timeout
    while mgr._instance is not None and deception_vm.time.monotonic() < deadline:
        deception_vm.time.sleep(0.01)


def test_watchdog_reaps_qemu_process_exit(monkeypatch, tmp_path):
    mgr, _base, work = _fake_manager(monkeypatch, tmp_path)
    monkeypatch.setattr(deception_vm, "WATCHDOG_POLL_SECONDS", 0.02)
    inst = mgr.start(ttl_seconds=60)
    vm_id = inst["vm_id"]
    mgr._proc.returncode = 1
    _wait_inactive(mgr)
    assert mgr._instance is None
    assert mgr._last_stop_reason == "process_exited"
    assert not (work / "instances" / vm_id).exists()
    assert not (work / "active.json").exists()


def test_recover_rejects_tampered_state_paths_without_touching_outside(monkeypatch, tmp_path):
    _enable_deception(monkeypatch, tmp_path)
    work = tmp_path / "vms"
    work.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    marker = outside / "keep.txt"
    marker.write_text("keep", encoding="utf-8")
    killed = []
    monkeypatch.setattr(deception_vm.os, "kill", lambda pid, sig: killed.append((pid, sig)))
    monkeypatch.setattr(deception_vm, "_pid_is_our_qemu", lambda *args: True)
    mgr = deception_vm.DeceptionVmManager()

    for vm_id, instance_dir in (
        ("../../outside", str(outside)),
        ("vm-0123456789ab", str(outside)),
    ):
        (work / "active.json").write_text(
            json.dumps({"vm_id": vm_id, "pid": 4242, "instance_dir": instance_dir}),
            encoding="utf-8",
        )
        mgr._recover()
        assert mgr._last_stop_reason == "rejected_stale_state"
        assert not (work / "active.json").exists()
        assert marker.read_text(encoding="utf-8") == "keep"
        assert killed == []


def test_recover_cleans_only_managed_workspace_and_matching_qemu(monkeypatch, tmp_path):
    _enable_deception(monkeypatch, tmp_path)
    work = tmp_path / "vms"
    vm_id = "vm-0123456789ab"
    instance_dir = work / "instances" / vm_id
    instance_dir.mkdir(parents=True)
    (instance_dir / "marker.txt").write_text("stale", encoding="utf-8")
    (work / "active.json").write_text(
        json.dumps({"vm_id": vm_id, "pid": 4242, "instance_dir": str(instance_dir)}),
        encoding="utf-8",
    )
    checks = []

    def fake_qemu(pid, requested_id, requested_dir=None):
        checks.append((pid, requested_id, requested_dir))
        return len(checks) == 1

    killed = []
    monkeypatch.setattr(deception_vm, "_pid_is_our_qemu", fake_qemu)
    monkeypatch.setattr(deception_vm.os, "kill", lambda pid, sig: killed.append((pid, sig)))
    mgr = deception_vm.DeceptionVmManager()

    mgr._recover()

    assert mgr._last_stop_reason == "recovered_stale_instance"
    assert killed == [(4242, 15)]
    assert not instance_dir.exists()
    assert not (work / "active.json").exists()
    assert all(item[2] == instance_dir for item in checks)


def test_pid_guard_rejects_invalid_values():
    assert deception_vm._pid_is_our_qemu(0, "vm-0123456789ab") is False
    assert deception_vm._pid_is_our_qemu(True, "vm-0123456789ab") is False
    assert deception_vm._pid_is_our_qemu(4242, "../../etc") is False


@pytest.mark.asyncio
async def test_api_vm_reads_run_off_the_event_loop_thread(
    client, viewer_auth_headers, monkeypatch
):
    loop_thread = threading.get_ident()
    seen = []

    def fake_status():
        seen.append(threading.get_ident())
        return {
            "profile": "high_interaction",
            "available": False,
            "active": False,
            "instance": None,
            "limits": {"max_concurrent_vms": 1},
        }

    monkeypatch.setattr(deception_vm, "get_status", fake_status)
    res = await client.get("/api/v1/ops/deception/vm", headers=viewer_auth_headers)
    assert res.status_code == 200
    camo = await client.get(
        "/api/v1/ops/deception/camouflage", headers=viewer_auth_headers
    )
    assert camo.status_code == 200
    assert len(seen) >= 2
    assert all(thread_id != loop_thread for thread_id in seen)


def test_watchdog_stops_vm_over_overlay_quota(monkeypatch, tmp_path):
    mgr, _base, work = _fake_manager(monkeypatch, tmp_path)
    monkeypatch.setattr(deception_vm, "WATCHDOG_POLL_SECONDS", 0.02)
    monkeypatch.setattr(deception_vm, "MAX_OVERLAY_BYTES", 1)
    inst = mgr.start(ttl_seconds=60)
    vm_id = inst["vm_id"]
    _wait_inactive(mgr)
    assert mgr._instance is None
    assert mgr._last_stop_reason == "disk_quota_exceeded"
    assert not (work / "instances" / vm_id).exists()
    assert not (work / "active.json").exists()


@pytest.mark.asyncio
async def test_api_default_disabled_is_honest_and_rbac_enforced(
    client, viewer_auth_headers, analyst_auth_headers, admin_auth_headers, monkeypatch
):
    monkeypatch.setattr(settings, "DECEPTION_VM_ENABLED", False)
    assert (await client.get("/api/v1/ops/deception/vm")).status_code == 401
    res = await client.get("/api/v1/ops/deception/vm", headers=viewer_auth_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["profile"] == "high_interaction"
    assert body["available"] is False
    assert body["active"] is False
    assert body["instance"] is None
    assert "restrict=on" in body["network_policy"]
    assert "no guest agent" in body["telemetry"]

    for headers in (viewer_auth_headers, analyst_auth_headers):
        assert (
            await client.post("/api/v1/ops/deception/vm", headers=headers)
        ).status_code == 403
        assert (
            await client.post(
                "/api/v1/ops/deception/vm/vm-0123456789ab/reset", headers=headers
            )
        ).status_code == 403
        assert (
            await client.delete(
                "/api/v1/ops/deception/vm/vm-0123456789ab", headers=headers
            )
        ).status_code == 403
        assert (
            await client.get(
                "/api/v1/ops/deception/vm/vm-0123456789ab/serial", headers=headers
            )
        ).status_code == 403

    started = await client.post("/api/v1/ops/deception/vm", headers=admin_auth_headers)
    assert started.status_code == 503, started.text
    assert "disabled" in started.json()["detail"]


@pytest.mark.asyncio
async def test_api_admin_lifecycle_is_audited_and_serial_is_admin_only(
    client, viewer_auth_headers, admin_auth_headers, db_session, monkeypatch
):
    vm_id = "vm-0123456789ab"
    fake_instance = {
        "vm_id": vm_id,
        "profile": "high_interaction",
        "status": "running",
        "generation": 1,
        "host": "127.0.0.1",
        "port": 43210,
        "guest_port": 22,
        "ttl_seconds": 60,
        "memory_mb": 1024,
        "cpus": 1,
    }

    def fake_status():
        return {
            "profile": "high_interaction",
            "available": True,
            "active": True,
            "instance": fake_instance,
            "limits": {"max_concurrent_vms": 1},
        }

    monkeypatch.setattr(deception_vm, "get_status", fake_status)
    monkeypatch.setattr(deception_vm, "start_vm", lambda ttl_seconds=None: dict(fake_instance))
    monkeypatch.setattr(
        deception_vm,
        "reset_vm",
        lambda requested_id: {**fake_instance, "generation": 2},
    )
    monkeypatch.setattr(
        deception_vm,
        "stop_vm",
        lambda requested_id: {
            "stopped": True, "vm_id": requested_id, "reason": "api", "clean": True
        },
    )
    monkeypatch.setattr(
        deception_vm,
        "get_serial",
        lambda requested_id, max_bytes=4096: {
            "vm_id": requested_id, "bytes": 5, "returned_bytes": 5, "tail": "hello"
        },
    )

    res = await client.get("/api/v1/ops/deception/vm", headers=viewer_auth_headers)
    assert res.status_code == 200 and res.json()["active"] is True

    start = await client.post(
        "/api/v1/ops/deception/vm", json={"ttl_seconds": 60}, headers=admin_auth_headers
    )
    assert start.status_code == 200, start.text
    reset = await client.post(
        f"/api/v1/ops/deception/vm/{vm_id}/reset", headers=admin_auth_headers
    )
    assert reset.status_code == 200 and reset.json()["generation"] == 2
    serial = await client.get(
        f"/api/v1/ops/deception/vm/{vm_id}/serial?max_bytes=16", headers=admin_auth_headers
    )
    assert serial.status_code == 200 and serial.json()["tail"] == "hello"
    stop = await client.delete(
        f"/api/v1/ops/deception/vm/{vm_id}", headers=admin_auth_headers
    )
    assert stop.status_code == 200 and stop.json()["clean"] is True

    for action, target in (
        ("deception.vm.start", vm_id),
        ("deception.vm.reset", vm_id),
        ("deception.vm.stop", vm_id),
    ):
        audit = (
            await db_session.execute(
                select(AuditLog)
                .where(AuditLog.action == action, AuditLog.target_id == target)
                .order_by(AuditLog.id.desc())
                .limit(1)
            )
        ).scalar_one()
        assert audit.target_type == "deception_vm"
        assert "qmp" not in str(audit.detail).lower()


@pytest.mark.asyncio
async def test_deception_vm_does_not_unlock_analysis_dynamic_profile(
    client, admin_auth_headers, monkeypatch, tmp_path
):
    _enable_deception(monkeypatch, tmp_path)
    monkeypatch.setattr(settings, "DETONATION_ENABLED", False)
    monkeypatch.setattr(settings, "DETONATION_URL", "")
    monkeypatch.setattr(settings, "CAPE_URL", "")
    caps = await client.get("/api/v1/ops/analysis-capabilities", headers=admin_auth_headers)
    assert caps.status_code == 200, caps.text
    body = caps.json()
    managed = body["managed_vm_profiles"]
    assert managed["profiles"]["high_interaction"]["status"] == "available"
    assert managed["profiles"]["dynamic_analysis"]["status"] == "not available"
    dynamic_reason = managed["profiles"]["dynamic_analysis"]["reason"].lower()
    assert any(token in dynamic_reason for token in ("golden", "snapshot", "base_image"))
    engines = {row["id"]: row for row in body["engines"]}
    assert engines["detonation"]["available"] is False
    assert engines["detonation"]["managed_vm_status"] == "not available"
    rejected = await client.post(
        "/api/v1/ops/analysis-jobs",
        files={"file": ("a.txt", b"not executed", "text/plain")},
        data={"engines": "kraken,detonation"},
        headers=admin_auth_headers,
    )
    assert rejected.status_code == 400, rejected.text
def test_cmdline_guard_requires_name_and_exact_managed_qmp(tmp_path, monkeypatch):
    vm_id = "vm-0123456789ab"
    instance_dir = tmp_path / "instances" / vm_id
    args = [
        "qemu-system-x86_64",
        "-name", f"kraken-vm-{vm_id}",
        "-qmp", f"unix:{instance_dir / 'qmp.sock'},server=on,wait=off",
    ]
    assert deception_vm._cmdline_is_our_qemu(args, vm_id, instance_dir) is True
    assert deception_vm._cmdline_is_our_qemu(args, "vm-aaaaaaaaaaaa", instance_dir) is False
    other = tmp_path / "instances" / "vm-bbbbbbbbbbbb"
    assert deception_vm._cmdline_is_our_qemu(args, vm_id, other) is False
    assert deception_vm._cmdline_is_our_qemu(args[:1], vm_id, instance_dir) is False

    monkeypatch.chdir(tmp_path)
    rel_dir = Path("instances") / vm_id
    rel_args = [
        "qemu-system-x86_64",
        "-name", f"kraken-vm-{vm_id}",
        "-qmp", f"unix:{rel_dir / 'qmp.sock'},server=on,wait=off",
    ]
    assert deception_vm._cmdline_is_our_qemu(rel_args, vm_id, tmp_path / rel_dir) is True
