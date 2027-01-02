"""Contract and fail-closed tests for the QEMU/KVM native VM runtime."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from app.services import qemu_vm_runtime
from app.services.native_detonation import ManagedVMRuntime
from app.services.qemu_vm_runtime import (
    QemuKvmRuntime,
    QemuRuntimeError,
    parse_serial_evidence,
    render_guest_agent_script,
    render_session_config,
    validate_guest_evidence,
)


def _fake_manifest(tmp_path: Path, *, approved: bool = True, egress: bool = True) -> tuple[Path, Path, str]:
    image = tmp_path / "base.qcow2"
    image.write_bytes(b"fake-qcow2-base-image")
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    manifest = {
        "schema": 1,
        "snapshot_id": "ubuntu-24.04-test",
        "guest_os": "linux",
        "golden_image": True,
        "guest_agent": "kraken-reference-agent/2",
        "image_sha256": digest,
        "approved": approved,
        "approved_by": "unit-test",
        "approved_at": "2026-12-29T00:00:00+00:00",
        "isolation": {
            "egress_mode": "deny_by_default",
            "egress_verified": egress,
            "egress_verified_at": "2026-12-29T00:00:00+00:00" if egress else None,
            "evidence": "unit-test",
        },
    }
    manifest_path = Path(str(image) + ".manifest.json")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return image, manifest_path, digest


def _fake_tools(tmp_path: Path) -> dict[str, str]:
    tools = {}
    for name in ("qemu-system-x86_64", "qemu-img", "timeout"):
        tool = tmp_path / name
        tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        try:
            tool.chmod(0o755)
        except OSError:
            pass
        tools[name] = str(tool)
    return tools


def _runtime(tmp_path: Path, *, base_image=None, manifest_path=None) -> QemuKvmRuntime:
    tools = _fake_tools(tmp_path)
    return QemuKvmRuntime(
        work_dir=tmp_path / "work",
        base_image=base_image,
        manifest_path=manifest_path,
        qemu_bin=tools["qemu-system-x86_64"],
        qemu_img_bin=tools["qemu-img"],
        timeout_bin=tools["timeout"],
        kvm_device=str(tmp_path / "kvm"),
    )


def test_runtime_preflight_is_fail_closed_on_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(qemu_vm_runtime.platform, "system", lambda: "Windows")
    runtime = _runtime(tmp_path)
    report = runtime.preflight_report()
    assert report["platform"] == "windows"
    assert report["status"] == "not_available"
    assert report["available"] is False
    assert report["runtime_implemented"] is False
    assert report["host_ready"] is False
    assert "Linux" in report["reason"] or "KVM" in report["reason"]
    assert report["profiles"]["dynamic_analysis"]["status"] == "not available"
    assert report["profiles"]["high_interaction"]["status"] == "not available"
    assert report["egress_policy"]["verified"] is False
    assert not (tmp_path / "work").exists()


def test_runtime_preflight_requires_linux_kvm_tools_and_manifest(monkeypatch, tmp_path):
    image, manifest, digest = _fake_manifest(tmp_path, egress=False)
    kvm = tmp_path / "kvm"
    kvm.write_text("kvm", encoding="utf-8")
    monkeypatch.setattr(qemu_vm_runtime.platform, "system", lambda: "Linux")
    monkeypatch.setattr(qemu_vm_runtime, "_kvm_available", lambda path: Path(path).exists())
    monkeypatch.setattr(qemu_vm_runtime, "_available_memory_bytes", lambda: 8 * 1024 ** 3)
    monkeypatch.setattr(qemu_vm_runtime, "_free_disk_bytes", lambda path: 20 * 1024 ** 3)
    runtime = _runtime(tmp_path, base_image=image, manifest_path=manifest)

    blocked = runtime.preflight_report()
    assert blocked["host_ready"] is True
    assert blocked["runtime_implemented"] is True
    assert blocked["status"] == "blocked"
    assert blocked["available"] is False
    assert "egress" in blocked["reason"].lower()
    assert blocked["egress_policy"]["verified"] is False
    assert blocked["profiles"]["dynamic_analysis"]["status"] == "not available"
    assert blocked["base_image_sha256"] == digest

    manifest.write_text(
        json.dumps({**json.loads(manifest.read_text(encoding="utf-8")),
                    "isolation": {"egress_mode": "deny_by_default", "egress_verified": True,
                                  "egress_verified_at": "2026-12-29T00:00:00+00:00",
                                  "evidence": "unit-test"}}),
        encoding="utf-8",
    )
    ready = runtime.preflight_report()
    assert ready["status"] == "available"
    assert ready["available"] is True
    assert ready["runtime_implemented"] is True
    assert ready["host_ready"] is True
    assert ready["profiles"]["dynamic_analysis"]["status"] == "available"
    assert ready["egress_policy"]["verified"] is True
    assert ready["egress_policy"]["mode"] == "deny_by_default"
    assert ready["limits"]["max_concurrent_vms"] == 1


def test_runtime_preflight_blocks_hash_mismatch_unapproved_and_windows_manifest(monkeypatch, tmp_path):
    image, manifest, _ = _fake_manifest(tmp_path)
    kvm = tmp_path / "kvm"
    kvm.write_text("kvm", encoding="utf-8")
    monkeypatch.setattr(qemu_vm_runtime.platform, "system", lambda: "Linux")
    monkeypatch.setattr(qemu_vm_runtime, "_kvm_available", lambda path: Path(path).exists())
    monkeypatch.setattr(qemu_vm_runtime, "_available_memory_bytes", lambda: 8 * 1024 ** 3)
    monkeypatch.setattr(qemu_vm_runtime, "_free_disk_bytes", lambda path: 20 * 1024 ** 3)
    runtime = _runtime(tmp_path, base_image=image, manifest_path=manifest)

    base = json.loads(manifest.read_text(encoding="utf-8"))

    manifest.write_text(json.dumps({**base, "approved": False}), encoding="utf-8")
    assert runtime.preflight_report()["status"] == "blocked"

    manifest.write_text(json.dumps({**base, "guest_os": "windows"}), encoding="utf-8")
    windows = runtime.preflight_report()
    assert windows["status"] == "blocked"
    assert "Windows" in windows["reason"]

    manifest.write_text(json.dumps({**base, "golden_image": False}), encoding="utf-8")
    not_golden = runtime.preflight_report()
    assert not_golden["status"] == "blocked"
    assert "golden_image" in not_golden["reason"]

    manifest.write_text(json.dumps({**base, "guest_agent": "unknown-agent/9"}), encoding="utf-8")
    wrong_agent = runtime.preflight_report()
    assert wrong_agent["status"] == "blocked"
    assert "guest_agent" in wrong_agent["reason"]

    manifest.write_text(json.dumps({**base, "image_sha256": "0" * 64}), encoding="utf-8")
    mismatch = runtime.preflight_report()
    assert mismatch["status"] == "blocked"
    assert "SHA-256" in mismatch["reason"]

    manifest.unlink()
    missing = runtime.preflight_report()
    assert missing["status"] == "blocked"
    assert "manifest" in missing["reason"].lower()


def test_runtime_preflight_not_available_without_base_image(monkeypatch, tmp_path):
    kvm = tmp_path / "kvm"
    kvm.write_text("kvm", encoding="utf-8")
    monkeypatch.setattr(qemu_vm_runtime.platform, "system", lambda: "Linux")
    monkeypatch.setattr(qemu_vm_runtime, "_kvm_available", lambda path: Path(path).exists())
    monkeypatch.setattr(qemu_vm_runtime, "_available_memory_bytes", lambda: 8 * 1024 ** 3)
    monkeypatch.setattr(qemu_vm_runtime, "_free_disk_bytes", lambda path: 20 * 1024 ** 3)
    runtime = _runtime(tmp_path)
    report = runtime.preflight_report()
    assert report["host_ready"] is True
    assert report["status"] == "not_available"
    assert "BASE_IMAGE" in report["reason"]
    assert report["egress_policy"]["verified"] is False


def test_parse_serial_evidence_reads_last_bounded_base64_block():
    def block(payload):
        encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        return f"noise\nKRAKEN_EVIDENCE_BEGIN\n{encoded}\nKRAKEN_EVIDENCE_END\n"

    serial = block({"session_id": "native-1"}) + block({"session_id": "native-2"})
    assert parse_serial_evidence(serial) == {"session_id": "native-2"}
    with pytest.raises(QemuRuntimeError):
        parse_serial_evidence("no marker")
    with pytest.raises(QemuRuntimeError):
        parse_serial_evidence("KRAKEN_EVIDENCE_BEGIN\n%%%invalid\nKRAKEN_EVIDENCE_END")
    with pytest.raises(QemuRuntimeError):
        parse_serial_evidence("KRAKEN_EVIDENCE_BEGIN\n" + "A" * 100 + "\n", max_bytes=32)
    with pytest.raises(QemuRuntimeError):
        parse_serial_evidence("KRAKEN_EVIDENCE_BEGIN\nAAAA\n")


def _good_evidence(**overrides):
    evidence = {
        "session_id": "native-12345678",
        "sample_sha256": "a" * 64,
        "guest_network_devices": ["lo"],
        "egress_probes": [
            {"target": "1.1.1.1", "port": 80, "protocol": "tcp", "blocked": True},
            {"target": "8.8.8.8", "port": 53, "protocol": "tcp", "blocked": True},
        ],
        "guest_agent": "kraken-reference-agent/2",
        "sample_run_as": "nobody",
        "host_boundary": {
            "shared_mounts": [],
            "host_share_fstypes_present": [],
            "mount_fstypes": ["ext4", "proc"],
            "block_devices": ["vda", "vdb", "vdc"],
        },
        "guest_resources": {
            "memory_total_kb": 512 * 1024 - 16384,
            "cpu_count": 2,
            "sample_max_pids": 64,
            "sample_max_file_mb": 64,
            "sample_uid": 65534,
            "sample_gid": 65534,
        },
        "sample_executed": True,
        "process_tree": [],
        "behavior": [],
    }
    evidence.update(overrides)
    return evidence


def test_validate_guest_evidence_enforces_sha_session_network_and_egress():
    validate_guest_evidence(_good_evidence(), "a" * 64, "native-12345678")

    with pytest.raises(QemuRuntimeError, match="SHA-256"):
        validate_guest_evidence(_good_evidence(sample_sha256="b" * 64), "a" * 64, "native-12345678")
    with pytest.raises(QemuRuntimeError, match="session"):
        validate_guest_evidence(_good_evidence(), "a" * 64, "native-87654321")
    with pytest.raises(QemuRuntimeError, match="network"):
        validate_guest_evidence(_good_evidence(guest_network_devices=["lo", "eth0"]), "a" * 64, "native-12345678")
    with pytest.raises(QemuRuntimeError, match="egress"):
        validate_guest_evidence(
            _good_evidence(egress_probes=[{"target": "1.1.1.1", "port": 80, "blocked": False}]),
            "a" * 64, "native-12345678",
        )
    with pytest.raises(QemuRuntimeError, match="egress"):
        validate_guest_evidence(_good_evidence(egress_probes=[]), "a" * 64, "native-12345678")
    with pytest.raises(QemuRuntimeError, match="agent"):
        validate_guest_evidence(
            _good_evidence(guest_agent="unknown-agent/9"), "a" * 64, "native-12345678"
        )
    with pytest.raises(QemuRuntimeError, match="host-shared"):
        validate_guest_evidence(
            _good_evidence(host_boundary={"shared_mounts": ["/mnt/host"], "host_share_fstypes_present": []}),
            "a" * 64, "native-12345678",
        )
    with pytest.raises(QemuRuntimeError, match="unprivileged"):
        validate_guest_evidence(_good_evidence(sample_run_as="root"), "a" * 64, "native-12345678")
    with pytest.raises(QemuRuntimeError, match="memory"):
        validate_guest_evidence(
            _good_evidence(guest_resources={"memory_total_kb": 1000, "cpu_count": 2}),
            "a" * 64, "native-12345678", expected_memory_mb=512, expected_cpus=2,
        )
    with pytest.raises(QemuRuntimeError, match="CPU"):
        validate_guest_evidence(
            _good_evidence(guest_resources={"memory_total_kb": 512 * 1024, "cpu_count": 1}),
            "a" * 64, "native-12345678", expected_memory_mb=512, expected_cpus=2,
        )
    validate_guest_evidence(
        _good_evidence(), "a" * 64, "native-12345678",
        expected_memory_mb=512, expected_cpus=2,
    )


def test_golden_agent_and_session_config_are_valid_and_do_not_embed_sample():
    agent = render_guest_agent_script()
    compile(agent, "<guest-agent>", "exec")
    assert "KRAKEN_EVIDENCE_BEGIN" in agent and "KRAKEN_EVIDENCE_END" in agent
    assert "KRAKENCONFIG" in agent and "KRAKENSAMPLE" in agent
    assert "sample_size" in agent and "sample_sha256" in agent
    assert "sample_path" not in agent
    assert "__KRAKEN_CONFIG_B64__" not in agent
    config_disk = render_session_config(
        "native-12345678", "a" * 64, 1234, "probe.sh", 12.0
    )
    assert len(config_disk.encode("utf-8")) == 4096
    config = json.loads(config_disk.strip())
    assert config["session_id"] == "native-12345678"
    assert config["sample_sha256"] == "a" * 64
    assert config["sample_size"] == 1234
    assert config["sample_timeout_s"] == 12.0
    assert config["agent_version"] == "kraken-reference-agent/2"
    assert config["memory_mb"] == 1024
    assert config["cpus"] == 2
    assert config["sample_max_pids"] == 64
    assert config["sample_max_file_mb"] == 64
    assert "sample_path" not in config


def test_runtime_protocol_config_getters_and_invalid_session_ids(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    assert isinstance(runtime, ManagedVMRuntime)
    assert runtime.name == "qemu-kvm-native"
    with pytest.raises(QemuRuntimeError):
        runtime._session_dir("../escape")
    with pytest.raises(QemuRuntimeError):
        runtime._session_dir("native-ok/../../escape")
    with pytest.raises(QemuRuntimeError):
        runtime._session_dir("bad-session")
    monkeypatch.setenv("KRAKEN_NATIVE_VM_WORK_DIR", str(tmp_path / "envwork"))
    runtime2 = QemuKvmRuntime(qemu_bin="/missing/qemu", qemu_img_bin="/missing/qemu-img",
                              timeout_bin="/missing/timeout")
    assert runtime2.work_dir == tmp_path / "envwork"
    assert qemu_vm_runtime.get_default_qemu_runtime() is qemu_vm_runtime.get_default_qemu_runtime()
    qemu_vm_runtime.reset_default_qemu_runtime()


def test_runtime_overlay_limit_and_resource_defaults(tmp_path):
    runtime = QemuKvmRuntime(
        work_dir=tmp_path / "work",
        qemu_bin="/missing/qemu", qemu_img_bin="/missing/qemu-img", timeout_bin="/missing/timeout",
        max_overlay_mb=16,
    )
    assert runtime.max_overlay_mb == 16
    assert runtime.sample_max_pids == 64
    assert runtime.sample_max_file_mb == 64
    overlay = tmp_path / "overlay.qcow2"
    overlay.write_bytes(b"small")
    session = type("Session", (), {"overlay_path": overlay})()
    assert runtime._overlay_limit_exceeded(session) is None
    with open(overlay, "wb") as handle:
        handle.truncate(17 * 1024 * 1024)
    assert runtime._overlay_limit_exceeded(session) == 17 * 1024 * 1024
    assert QemuKvmRuntime(
        work_dir=tmp_path / "work2", qemu_bin="/missing/qemu", qemu_img_bin="/missing/qemu-img",
        timeout_bin="/missing/timeout", max_overlay_mb=1,
    ).max_overlay_mb == 16


def test_runtime_ignores_non_finite_timeout_limits(tmp_path, monkeypatch):
    runtime = QemuKvmRuntime(
        work_dir=tmp_path / "work",
        qemu_bin="/missing/qemu", qemu_img_bin="/missing/qemu-img", timeout_bin="/missing/timeout",
        max_timeout_s=float("nan"), ttl_s=float("inf"),
    )
    assert runtime.max_timeout_s == 300.0
    assert runtime.ttl_s == 900.0
    monkeypatch.setenv("KRAKEN_NATIVE_VM_TIMEOUT_S", "nan")
    monkeypatch.setenv("KRAKEN_NATIVE_VM_TTL_S", "inf")
    from_env = QemuKvmRuntime(
        work_dir=tmp_path / "work2",
        qemu_bin="/missing/qemu", qemu_img_bin="/missing/qemu-img", timeout_bin="/missing/timeout",
    )
    assert from_env.max_timeout_s == 300.0
    assert from_env.ttl_s == 900.0


@pytest.mark.asyncio
async def test_runtime_create_session_rejects_non_finite_timeout(tmp_path, monkeypatch):
    image, manifest, _ = _fake_manifest(tmp_path)
    kvm = tmp_path / "kvm"
    kvm.write_text("kvm", encoding="utf-8")
    monkeypatch.setattr(qemu_vm_runtime.platform, "system", lambda: "Linux")
    monkeypatch.setattr(qemu_vm_runtime, "_kvm_available", lambda path: Path(path).exists())
    monkeypatch.setattr(qemu_vm_runtime, "_available_memory_bytes", lambda: 8 * 1024 ** 3)
    monkeypatch.setattr(qemu_vm_runtime, "_free_disk_bytes", lambda path: 20 * 1024 ** 3)
    runtime = _runtime(tmp_path, base_image=image, manifest_path=manifest)
    from app.services.native_detonation import RuntimeSessionRequest

    for value in (float("nan"), float("inf"), float("-inf")):
        request = RuntimeSessionRequest(
            job_id="analysis-1", sample_sha256="a" * 64, filename="probe.sh", timeout_s=value,
        )
        with pytest.raises(QemuRuntimeError, match="finite"):
            await runtime.create_session(request)
    assert not (tmp_path / "work" / "sessions").exists()
    assert not runtime._sessions


@pytest.mark.asyncio
async def test_runtime_create_session_fails_closed_without_approval(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    monkeypatch.setattr(qemu_vm_runtime.platform, "system", lambda: "Windows")
    from app.services.native_detonation import RuntimeSessionRequest

    request = RuntimeSessionRequest(
        job_id="analysis-1", sample_sha256="a" * 64, filename="probe.sh", timeout_s=10,
    )
    with pytest.raises(qemu_vm_runtime.RuntimeUnavailableError):
        await runtime.create_session(request)
    assert not (tmp_path / "work").exists()


@pytest.mark.asyncio
async def test_runtime_cleanup_is_idempotent_for_unknown_valid_session(tmp_path):
    runtime = _runtime(tmp_path)
    cleaned = await runtime.cleanup("native-12345678")
    assert cleaned == {
        "status": "verified", "verified": True, "residuals": [], "reason": None,
    }
    invalid = await runtime.cleanup("../bad")
    assert invalid["verified"] is False and invalid["residuals"]
