"""VM preflight adapter tests for the fail-closed QEMU/KVM native runtime."""
from __future__ import annotations

import hashlib
import json

import pytest

from app.services import vm_preflight
from app.services import qemu_vm_runtime


def _manifest(tmp_path, *, egress: bool) -> tuple:
    image = tmp_path / "golden.qcow2"
    image.write_bytes(b"fake-golden-image")
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    manifest = {
        "schema": 2,
        "snapshot_id": "kraken-test-golden",
        "guest_os": "linux",
        "golden_image": True,
        "guest_agent": "kraken-reference-agent/2",
        "image_sha256": digest,
        "approved": True,
        "isolation": {
            "egress_mode": "deny_by_default",
            "egress_verified": egress,
            "egress_verified_at": "2026-12-30T00:00:00+00:00" if egress else None,
            "evidence": "unit-test" if egress else "",
        },
    }
    manifest_path = tmp_path / "golden.qcow2.manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return image, manifest_path


def _runtime(tmp_path, image=None, manifest=None):
    tools = {}
    for name in ("qemu-system-x86_64", "qemu-img", "timeout"):
        tool = tmp_path / name
        tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        tools[name] = str(tool)
    return qemu_vm_runtime.QemuKvmRuntime(
        work_dir=tmp_path / "work",
        base_image=image,
        manifest_path=manifest,
        qemu_bin=tools["qemu-system-x86_64"],
        qemu_img_bin=tools["qemu-img"],
        timeout_bin=tools["timeout"],
    )


def _fake_linux_host(monkeypatch):
    monkeypatch.setattr(qemu_vm_runtime.platform, "system", lambda: "Linux")
    monkeypatch.setattr(qemu_vm_runtime, "_kvm_available", lambda path: True)
    monkeypatch.setattr(qemu_vm_runtime, "_binary_path", lambda value: str(value) if value else None)
    monkeypatch.setattr(qemu_vm_runtime, "_available_memory_bytes", lambda: 8 * 1024 ** 3)
    monkeypatch.setattr(qemu_vm_runtime, "_free_disk_bytes", lambda path: 20 * 1024 ** 3)


def test_preflight_on_windows_reports_not_available_without_side_effects(monkeypatch, tmp_path):
    from app.core.config import settings

    monkeypatch.setattr(qemu_vm_runtime.platform, "system", lambda: "Windows")
    missing = tmp_path / "missing" / "data"
    monkeypatch.setattr(settings, "DATA_DIR", str(missing))
    monkeypatch.setattr(qemu_vm_runtime, "get_default_qemu_runtime", lambda: _runtime(tmp_path))
    result = vm_preflight.run_vm_preflight()
    assert result["available"] is False
    assert result["host_ready"] is False
    assert result["runtime_implemented"] is False
    assert result["status"] == "not_available"
    assert result["reasons"]
    assert result["profiles"]["high_interaction"]["status"] == "not available"
    assert result["profiles"]["dynamic_analysis"]["status"] == "not available"
    assert result["profiles"]["high_interaction"]["reason"]
    assert result["limits"]["max_concurrent_vms"] == 1
    assert "golden" in result["provisioning"].lower()
    assert any(c["name"] == "platform" and c["ok"] is False for c in result["checks"])
    assert not missing.exists() and not missing.parent.exists()


def test_preflight_linux_without_kvm_is_not_available(monkeypatch, tmp_path):
    _fake_linux_host(monkeypatch)
    monkeypatch.setattr(qemu_vm_runtime, "_kvm_available", lambda path: False)
    monkeypatch.setattr(qemu_vm_runtime, "get_default_qemu_runtime", lambda: _runtime(tmp_path))
    result = vm_preflight.run_vm_preflight()
    assert result["available"] is False
    assert result["host_ready"] is False
    assert any("KVM" in reason for reason in result["reasons"])
    assert result["profiles"]["dynamic_analysis"]["status"] == "not available"


def test_preflight_linux_with_unreadable_kvm_is_not_available(monkeypatch, tmp_path):
    _fake_linux_host(monkeypatch)
    monkeypatch.setattr(qemu_vm_runtime, "_kvm_available", lambda path: False)
    monkeypatch.setattr(qemu_vm_runtime, "get_default_qemu_runtime", lambda: _runtime(tmp_path))
    result = vm_preflight.run_vm_preflight()
    assert result["available"] is False
    assert result["runtime_implemented"] is False
    check = next(c for c in result["checks"] if c["name"] == "kvm_device")
    assert check["ok"] is False
    assert "not readable/writable" in check["detail"]
    assert any("not readable/writable" in reason for reason in result["reasons"])
    assert result["profiles"]["high_interaction"]["status"] == "not available"
    assert result["profiles"]["dynamic_analysis"]["status"] == "not available"


def test_preflight_requires_memory_and_disk_even_with_kvm(monkeypatch, tmp_path):
    _fake_linux_host(monkeypatch)
    monkeypatch.setattr(qemu_vm_runtime, "_available_memory_bytes", lambda: 512 * 1024 ** 2)
    monkeypatch.setattr(qemu_vm_runtime, "get_default_qemu_runtime", lambda: _runtime(tmp_path))
    result = vm_preflight.run_vm_preflight()
    assert result["available"] is False
    assert result["host_ready"] is False
    assert any("memory" in check["name"] and not check["ok"] for check in result["checks"])
    assert result["profiles"]["dynamic_analysis"]["status"] == "not available"


def test_preflight_blocks_without_isolation_attestation_and_opens_when_approved(monkeypatch, tmp_path):
    _fake_linux_host(monkeypatch)
    image, manifest = _manifest(tmp_path, egress=False)
    runtime = _runtime(tmp_path, image=image, manifest=manifest)
    monkeypatch.setattr(qemu_vm_runtime, "get_default_qemu_runtime", lambda: runtime)

    blocked = vm_preflight.run_vm_preflight()
    assert blocked["host_ready"] is True
    assert blocked["runtime_implemented"] is True
    assert blocked["available"] is False
    assert blocked["status"] == "blocked"
    assert "egress" in blocked["profiles"]["dynamic_analysis"]["reason"].lower()
    assert blocked["egress_policy"]["verified"] is False
    assert blocked["profiles"]["high_interaction"]["status"] == "not available"
    assert blocked["snapshot_id"] == "kraken-test-golden"

    # Rebuild a verified manifest in a separate directory to avoid stale cache.
    ready_dir = tmp_path / "ready"
    ready_dir.mkdir()
    image2, manifest2 = _manifest(ready_dir, egress=True)
    runtime2 = _runtime(ready_dir, image=image2, manifest=manifest2)
    monkeypatch.setattr(qemu_vm_runtime, "get_default_qemu_runtime", lambda: runtime2)
    ready = vm_preflight.run_vm_preflight()
    assert ready["host_ready"] is True
    assert ready["runtime_implemented"] is True
    assert ready["available"] is True
    assert ready["status"] == "available"
    assert ready["profiles"]["dynamic_analysis"]["status"] == "available"
    assert ready["profiles"]["dynamic_analysis"]["reason"] is None
    assert ready["egress_policy"]["verified"] is True
    assert ready["profiles"]["high_interaction"]["status"] == "not available"


def test_preflight_does_not_create_missing_data_dir(monkeypatch, tmp_path):
    from app.core.config import settings

    missing = tmp_path / "missing" / "data"
    monkeypatch.setattr(settings, "DATA_DIR", str(missing))
    assert vm_preflight._free_disk_bytes() is not None
    assert not missing.exists()
    assert not missing.parent.exists()


@pytest.mark.asyncio
async def test_vm_preflight_endpoint_auth_and_contract(
    client, viewer_auth_headers, analyst_auth_headers
):
    assert (await client.get("/api/v1/ops/runtime/vm-preflight")).status_code == 401
    res = await client.get("/api/v1/ops/runtime/vm-preflight", headers=viewer_auth_headers)
    assert res.status_code == 200
    body = res.json()
    assert isinstance(body["available"], bool)
    assert isinstance(body["checks"], list)
    assert set(body["profiles"]) == {"high_interaction", "dynamic_analysis"}
    assert "limits" in body
    analyst = await client.get("/api/v1/ops/runtime/vm-preflight", headers=analyst_auth_headers)
    assert analyst.status_code == 200
