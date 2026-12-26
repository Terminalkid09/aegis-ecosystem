"""K3b preflight: VM-backed profiles stay explicitly not available without a host."""
import pytest

from app.services import vm_preflight


def _all_ok_checks():
    return [
        {"name": "hypervisor_kvm", "ok": True, "detail": "fake"},
        {"name": "memory", "ok": True, "detail": "fake"},
        {"name": "disk", "ok": True, "detail": "fake"},
    ]


def test_preflight_on_windows_reports_not_available_without_side_effects(monkeypatch):
    monkeypatch.setattr(vm_preflight.platform, "system", lambda: "Windows")
    monkeypatch.setattr(vm_preflight, "_available_memory_bytes", lambda: 8 * 1024 ** 3)
    monkeypatch.setattr(vm_preflight, "_free_disk_bytes", lambda: 20 * 1024 ** 3)
    result = vm_preflight.run_vm_preflight()
    assert result["available"] is False
    assert result["reasons"]
    assert result["profiles"]["high_interaction"]["status"] == "not available"
    assert result["profiles"]["dynamic_analysis"]["status"] == "not available"
    assert result["profiles"]["high_interaction"]["reason"]
    assert result["limits"]["max_concurrent_vms"] == 1
    assert "not implemented" in result["provisioning"]
    assert any(c["name"] == "hypervisor_vm" and c["ok"] is False for c in result["checks"])


def test_preflight_linux_without_kvm_is_not_available(monkeypatch):
    monkeypatch.setattr(vm_preflight.platform, "system", lambda: "Linux")
    monkeypatch.setattr(vm_preflight, "_kvm_present", lambda: False)
    monkeypatch.setattr(vm_preflight, "_available_memory_bytes", lambda: 8 * 1024 ** 3)
    monkeypatch.setattr(vm_preflight, "_free_disk_bytes", lambda: 20 * 1024 ** 3)
    result = vm_preflight.run_vm_preflight()
    assert result["available"] is False
    assert any("KVM" in reason for reason in result["reasons"])
    assert result["profiles"]["high_interaction"]["status"] == "not available"


def test_preflight_requires_memory_and_disk_even_with_kvm(monkeypatch):
    monkeypatch.setattr(vm_preflight.platform, "system", lambda: "Linux")
    monkeypatch.setattr(vm_preflight, "_kvm_present", lambda: True)
    monkeypatch.setattr(vm_preflight, "_available_memory_bytes", lambda: 512 * 1024 ** 2)
    monkeypatch.setattr(vm_preflight, "_free_disk_bytes", lambda: 20 * 1024 ** 3)
    result = vm_preflight.run_vm_preflight()
    assert result["available"] is False
    assert any("memory" in check["name"] and not check["ok"] for check in result["checks"])
    assert result["profiles"]["dynamic_analysis"]["status"] == "not available"


def test_preflight_linux_with_kvm_and_resources_reports_host_ready_but_profiles_unavailable(monkeypatch):
    monkeypatch.setattr(vm_preflight.platform, "system", lambda: "Linux")
    monkeypatch.setattr(vm_preflight, "_kvm_present", lambda: True)
    monkeypatch.setattr(vm_preflight, "_available_memory_bytes", lambda: 8 * 1024 ** 3)
    monkeypatch.setattr(vm_preflight, "_free_disk_bytes", lambda: 20 * 1024 ** 3)
    result = vm_preflight.run_vm_preflight()
    # Host readiness only: with no VM runtime implemented the profiles must
    # never be advertised as available on a KVM host.
    assert result["available"] is True
    assert result["runtime_implemented"] is False
    assert result["reasons"] == []
    for profile in ("high_interaction", "dynamic_analysis"):
        assert result["profiles"][profile]["status"] == "not available"
        assert "not implemented" in result["profiles"][profile]["reason"]
    assert "not implemented" in result["provisioning"]
    assert "not verified" in result["egress_policy"]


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

