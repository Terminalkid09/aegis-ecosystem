"""Contract tests for the Kraken-native detonation provider.

No real sample is executed and no KVM/guest is started.  The workflow is
exercised with in-process fake runtimes implementing the ``ManagedVMRuntime``
contract; the default bridge is checked for fail-closed behaviour on hosts
without a provisioned VM runtime.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path

import pytest
from sqlalchemy import delete, select

from app.core.config import settings
from app.models.models import AnalysisJob, Outbox
from app.services import file_analysis, native_detonation
from app.services.aegis_ingest import enqueue_detonation_event
from app.services.detonation import DetonationError
from app.services.native_detonation import (
    STATE_BLOCKED,
    STATE_COMPLETED,
    STATE_ERROR,
    STATE_NOT_AVAILABLE,
    STATE_PARTIAL,
    DeceptionRuntimeBridge,
    DetonationProvider,
    ManagedVMRuntime,
    NativeVMDetonationProvider,
    RuntimeUnavailableError,
    normalize_native_evidence,
    orchestrate_detonation,
    run_native_detonation,
)
from tests.unit.static_fixtures import fixture_bytes


class FakeLease:
    async def set(self, *args, **kwargs):
        return True

    async def delete(self, *args, **kwargs):
        return True


class FakeManagedVMRuntime:
    name = "fake-disposable-vm"

    def __init__(self, *, sha: str, tmp_path: Path):
        self.sha = sha
        self.tmp_path = tmp_path
        self.calls: list[tuple] = []
        self.state_index = 0
        self.poll_states: list[str] = ["running", "completed"]
        self.preflight_payload = {
            "status": "available",
            "available": True,
            "runtime_implemented": True,
            "host_ready": True,
            "reason": None,
            "profiles": {"dynamic_analysis": {"status": "available", "reason": None}},
            "limits": {
                "max_concurrent_vms": 1,
                "vm_timeout_seconds": 60,
                "vm_ttl_seconds": 120,
                "cpu": "2 vCPU",
                "ram_mb": 2048,
                "storage_mb": 4096,
            },
            "egress_policy": {"mode": "deny_by_default", "verified": True},
            "provisioning": "runtime-owned disposable snapshot",
        }
        self.stage_payload: dict = {"staged": True, "sha256": sha, "size": 1}
        self.evidence_payload: dict = self._evidence(sha)
        self.cleanup_payload: dict = {"status": "verified", "verified": True, "residuals": []}
        self.cancel_payload: dict = {"state": "cancelled"}
        self.raise_on_poll: Exception | None = None
        self.cancel_event: asyncio.Event | None = None
        self.cancel_after_poll = False

    def _evidence(self, sha: str) -> dict:
        return {
            "sample_sha256": sha,
            "process_tree": [
                {"pid": 100, "ppid": 4, "name": "sample.bin"},
                {"pid": 200, "ppid": 100, "name": "cmd.exe"},
            ],
            "dns_history": [{"query": "native.example", "answer": "203.0.113.20"}],
            "iocs": {
                "ips": ["203.0.113.20"],
                "domains": ["native.example"],
                "urls": ["http://native.example/gate.php"],
            },
            "mitre": [{"technique": "T1055", "name": "Process Injection"}],
            "behavior": [{"action": "process_created", "process": "cmd.exe"}],
            "verdict": "suspicious",
            "score": 64,
            "runtime_observations": {
                "qemu_network": "none",
                "guest_network_devices": ["lo"],
                "egress_probes": [
                    {"target": "203.0.113.10", "port": 443, "protocol": "tcp", "blocked": True},
                ],
                "executed_in_web_process": False,
            },
        }

    async def preflight(self):
        self.calls.append(("preflight",))
        return dict(self.preflight_payload)

    async def create_session(self, request):
        self.calls.append(("create_session", request.job_id, request.sample_sha256, request.profile))
        return {"session_id": "native-session-1", "state": "queued"}

    async def stage_sample(self, session_id, sample_path, sha256):
        self.calls.append(("stage_sample", session_id, sample_path, sha256))
        payload = dict(self.stage_payload)
        if "size" in payload and payload["size"] == 1:
            payload["size"] = Path(sample_path).stat().st_size
        return payload

    async def start(self, session_id):
        self.calls.append(("start", session_id))
        return {"state": "running"}

    async def poll(self, session_id):
        self.calls.append(("poll", session_id))
        if self.raise_on_poll is not None:
            raise self.raise_on_poll
        index = min(self.state_index, len(self.poll_states) - 1)
        state = self.poll_states[index]
        self.state_index += 1
        if self.cancel_event is not None and self.cancel_after_poll and index == 0:
            self.cancel_event.set()
        return {"state": state}

    async def collect_evidence(self, session_id):
        self.calls.append(("collect_evidence", session_id))
        return dict(self.evidence_payload)

    async def cancel(self, session_id, reason):
        self.calls.append(("cancel", session_id, reason))
        return dict(self.cancel_payload)

    async def cleanup(self, session_id):
        self.calls.append(("cleanup", session_id))
        return dict(self.cleanup_payload)


def _sample(tmp_path: Path, raw: bytes | None = None, name: str = "sample.bin") -> tuple[str, str, str]:
    data = raw if raw is not None else b"native synthetic sample"
    path = tmp_path / name
    path.write_bytes(data)
    return str(path), name, hashlib.sha256(data).hexdigest()


@pytest.mark.asyncio
async def test_native_completed_evidence_requires_verified_isolation(tmp_path):
    path, filename, sha = _sample(tmp_path)

    missing_isolation = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    missing_isolation.evidence_payload.pop("runtime_observations")
    result = await run_native_detonation(path, filename, sha, runtime=missing_isolation)
    assert result["status"] == STATE_ERROR
    assert "isolation is not verified" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert "process_tree" not in result
    assert result["cleanup"]["verified"] is True
    assert missing_isolation.calls[-1][0] == "cleanup"

    web_process = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    web_process.evidence_payload["runtime_observations"]["executed_in_web_process"] = True
    result = await run_native_detonation(path, filename, sha, runtime=web_process)
    assert result["status"] == STATE_ERROR
    assert "web process" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert result["cleanup"]["verified"] is True


@pytest.mark.asyncio
async def test_default_runtime_bridge_is_fail_closed_without_vm(tmp_path):
    path, filename, sha = _sample(
        tmp_path,
        (
            "import pathlib\n"
            f"pathlib.Path({str(tmp_path / 'executed.marker')!r}).write_text('x')\n"
        ).encode(),
    )
    result = await run_native_detonation(path, filename, sha, timeout_s=1.0, poll_interval_s=0.01)

    assert not (tmp_path / "executed.marker").exists()
    assert result["status"] == STATE_NOT_AVAILABLE
    assert result["adapter_status"] == STATE_NOT_AVAILABLE
    assert result["provider"] == "kraken-native"
    assert result["run_id"] is None
    assert "verdict" not in result and "score" not in result
    assert result["executed_in_web_process"] is False
    assert result["adapter"]["executes_sample_in_web_process"] is False
    assert result["adapter"]["name"] == "kraken-native-provider"
    assert "not available" in result["reason"].lower()
    assert result["cleanup"]["verified"] is False
    assert result["cleanup"]["status"] == "not_started"
    assert result["artifacts"] == []
    stages = [(event["stage"], event["status"]) for event in result["lifecycle"]]
    assert ("preflight", STATE_NOT_AVAILABLE) in stages
    assert result["preflight"]["runtime_implemented"] is False


@pytest.mark.asyncio
async def test_provider_protocols_and_unavailable_bridge_methods(tmp_path):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    provider = NativeVMDetonationProvider(runtime=fake)
    bridge = DeceptionRuntimeBridge()

    assert isinstance(provider, DetonationProvider)
    assert isinstance(fake, ManagedVMRuntime)
    assert isinstance(bridge, ManagedVMRuntime)
    for method in ("preflight", "submit", "poll", "cancel", "collect_evidence", "cleanup"):
        assert callable(getattr(provider, method))
    for method in ("preflight", "create_session", "stage_sample", "start", "poll", "collect_evidence", "cancel", "cleanup"):
        assert callable(getattr(bridge, method))
        assert callable(getattr(fake, method))
    with pytest.raises(RuntimeUnavailableError):
        await bridge.create_session(
            native_detonation.RuntimeSessionRequest(
                job_id="job", sample_sha256=sha, filename=filename, timeout_s=10.0
            )
        )


@pytest.mark.asyncio
async def test_native_completed_cycle_merges_evidence_and_verifies_cleanup(tmp_path):
    marker = tmp_path / "executed.marker"
    script = (
        "import pathlib\n"
        f"pathlib.Path({str(marker)!r}).write_text('executed', encoding='utf-8')\n"
    ).encode("utf-8")
    path, filename, sha = _sample(tmp_path, script)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    fake.poll_states = ["queued", "running", "completed"]

    result = await run_native_detonation(
        path, filename, sha, job_id="analysis-native-1", runtime=fake,
        timeout_s=2.0, poll_interval_s=0.01,
    )

    assert not marker.exists(), "the provider must never execute the sample"
    assert result["status"] == STATE_COMPLETED
    assert result["adapter_status"] == STATE_COMPLETED
    assert result["provider"] == "kraken-native"
    assert result["run_id"] == "native-session-1"
    assert result["sample_sha256"] == sha
    assert result["provenance"] == "detonation:native:native-session-1"
    assert result["verdict"] == "suspicious" and result["score"] == 64
    assert result["isolation"]["deny_by_default"] is True
    assert result["runtime_observations"]["qemu_network"] == "none"
    assert result["process_tree"][0]["name"] == "sample.bin"
    assert result["dns_history"][0]["query"] == "native.example"
    assert "203.0.113.20" in result["iocs"]["ips"]
    assert "native.example" in result["iocs"]["domains"]
    assert result["observations"]["verdict"] == "suspicious"
    assert result["cleanup"] == {
        "status": "verified", "verified": True, "residuals": [], "reason": None,
    }
    assert result["executed_in_web_process"] is False
    assert result["adapter"]["executes_sample_in_web_process"] is False
    assert result["adapter"]["mode"] == "managed_vm_runtime"
    assert result["preflight"]["status"] == "available"
    artifact_kinds = {item["kind"] for item in result["artifacts"]}
    assert {"native_session", "native_sample_stage", "native_evidence", "native_cleanup"} <= artifact_kinds
    assert all(item.get("executed_in_web_process") is False for item in result["artifacts"])
    stages = [(event["stage"], event["status"]) for event in result["lifecycle"]]
    assert ("validate", "ok") in stages
    assert ("preflight", "ok") in stages
    assert ("stage", "ok") in stages
    assert ("submit", "ok") in stages
    assert ("evidence", "ok") in stages
    assert ("cleanup", "ok") in stages
    assert ("complete", "ok") in stages
    assert [call[0] for call in fake.calls] == [
        "preflight", "create_session", "stage_sample", "start",
        "poll", "poll", "poll", "collect_evidence", "cleanup",
    ]
    assert fake.calls[1] == ("create_session", "analysis-native-1", sha, "dynamic_analysis")
    assert fake.calls[2][:2] == ("stage_sample", "native-session-1")


@pytest.mark.asyncio
async def test_native_preflight_blocked_by_unverified_egress(tmp_path):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    fake.preflight_payload["egress_policy"] = {"mode": "deny_by_default", "verified": False}

    result = await run_native_detonation(path, filename, sha, runtime=fake)

    assert result["status"] == STATE_BLOCKED
    assert "egress" in result["reason"].lower()
    assert "verdict" not in result and "score" not in result
    assert [call[0] for call in fake.calls] == ["preflight"]


@pytest.mark.asyncio
async def test_native_preflight_not_available_and_blocked_states(tmp_path):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    fake.preflight_payload = {
        "status": STATE_NOT_AVAILABLE,
        "available": False,
        "runtime_implemented": False,
        "host_ready": False,
        "reason": "runtime not implemented on this host",
    }
    result = await run_native_detonation(path, filename, sha, runtime=fake)
    assert result["status"] == STATE_NOT_AVAILABLE
    assert "not implemented" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert [call[0] for call in fake.calls] == ["preflight"]

    blocked = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    blocked.preflight_payload = {
        "status": STATE_BLOCKED,
        "available": False,
        "runtime_implemented": True,
        "host_ready": True,
        "reason": "VM isolation gate is blocked",
    }
    result = await run_native_detonation(path, filename, sha, runtime=blocked)
    assert result["status"] == STATE_BLOCKED
    assert result["reason"] == "VM isolation gate is blocked"
    assert "verdict" not in result and "score" not in result
    assert [call[0] for call in blocked.calls] == ["preflight"]


@pytest.mark.asyncio
async def test_native_preflight_runtime_exception_is_error_without_submit(tmp_path):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)

    async def broken():
        raise RuntimeError("preflight exploded")

    fake.preflight = broken  # type: ignore[method-assign]
    result = await run_native_detonation(path, filename, sha, runtime=fake)
    assert result["status"] == STATE_ERROR
    assert "preflight failed" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert result["cleanup"]["verified"] is False


@pytest.mark.asyncio
async def test_native_timeout_cancels_and_cleans_up_without_verdict(tmp_path):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    fake.poll_states = ["running"]

    result = await run_native_detonation(
        path, filename, sha, runtime=fake, timeout_s=0.05, poll_interval_s=0.01,
    )

    assert result["status"] == STATE_PARTIAL
    assert result["partial"] is True and result["timeout"] is True
    assert result["last_state"] == "running"
    assert "timed out" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert any(call[0] == "cancel" for call in fake.calls)
    assert fake.calls[-1][0] == "cleanup"
    assert result["cleanup"]["verified"] is True


@pytest.mark.asyncio
async def test_native_non_finite_timeout_falls_back_to_configured_deadline(tmp_path, monkeypatch):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    fake.poll_states = ["running"]
    monkeypatch.setattr(settings, "DETONATION_TIMEOUT_S", 0.05)
    monkeypatch.setattr(settings, "DETONATION_POLL_INTERVAL_S", float("nan"))

    result = await run_native_detonation(
        path, filename, sha, runtime=fake, timeout_s=float("nan"), poll_interval_s=float("inf"),
    )

    assert result["status"] == STATE_PARTIAL
    assert result["timeout"] is True
    assert "timed out after 0.05s" in result["reason"]
    assert result["cleanup"]["verified"] is True


@pytest.mark.asyncio
async def test_native_cancel_before_submit_does_not_call_runtime(tmp_path):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    cancel_event = asyncio.Event()
    cancel_event.set()

    result = await run_native_detonation(
        path, filename, sha, runtime=fake, cancel_event=cancel_event,
        timeout_s=1.0, poll_interval_s=0.01,
    )

    assert result["status"] == STATE_PARTIAL
    assert result["cancel_requested"] is True
    assert "cancelled before submission" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert [call[0] for call in fake.calls] == ["preflight"]
    assert result["cleanup"]["status"] == "not_started"


@pytest.mark.asyncio
async def test_native_cancel_mid_run_calls_cancel_and_cleanup(tmp_path):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    fake.poll_states = ["running", "completed"]
    cancel_event = asyncio.Event()
    fake.cancel_event = cancel_event
    fake.cancel_after_poll = True

    result = await run_native_detonation(
        path, filename, sha, runtime=fake, cancel_event=cancel_event,
        timeout_s=2.0, poll_interval_s=0.01,
    )

    assert result["status"] == STATE_PARTIAL
    assert result["cancel_requested"] is True
    assert "cancelled" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert any(call[0] == "cancel" for call in fake.calls)
    assert result["cleanup"]["verified"] is True


@pytest.mark.asyncio
async def test_native_evidence_mismatch_missing_sha_and_cleanup_failure(tmp_path):
    path, filename, sha = _sample(tmp_path)

    mismatch = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    mismatch.evidence_payload["sample_sha256"] = "b" * 64
    result = await run_native_detonation(path, filename, sha, runtime=mismatch)
    assert result["status"] == STATE_ERROR
    assert "does not match" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert result["cleanup"]["verified"] is True
    assert mismatch.calls[-1][0] == "cleanup"

    missing = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    missing.evidence_payload.pop("sample_sha256")
    result = await run_native_detonation(path, filename, sha, runtime=missing)
    assert result["status"] == STATE_PARTIAL
    assert "no sample SHA-256" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert "process_tree" not in result
    assert missing.calls[-1][0] == "cleanup"

    dirty = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    dirty.cleanup_payload = {
        "status": "error",
        "verified": False,
        "residuals": ["snapshot-leftover"],
        "reason": "guest destroy failed",
    }
    result = await run_native_detonation(path, filename, sha, runtime=dirty)
    assert result["status"] == STATE_PARTIAL
    assert "cleanup was not verified" in result["reason"]
    assert result["cleanup"]["verified"] is False
    assert result["cleanup"]["residuals"] == ["snapshot-leftover"]
    assert "verdict" not in result and "score" not in result
    assert [call[0] for call in dirty.calls].count("cleanup") == 1


@pytest.mark.asyncio
async def test_native_runtime_exception_cleans_up_and_never_returns_clean(tmp_path):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    fake.raise_on_poll = RuntimeError("runtime lost guest")

    result = await run_native_detonation(path, filename, sha, runtime=fake)

    assert result["status"] == STATE_ERROR
    assert "poll failed" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert fake.calls[-1][0] == "cleanup"
    assert result["cleanup"]["verified"] is True


@pytest.mark.asyncio
async def test_native_stage_mismatch_and_invalid_inputs(tmp_path):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    fake.stage_payload = {"staged": True, "sha256": "c" * 64, "size": 1}

    result = await run_native_detonation(path, filename, sha, runtime=fake)
    assert result["status"] == STATE_ERROR
    assert "isolated sample staging" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert any(call[0] == "cleanup" for call in fake.calls)

    calls = len(fake.calls)
    bad_sha = await run_native_detonation(path, filename, "not-a-sha", runtime=fake)
    assert bad_sha["status"] == STATE_ERROR
    assert "invalid or missing sample SHA-256" in bad_sha["reason"]
    assert len(fake.calls) == calls
    missing = await run_native_detonation(str(tmp_path / "missing.bin"), filename, sha, runtime=fake)
    assert missing["status"] == STATE_ERROR
    assert "could not read sample" in missing["reason"]
    assert [call[0] for call in fake.calls[calls:]] == ["preflight"]


def test_validate_secrets_accepts_native_without_external_urls(monkeypatch):
    monkeypatch.setattr(settings, "DEBUG", False)
    monkeypatch.setattr(settings, "SECRET_KEY", "s" * 40)
    monkeypatch.setattr(settings, "INTERNAL_API_KEY", "i" * 40)
    monkeypatch.setattr(settings, "OBJECT_STORE_BACKEND", "local")
    monkeypatch.setattr(settings, "AEGIS_INGEST_ENABLED", False)
    monkeypatch.setattr(settings, "KRAKEN_SSO_ENABLED", False)
    monkeypatch.setattr(settings, "DETONATION_ENABLED", True)
    monkeypatch.setattr(settings, "DETONATION_PROVIDER", "native")
    monkeypatch.setattr(settings, "CAPE_URL", "")
    monkeypatch.setattr(settings, "DETONATION_URL", "")
    settings.validate_secrets()
    assert settings.detonation_provider() == "native"


def test_normalize_native_evidence_bounds_and_refuses_clean_verdicts():
    sha = "a" * 64
    payload = {
        "sample_sha256": sha,
        "verdict": "clean",
        "process_tree": [{"pid": 1, "name": "p"} for _ in range(250)],
        "behavior": [{"action": "x", "blob": "y" * 5000}, {"action": "ok"}],
        "iocs": {"ips": ["203.0.113.1"], "domains": ["x.example"], "unknown": ["drop"]},
        "mitre": [{"technique": "T1055"}],
    }
    normalized = normalize_native_evidence(payload, sha, session_id="42")

    assert normalized["status"] == "completed"
    assert normalized["verdict"] == "unknown"
    assert "not accepted" in normalized["verdict_reason"]
    assert normalized["score"] is None
    assert normalized["provenance"] == "detonation:native:42"
    assert len(normalized["process_tree"]) == 200
    assert normalized["behavior"] == [{"action": "ok"}]
    assert normalized["iocs"] == {
        "ips": ["203.0.113.1"],
        "domains": ["x.example"],
        "urls": [],
        "sha256": [],
        "emails": [],
    }
    assert normalized["observations"]["verdict"] == "unknown"
    assert "not proof of safety" in normalized["limitations"][0]
    assert normalized["runtime_observations"]["qemu_network"] == ""
    assert normalized["isolation"]["deny_by_default"] is False
    with pytest.raises(DetonationError, match="not completed"):
        normalize_native_evidence({"sample_sha256": sha, "status": "partial"}, sha)
    bounded = normalize_native_evidence(
        {
            "sample_sha256": sha,
            "status": "completed",
            "runtime_observations": {
                "qemu_network": "none",
                "guest_network_devices": ["lo"],
                "egress_probes": [
                    {"target": "1.1.1.1", "port": 80, "protocol": "tcp", "blocked": True},
                    {"target": "8.8.8.8", "port": 443, "protocol": "tcp", "blocked": True},
                ],
                "executed_in_web_process": False,
                "extra": "dropped",
            },
        },
        sha,
    )
    assert bounded["isolation"]["deny_by_default"] is True
    assert bounded["runtime_observations"]["executed_in_web_process"] is False
    assert "extra" not in bounded["runtime_observations"]
    with pytest.raises(DetonationError, match="web process"):
        normalize_native_evidence(
            {
                "sample_sha256": sha,
                "status": "completed",
                "runtime_observations": {
                    "qemu_network": "none",
                    "guest_network_devices": ["lo"],
                    "egress_probes": [{"blocked": True}],
                    "executed_in_web_process": True,
                },
            },
            sha,
        )
    with pytest.raises(DetonationError):
        normalize_native_evidence(
            {"sample_sha256": sha, "status": "completed", "runtime_observations": {"egress_probes": [{"blocked": False}]}},
            sha,
        )
    for raw_verdict in ("safe", "benign", "no_threat", "CLEAN"):
        assert normalize_native_evidence(
            {"sample_sha256": sha, "verdict": raw_verdict}, sha
        )["verdict"] == "unknown"
    assert normalize_native_evidence(
        {"sample_sha256": sha, "verdict": "malicious", "score": 150}, sha
    )["score"] == 100
    with pytest.raises(DetonationError):
        normalize_native_evidence({"sample_sha256": "b" * 64}, sha)
    with pytest.raises(DetonationError):
        normalize_native_evidence({}, sha)


def test_normalize_native_evidence_ignores_non_finite_scores():
    sha = "a" * 64
    runtime_observations = {
        "qemu_network": "none",
        "guest_network_devices": ["lo"],
        "egress_probes": [{"blocked": True}],
        "executed_in_web_process": False,
    }
    for bad_score in (float("nan"), float("inf"), float("-inf")):
        normalized = normalize_native_evidence(
            {
                "sample_sha256": sha,
                "verdict": "unknown",
                "score": bad_score,
                "runtime_observations": runtime_observations,
            },
            sha,
        )
        assert normalized["score"] is None
        assert normalized["assessment"]["score_available"] is False
        assert normalized["assessment"]["score"] is None
        json.dumps(normalized, allow_nan=False)


@pytest.mark.asyncio
async def test_native_partial_evidence_returns_partial_and_cleans_up(tmp_path):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    fake.evidence_payload = {
        "status": "partial",
        "sample_sha256": sha,
        "session_id": "native-session-1",
        "reason": "guest did not confirm sample execution",
    }
    result = await run_native_detonation(path, filename, sha, runtime=fake)
    assert result["status"] == STATE_PARTIAL
    assert result["partial"] is True
    assert "did not confirm" in result["reason"]
    assert "verdict" not in result and "score" not in result
    assert result["cleanup"]["verified"] is True
    assert fake.calls[-1][0] == "cleanup"


@pytest.mark.asyncio
async def test_native_provider_methods_called_by_orchestrator(tmp_path):
    path, filename, sha = _sample(tmp_path)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    provider = NativeVMDetonationProvider(runtime=fake)
    request = native_detonation.DetonationRequest(
        job_id="analysis-direct", path=path, filename=filename, sha256=sha,
        timeout_s=1.0, poll_interval_s=0.01,
    )
    result = await orchestrate_detonation(provider, request)
    assert result["status"] == STATE_COMPLETED
    assert any(call[0] == "collect_evidence" for call in fake.calls)
    assert any(call[0] == "cleanup" for call in fake.calls)


@pytest.mark.asyncio
async def test_worker_native_unavailable_keeps_static_report_without_clean_fallback(
    tmp_path, monkeypatch, test_session_factory
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "DETONATION_ENABLED", True)
    monkeypatch.setattr(settings, "DETONATION_PROVIDER", "native")
    monkeypatch.setattr(settings, "AEGIS_INGEST_ENABLED", False)
    raw = fixture_bytes("benign_cpp_calculator")
    sha = hashlib.sha256(raw).hexdigest()
    sample = tmp_path / "calculator.cpp"
    sample.write_bytes(raw)
    job_id = "native-unavailable-job"
    async with test_session_factory() as db:
        await db.execute(delete(AnalysisJob).where(AnalysisJob.job_id == job_id))
        db.add(AnalysisJob(
            job_id=job_id, sha256=sha, filename="calculator.cpp", size=len(raw),
            storage_path=str(sample), status="queued",
            report={"requested_engines": ["kraken", "detonation"]},
        ))
        await db.commit()

    assert await file_analysis.run_analysis_job(job_id, test_session_factory, FakeLease()) is True
    async with test_session_factory() as db:
        row = (await db.execute(
            select(AnalysisJob).where(AnalysisJob.job_id == job_id)
        )).scalars().first()
        assert row.status == "completed"
        report = row.report
        assert report["analysis_status"] == "complete"
        assert report["static_triage"]["verdict"] == "no_indicators_in_declared_checks"
        assert report["verdict"] not in ("clean", "safe", "benign")
        assert report["executed_in_web_process"] is False
        detonation = report["detonation"]
        assert detonation["status"] == STATE_NOT_AVAILABLE
        assert detonation["adapter_status"] == STATE_NOT_AVAILABLE
        assert detonation["provider"] == "kraken-native"
        assert "verdict" not in detonation and "score" not in detonation
        assert "not available" in detonation["reason"].lower()
        assert report["provenance"].startswith("static-only")
        assert report["limitations"][0].startswith("static-only: detonation not_available")
        assert report["process_tree"] == [] and report["dns_history"] == []
        summary = report["aegis_summary"]
        assert summary["provenance"]["detonation"]["status"] == STATE_NOT_AVAILABLE
        assert summary["sandbox_awareness"]["status"] == "not_assessed"
        assert summary["sandbox_awareness"]["no_activity_is_not_safe"] is True
        await db.delete(row)
        await db.commit()


@pytest.mark.asyncio
async def test_worker_native_completed_merges_report_and_outbox_sensor(
    tmp_path, monkeypatch, test_session_factory
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "DETONATION_ENABLED", True)
    monkeypatch.setattr(settings, "DETONATION_PROVIDER", "native")
    monkeypatch.setattr(settings, "AEGIS_INGEST_ENABLED", True)
    raw = fixture_bytes("benign_pe")
    sha = hashlib.sha256(raw).hexdigest()
    sample = tmp_path / "sample.exe"
    sample.write_bytes(raw)
    fake = FakeManagedVMRuntime(sha=sha, tmp_path=tmp_path)
    fake.evidence_payload["verdict"] = "malicious"
    fake.evidence_payload["score"] = 83
    monkeypatch.setattr(native_detonation, "get_default_runtime", lambda: fake)
    job_id = "native-completed-job"
    async with test_session_factory() as db:
        await db.execute(delete(AnalysisJob).where(AnalysisJob.job_id == job_id))
        db.add(AnalysisJob(
            job_id=job_id, sha256=sha, filename="sample.exe", size=len(raw),
            storage_path=str(sample), status="queued",
            report={"requested_engines": ["kraken", "detonation"]},
        ))
        await db.commit()

    assert await file_analysis.run_analysis_job(job_id, test_session_factory, FakeLease()) is True
    async with test_session_factory() as db:
        row = (await db.execute(
            select(AnalysisJob).where(AnalysisJob.job_id == job_id)
        )).scalars().first()
        assert row.status == "completed"
        report = row.report
        detonation = report["detonation"]
        assert detonation["status"] == STATE_COMPLETED
        assert detonation["provider"] == "kraken-native"
        assert detonation["verdict"] == "malicious"
        assert detonation["cleanup"]["verified"] is True
        assert detonation["observations"]["process_tree"][0]["name"] == "sample.bin"
        assert report["static_triage"]["status"] == "complete"
        assert report["process_tree"][0]["name"] == "sample.bin"
        assert "native.example" in report["iocs"]["domains"]
        assert report["provenance"] == "static+detonation:native:native-session-1"
        assert "not proof of safety" in report["limitations"][0]
        summary = report["aegis_summary"]
        assert summary["provenance"]["detonation"]["status"] == STATE_COMPLETED
        assert summary["sandbox_awareness"]["status"] == "inconclusive"
        outbox = (await db.execute(
            select(Outbox).where(Outbox.event_id == f"kraken:detonation:{job_id}")
        )).scalars().first()
        assert outbox is not None
        wire = outbox.payload["events"][0]
        assert wire["raw"]["sensor"] == "kraken-dynamic"
        assert wire["action"] == "detonation_completed"
        assert wire["raw"]["detonation"]["provider"] == "kraken-native"
        await db.delete(outbox)
        await db.delete(row)
        await db.commit()


@pytest.mark.asyncio
async def test_native_capabilities_and_upload_do_not_require_cape(
    client, admin_auth_headers, monkeypatch
):
    from app.services import vm_preflight

    unavailable_vm = {
        "platform": "windows",
        "available": False,
        "runtime_implemented": False,
        "reasons": ["no provisioned KVM/VM host (Windows host is not a supported VM runtime)"],
        "profiles": {
            "dynamic_analysis": {
                "status": "not available",
                "reason": "VM runtime and provisioning are not implemented",
            },
            "high_interaction": {
                "status": "not available",
                "reason": "VM runtime and provisioning are not implemented",
            },
        },
        "limits": {},
        "provisioning": "not implemented",
        "egress_policy": "not verified",
    }
    monkeypatch.setattr(vm_preflight, "run_vm_preflight", lambda: unavailable_vm)
    monkeypatch.setattr(settings, "DETONATION_ENABLED", True)
    monkeypatch.setattr(settings, "DETONATION_PROVIDER", "native")
    monkeypatch.setattr(settings, "CAPE_URL", "")
    monkeypatch.setattr(settings, "DETONATION_URL", "")

    assert settings.detonation_provider() == "native"
    assert settings.detonation_label() == "Kraken dynamic (native)"
    assert settings.detonation_configured() is False
    caps = await client.get("/api/v1/ops/analysis-capabilities", headers=admin_auth_headers)
    assert caps.status_code == 200, caps.text
    body = caps.json()
    engine = {row["id"]: row for row in body["engines"]}["detonation"]
    assert engine["available"] is False
    assert engine["managed_vm_status"] == "not available"
    assert "Kraken native dynamic analysis is not available" in engine["reason"]
    assert "No fallback to an in-process simulation or static mode is used" in engine["reason"]
    assert "CAPE_URL" not in engine["reason"]
    assert body["default"] == ["kraken"]
    assert set(body["managed_vm_profiles"]) == {
        "runtime_implemented", "host_ready", "reasons", "profiles",
        "provisioning", "egress_policy", "snapshot_id", "fallback",
    }

    rejected = await client.post(
        "/api/v1/ops/analysis-jobs",
        files={"file": ("a.txt", b"not executed", "text/plain")},
        data={"engines": "kraken,detonation"},
        headers=admin_auth_headers,
    )
    assert rejected.status_code == 400, rejected.text
    assert "not available" in rejected.json()["detail"]
    assert "CAPE" not in rejected.json()["detail"]

    available_vm = dict(unavailable_vm)
    available_vm.update({
        "available": True,
        "runtime_implemented": True,
        "profiles": {"dynamic_analysis": {"status": "available", "reason": None}},
        "egress_policy": {"mode": "deny_by_default", "verified": True},
    })
    monkeypatch.setattr(vm_preflight, "run_vm_preflight", lambda: available_vm)
    assert settings.detonation_configured() is True
    caps = await client.get("/api/v1/ops/analysis-capabilities", headers=admin_auth_headers)
    assert caps.status_code == 200, caps.text
    engine = {row["id"]: row for row in caps.json()["engines"]}["detonation"]
    assert engine["available"] is True and engine["reason"] is None
    assert caps.json()["default"] == ["kraken", "detonation"]


def test_enqueue_native_detonation_event_uses_kraken_dynamic_sensor():
    from types import SimpleNamespace

    class DummySession:
        def add(self, entry):
            self.entry = entry

    session = DummySession()
    job = SimpleNamespace(job_id="native-outbox-job", filename="x.bin", sha256="a" * 64, finished_at=None)
    report = {
        "sha256": "a" * 64,
        "provenance": "static+detonation:native:native-session-1",
        "detonation": {
            "status": "completed",
            "verdict": "suspicious",
            "score": 60,
            "provider": "kraken-native",
            "provenance": "detonation:native:native-session-1",
        },
        "mitre": [],
        "behavior": [],
        "iocs": {},
    }
    old = settings.AEGIS_INGEST_ENABLED
    settings.AEGIS_INGEST_ENABLED = True
    try:
        entry = enqueue_detonation_event(session, job, report)
    finally:
        settings.AEGIS_INGEST_ENABLED = old
    assert entry is not None
    payload = json.loads(json.dumps(entry.payload))
    event = payload["events"][0]
    assert event["raw"]["sensor"] == "kraken-dynamic"
    assert event["raw"]["detonation"]["provider"] == "kraken-native"
