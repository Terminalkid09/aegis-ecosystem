"""Synthetic dev-workstation fixtures, anomaly baseline robustness and dev profile.

The fixtures are lab-only (production_claim=false): they protect regressions
on code and explainable outputs, they are not production precision/recall.
"""
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.api.schemas.common import EventSchema
from app.services.anomaly_engine import AnomalyEngine
from app.services.detection_profile import (
    adjust_severity,
    effective_profile_state,
    normalize_capability_profile,
    normalize_requested_profile,
    profile_from_agent,
    profile_from_metadata,
)
from app.services.detection_quality import flow_detection_skip_reason, ueba_flow_skip_reason
from app.services.execution_trust import should_skip_dev_host_activity
from app.rules.rule_definitions import (
    rule_encoded_command,
    rule_lolbin_usage,
    rule_script_interpreter_abuse,
)


FIXTURE = Path(__file__).parent / "fixtures" / "dev_workload_cases.json"


def _fixture():
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert payload["lab_only"] is True
    assert payload["production_claim"] is False
    return payload


def test_synthetic_dev_workload_process_fixture():
    payload = _fixture()
    for case in payload["process_cases"]:
        event = EventSchema.model_validate(case["event"])
        expect = case["expect"]
        assert should_skip_dev_host_activity("AEGIS-S009", event) is expect["context_gate_suppressed"], case["name"]
        assert rule_script_interpreter_abuse(event).triggered is expect["script_interpreter_triggered"], case["name"]
        assert rule_encoded_command(event).triggered is expect["encoded_triggered"], case["name"]
        assert rule_lolbin_usage(event).triggered is expect["lolbin_triggered"], case["name"]


def test_synthetic_dev_workload_metric_fixture():
    payload = _fixture()
    for case in payload["metric_cases"]:
        history = case["history"]
        engine = AnomalyEngine(
            min_samples=len(history) if case["expect"].get("status") != "insufficient" else 20,
            threshold=2.0,
            absolute_thresholds={"cpu": 85.0, "ram": 90.0},
        )
        anomaly, status = engine._evaluate(
            history, case["metric"], case["value"], persistence=case["persistence"],
        )
        expect = case["expect"]
        if not expect["alert"]:
            assert anomaly is None, case["name"]
            if expect.get("status"):
                assert status == expect["status"], case["name"]
        else:
            assert anomaly is not None, case["name"]
            assert anomaly["severity"] == expect["severity"], case["name"]
            # Single spike is never HIGH/CRITICAL; persistence + absolute
            # threshold + high z are all required for HIGH.
            if case["persistence"] == 1:
                assert anomaly["severity"] == "MEDIUM"


def test_synthetic_dev_workload_flow_fixture():
    payload = _fixture()
    for case in payload["flow_cases"]:
        data = case["event"]
        assert flow_detection_skip_reason(data) == case["expect"]["flow_detection_skip_reason"], case["name"]
        assert ueba_flow_skip_reason(data) == case["expect"]["ueba_flow_skip_reason"], case["name"]


def test_anomaly_insufficient_and_no_dispersion_are_not_normality():
    engine = AnomalyEngine(min_samples=5)
    assert engine.diagnose([50.0, 51.0, 49.0], "cpu_usage", 50.0) == "insufficient"
    assert engine.diagnose([50.0] * 5, "cpu_usage", 99.0) == "no_dispersion"
    assert engine._detect([50.0] * 5, "cpu_usage", 99.0) is None


def test_anomaly_robust_statistics_ignore_contaminated_mean_baseline():
    engine = AnomalyEngine(min_samples=20, threshold=2.0)
    history = [49.0, 51.0] * 10 + [1000.0]
    anomaly, status = engine._evaluate(history, "cpu_usage", 65.0)
    assert status == "anomaly" and anomaly is not None
    assert anomaly["baseline"]["median"] == 51.0
    assert anomaly["baseline"]["scale_source"] == "mad"
    assert anomaly["z_score"] > 2.0
    # The legacy mean/std would be dragged by the contaminated sample.
    assert anomaly["baseline"]["mean"] > 90.0
    assert anomaly["baseline"]["scale"] < 5.0


def test_anomaly_baseline_aging_gap_stale_and_out_of_order():
    engine = AnomalyEngine(min_samples=2, max_age_s=3600.0, max_gap_s=900.0)
    entries = [(100.0, 50.0), (110.0, 51.0)]
    # Out-of-order sample older than the latest stored sample.
    prepared, status = engine._prepare_entries(entries, 105.0)
    assert prepared == [] and status == "out_of_order"
    # Long silence is missing data, not a zero-traffic regime.
    prepared, status = engine._prepare_entries(entries, 110.0 + 901.0)
    assert prepared == [] and status == "stale_gap"
    # Old entries outside max_age are discarded.
    old = [(0.0, 50.0), (4000.0, 51.0)]
    prepared, status = engine._prepare_entries(old, 4100.0)
    assert status == "ok" and [v for _t, v in prepared] == [51.0]
    # An internal gap keeps only the most recent regime.
    gapped = [(0.0, 95.0), (10.0, 50.0), (2050.0, 51.0)]
    prepared, status = engine._prepare_entries(gapped, 2060.0)
    assert status == "ok" and [v for _t, v in prepared] == [51.0]


def test_anomaly_context_keys_separate_host_role_source_process():
    engine = AnomalyEngine()
    base = engine._history_key("host-1", "cpu_usage")
    assert base == "anomaly:host-1:cpu_usage"
    assert engine._history_key("host-1", "cpu_usage", {}) == base
    role = engine._history_key("host-1", "cpu_usage", {"role": "developer"})
    source = engine._history_key("host-1", "cpu_usage", {"source": "telemetry_report"})
    proc = engine._history_key("host-1", "cpu_usage", {"process": "build.exe"})
    assert len({base, role, source, proc}) == 4
    assert "developer" not in role and "build.exe" not in proc


class _FakeRedis:
    """Small Redis surface for baseline contamination and persistence tests."""

    def __init__(self):
        self.zsets = {}
        self.kv = {}

    async def zrange(self, key, start, end, withscores=False):
        items = list(self.zsets.get(key, []))
        if withscores:
            return [(member, score) for member, score in items]
        return [member for member, _score in items]

    async def zadd(self, key, mapping):
        bucket = self.zsets.setdefault(key, [])
        for member, score in mapping.items():
            bucket.append((member, score))
        bucket.sort(key=lambda item: (item[1], item[0]))
        return len(mapping)

    async def zremrangebyrank(self, key, start, end):
        bucket = self.zsets.get(key, [])
        n = len(bucket)
        s = start if start >= 0 else n + start
        e = end if end >= 0 else n + end
        s = max(0, s)
        if s > e or s >= n:
            return 0
        del bucket[s:min(e, n - 1) + 1]
        return 1

    async def delete(self, key):
        self.zsets.pop(key, None)
        self.kv.pop(key, None)
        return 1

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, ex=None):
        self.kv[key] = value
        return True

    def pipeline(self, transaction=False):
        return _FakePipeline(self)


class _FakePipeline:
    def __init__(self, owner):
        self.owner = owner
        self.ops = []

    def zrange(self, key, start, end):
        self.ops.append(("zrange", key))
        return self

    def zadd(self, key, mapping):
        self.ops.append(("zadd", key, mapping))
        return self

    def zremrangebyrank(self, key, start, end):
        self.ops.append(("zrem", key, start, end))
        return self

    async def execute(self):
        out = []
        for op in self.ops:
            if op[0] == "zrange":
                out.append(list(self.owner.zsets.get(op[1], [])))
            elif op[0] == "zadd":
                await self.owner.zadd(op[1], op[2])
                out.append(1)
            else:
                await self.owner.zremrangebyrank(op[1], op[2], op[3])
                out.append(0)
        return out


@pytest.mark.asyncio
async def test_anomaly_outlier_not_learned_and_persistence_reaches_high():
    rc = _FakeRedis()
    engine = AnomalyEngine(min_samples=5, threshold=2.0, max_gap_s=900.0)
    engine._redis_client = rc
    base_ts = 1000.0
    for index, value in enumerate([50.0, 52.0, 49.0, 51.0, 50.0]):
        res = await engine.analyze(
            "host-dev", {"cpu_usage": value}, timestamp=base_ts + index,
            context={"role": "developer", "source": "telemetry_report"},
        )
        assert res == []
    key = engine._history_key(
        "host-dev", "cpu_usage", {"role": "developer", "source": "telemetry_report"},
    )
    stored_before = length = len(rc.zsets[key])
    # First single spike: MEDIUM and NOT persisted as a normal sample.
    first = await engine.analyze("host-dev", {"cpu_usage": 97.0}, timestamp=base_ts + 10,
                                 context={"role": "developer", "source": "telemetry_report"})
    assert len(first) == 1 and first[0]["severity"] == "MEDIUM"
    assert first[0]["persistence"] == 1
    assert len(rc.zsets[key]) == length
    # Second consecutive spike: persistence reaches 2 + absolute threshold -> HIGH.
    second = await engine.analyze("host-dev", {"cpu_usage": 98.0}, timestamp=base_ts + 20,
                                  context={"role": "developer", "source": "telemetry_report"})
    assert len(second) == 1 and second[0]["severity"] == "HIGH"
    assert second[0]["persistence"] == 2
    assert "persistence" in second[0]["contributors"]
    assert "absolute_threshold" in second[0]["contributors"]
    assert len(rc.zsets[key]) == length
    # Out-of-order sample is ignored and does not mutate the baseline.
    assert await engine.analyze("host-dev", {"cpu_usage": 99.0}, timestamp=base_ts + 15,
                                context={"role": "developer", "source": "telemetry_report"}) == []
    assert len(rc.zsets[key]) == length
    assert stored_before == length


def test_dev_profile_is_server_authorized_closed_set_and_fail_closed():
    # Client capabilities can never authorize or retain the marker.
    assert normalize_capability_profile({"detection_profile": "dev"}) == {}
    assert normalize_capability_profile({"detection_profile": "DEV", "sensor_mode": "ebpf"}) == {"sensor_mode": "ebpf"}
    assert normalize_capability_profile({"detection_profile": "node.exe"}) == {}
    client_only = SimpleNamespace(capabilities={"detection_profile": "dev"}, meta=None)
    assert profile_from_agent(client_only) == "standard"
    assert profile_from_agent(client_only, {"capabilities": {"detection_profile": "dev"}}) == "standard"
    # Only authorized server metadata activates dev; missing/malformed metadata fails closed.
    authorized = SimpleNamespace(
        capabilities={"detection_profile": "dev"},
        meta={"detection_profile": {
            "profile": "dev", "authorized_by": "admin", "user_id": 1,
        }},
    )
    assert profile_from_agent(authorized) == "dev"
    assert profile_from_agent(authorized, {"capabilities": "stale"}) == "dev"
    assert profile_from_metadata({"detection_profile": {"profile": "dev"}}) == "standard"
    assert profile_from_metadata({"detection_profile": "dev"}) == "standard"
    assert profile_from_metadata({"detection_profile": {"profile": "bogus", "authorized_by": "admin"}}) == "standard"
    assert profile_from_agent(None) == "standard"
    assert profile_from_agent(SimpleNamespace(meta="corrupt")) == "standard"
    assert normalize_requested_profile("standard") == "standard"
    assert normalize_requested_profile("dev") == "dev"
    assert normalize_requested_profile("node.exe") is None


def test_effective_profile_state_is_sanitized_and_fail_closed():
    standard = {
        "profile": "standard", "authorized_by": None, "user_id": None,
        "reason": "", "updated_at": None,
    }
    assert effective_profile_state(None) == standard
    assert effective_profile_state(SimpleNamespace(meta="corrupt")) == standard
    assert effective_profile_state(SimpleNamespace(
        capabilities={"detection_profile": "dev"}, meta=None,
    )) == standard
    assert effective_profile_state(SimpleNamespace(meta={
        "detection_profile": {"profile": "dev"},
    })) == standard
    assert effective_profile_state(SimpleNamespace(meta={
        "detection_profile": {"profile": "bogus", "authorized_by": "admin"},
    })) == standard

    authorized = SimpleNamespace(meta={"detection_profile": {
        "profile": "dev", "authorized_by": "admin", "user_id": 7,
        "reason": "approved workstation",
        "updated_at": "2026-12-27T10:00:00+00:00",
    }})
    assert effective_profile_state(authorized) == {
        "profile": "dev", "authorized_by": "admin", "user_id": 7,
        "reason": "approved workstation",
        "updated_at": "2026-12-27T10:00:00+00:00",
    }

    # Bad optional metadata never activates a different profile or breaks the API.
    malformed = SimpleNamespace(meta={"detection_profile": {
        "profile": "dev", "authorized_by": "admin", "user_id": True,
        "reason": 123, "updated_at": "not-a-date",
    }})
    assert effective_profile_state(malformed) == {
        "profile": "dev", "authorized_by": "admin", "user_id": None,
        "reason": "", "updated_at": None,
    }


def test_dev_profile_downgrades_only_context_sensitive_and_keeps_alert():
    severity, info = adjust_severity("HIGH", "dev", context_sensitive=True)
    assert severity == "MEDIUM" and info["profile_applied"] is True
    assert info["detection_profile"] == "dev" and info["original_severity"] == "HIGH"
    severity, info = adjust_severity("LOW", "dev", context_sensitive=True)
    assert severity == "LOW" and info["profile_applied"] is False
    # Fact-based rules (encoded payload, destructive command) are not lowered.
    severity, info = adjust_severity("CRITICAL", "dev", context_sensitive=False)
    assert severity == "CRITICAL" and info["profile_applied"] is False
    # Standard profile leaves everything unchanged.
    assert adjust_severity("HIGH", "standard", context_sensitive=True) == ("HIGH", {})


@pytest.mark.asyncio
async def test_heuristic_engine_blocks_custom_auto_remediation_under_dev_profile():
    from app.rules.heuristic_engine import HeuristicEngine

    class _Result:
        def scalars(self):
            return self
        def all(self):
            return [rule]

    rule = SimpleNamespace(
        id=7, name="build-kill", target_field="process_name",
        pattern="build.exe", conditions=None, whitelist=None, is_active=True,
        severity="HIGH", mitre_tactic="Execution", mitre_technique="Command",
        mitre_technique_id="T1059", auto_remediation="kill_process",
    )

    class _DB:
        def __init__(self):
            self.added = []
        async def execute(self, *a, **k):
            return _Result()
        def add(self, obj):
            self.added.append(obj)

    event = EventSchema(
        agent_id="00000000-0000-0000-0000-000000000001",
        timestamp=datetime.now(timezone.utc),
        event_type="PROCESS_CREATED",
        process_name="build.exe",
        process_path="C:\\Program Files\\Build\\build.exe",
        command_line="build.exe --all",
    )
    engine = HeuristicEngine()
    normal = await engine.analyze(event, _DB())
    assert normal.auto_remediation == "kill_process"
    dev = await engine.analyze(event, _DB(), detection_profile="dev")
    assert dev.is_threat is True
    assert dev.auto_remediation is None
    assert dev.auto_remediation_blocked_by_profile is True


@pytest.mark.asyncio
async def test_telemetry_anomaly_dev_profile_keeps_alert_but_lowers_severity(monkeypatch):
    from app.database.models import Alert
    from app.services import telemetry_service as ts

    async def fake_analyze(agent_id, metrics):
        return [{
            "metric": "cpu_usage", "value": 97.0, "z_score": 8.0,
            "threshold": 3.0, "severity": "HIGH",
            "baseline": {"median": 50.0, "mad": 1.0, "samples": 20},
            "persistence": 2, "absolute_threshold": 85.0,
            "meets_absolute_threshold": True,
            "contributors": ["robust_z_score", "absolute_threshold", "persistence"],
            "unknowns": ["independent_confirmation"],
        }]

    class _Res:
        def scalars(self):
            return self
        def first(self):
            return None
        def all(self):
            return []

    class _DB:
        def __init__(self):
            self.added = []
        async def execute(self, *a, **k):
            return _Res()
        def add(self, obj):
            self.added.append(obj)
        async def flush(self):
            pass
        async def commit(self):
            pass
        async def rollback(self):
            pass

    async def no_suppress(agent_id, key, pending_keys=None):
        return False

    import app.services.anomaly_engine as ae
    monkeypatch.setattr(ae.anomaly_engine, "analyze", fake_analyze)
    monkeypatch.setattr(ts, "_suppressed", no_suppress)
    monkeypatch.setattr(ts, "_skip_new_alert", lambda *a, **k: _async_false())
    agent = SimpleNamespace(
        agent_type="unified",
        capabilities={"detection_profile": "dev"},  # ignored: not server-authorized
        meta={"detection_profile": {
            "profile": "dev", "authorized_by": "admin", "user_id": 1,
        }},
        last_seen=datetime.now(timezone.utc),
    )
    db = _DB()
    await ts.process_telemetry(db, "agent-1", {
        "event_type": "METRICS_REPORT",
        "timestamp": datetime.now(timezone.utc),
        "cpu_usage": 97.0,
        "processes": [{"name": "build.exe", "pid": 4242, "cpu_percent": 90.0}],
    }, agent=agent)
    alerts = [obj for obj in db.added if isinstance(obj, Alert)]
    anomaly_alerts = [a for a in alerts if a.event_type == "statistical_anomaly"]
    assert len(anomaly_alerts) == 1
    alert = anomaly_alerts[0]
    assert alert.severity == "MEDIUM"  # retained, downgraded from HIGH
    assert alert.evidence["detection_profile"] == "dev"
    assert alert.evidence["profile_adjustment"]["original_severity"] == "HIGH"
    assert "dev profile" in alert.description.lower()


async def _async_false():
    return False


@pytest.mark.asyncio
async def test_profile_transition_is_audited(monkeypatch):
    import app.core.audit as audit_mod
    from app.services.telemetry_service import _audit_profile_transition

    calls = []

    async def fake_log_audit(db, **kwargs):
        calls.append(kwargs)

    monkeypatch.setattr(audit_mod, "log_audit", fake_log_audit)
    await _audit_profile_transition(object(), "agent-1", "standard", "dev")
    await _audit_profile_transition(object(), "agent-1", "standard", "standard")
    assert len(calls) == 1
    assert calls[0]["action"] == "detection_profile_changed"
    assert calls[0]["details"] == {
        "from": "standard", "to": "dev", "source": "telemetry",
    }

    await _audit_profile_transition(
        object(), "agent-1", "standard", "dev", user_id=7,
        username="admin", ip_address="127.0.0.1", reason="dev workstation",
        source="admin_api",
    )
    assert len(calls) == 2
    assert calls[1]["user_id"] == 7
    assert calls[1]["details"] == {
        "from": "standard", "to": "dev", "source": "admin_api",
        "reason": "dev workstation",
    }


@pytest.mark.asyncio
async def test_fact_based_static_rule_is_not_downgraded_under_dev_profile():
    from app.rules.heuristic_engine import HeuristicEngine

    event = EventSchema(
        agent_id="00000000-0000-0000-0000-000000000001",
        timestamp=datetime.now(timezone.utc),
        event_type="PROCESS_CREATED",
        process_name="powershell.exe",
        process_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        parent_process_name="explorer.exe",
        command_line=(
            "powershell.exe -EncodedCommand "
            "SQBuAHYAbwBrAGUALQBFAHgAcAByAGUAcwBzAGkAbwBuAA=="
        ),
    )
    engine = HeuristicEngine()
    standard = await engine.analyze(event, None)
    dev = await engine.analyze(event, None, detection_profile="dev")
    assert standard.is_threat is True and dev.is_threat is True
    assert dev.severity == standard.severity
    from app.services.detection_profile import CONTEXT_RULE_IDS
    assert any(r.rule_id not in CONTEXT_RULE_IDS for r in dev.triggered_rules)


@pytest.mark.asyncio
async def test_client_declared_dev_cannot_downgrade_anomaly_alert(monkeypatch):
    from app.database.models import Alert
    from app.services import telemetry_service as ts

    async def fake_analyze(agent_id, metrics):
        return [{
            "metric": "cpu_usage", "value": 97.0, "z_score": 8.0,
            "threshold": 3.0, "severity": "HIGH",
            "baseline": {"median": 50.0, "mad": 1.0, "samples": 20},
            "persistence": 2, "absolute_threshold": 85.0,
            "meets_absolute_threshold": True,
            "contributors": ["robust_z_score", "absolute_threshold", "persistence"],
            "unknowns": ["independent_confirmation"],
        }]

    class _Res:
        def scalars(self):
            return self
        def first(self):
            return None
        def all(self):
            return []

    class _DB:
        def __init__(self):
            self.added = []
        async def execute(self, *a, **k):
            return _Res()
        def add(self, obj):
            self.added.append(obj)
        async def flush(self):
            pass
        async def commit(self):
            pass
        async def rollback(self):
            pass

    async def no_suppress(agent_id, key, pending_keys=None):
        return False

    import app.services.anomaly_engine as ae
    monkeypatch.setattr(ae.anomaly_engine, "analyze", fake_analyze)
    monkeypatch.setattr(ts, "_suppressed", no_suppress)
    monkeypatch.setattr(ts, "_skip_new_alert", lambda *a, **k: _async_false())
    agent = SimpleNamespace(
        agent_type="unified",
        hostname="bench-host",
        os_type="linux",
        ip_address=None,
        capabilities={"detection_profile": "dev"},  # client claim only
        meta=None,  # no server authorization
        last_seen=datetime.now(timezone.utc),
    )
    db = _DB()
    await ts.process_telemetry(db, "agent-1", {
        "event_type": "METRICS_REPORT",
        "timestamp": datetime.now(timezone.utc),
        "cpu_usage": 97.0,
        "processes": [{"name": "build.exe", "pid": 4242, "cpu_percent": 90.0}],
        "capabilities": {"detection_profile": "dev"},
    }, agent=agent)
    alerts = [obj for obj in db.added if isinstance(obj, Alert)]
    anomaly_alerts = [a for a in alerts if a.event_type == "statistical_anomaly"]
    assert len(anomaly_alerts) == 1
    alert = anomaly_alerts[0]
    assert alert.severity == "HIGH"
    assert "detection_profile" not in alert.evidence
    assert "detection_profile" not in (agent.capabilities or {})


def test_anomaly_prepare_and_evaluate_fast_paths_match_default():
    engine = AnomalyEngine(min_samples=2, max_age_s=3600.0, max_gap_s=900.0)
    entries = [(100.0, 50.0), (110.0, 51.0), (120.0, 70.0)]
    default, default_status = engine._prepare_entries(list(entries), 120.0)
    fast, fast_status = engine._prepare_entries(
        list(entries), 120.0, assume_sorted=True, assume_clean=True,
    )
    assert (fast_status, fast) == (default_status, default)
    history = [value for _ts, value in default]
    regular = engine._evaluate(history, "cpu_usage", 99.0)
    trusted = engine._evaluate(history, "cpu_usage", 99.0, trusted_history=True)
    assert trusted == regular and trusted[0] is not None
