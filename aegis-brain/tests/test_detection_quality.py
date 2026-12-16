"""WS-DT (DQ3, DQ4, DQ5): invariants that the detection-quality baseline claims."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import random

import pytest

from app.core import severity
from app.core.severity import SEVERITIES, is_critical, normalize, rank, weight, worst
from app.database.models import Suppression
from app.services.incident_grouping import suggest_groups
from app.services.suppressions import find_matching_suppression, is_suppressed


def test_c2_severity_scale_has_one_source_and_orders_correctly():
    assert SEVERITIES == ("info", "low", "medium", "high", "critical")
    assert normalize("HIGH") == "HIGH"
    assert normalize("critical", default="MEDIUM") == "CRITICAL"
    assert normalize("informational") == "INFO"
    assert normalize("something-new", default="MEDIUM") == "MEDIUM"
    assert [rank(v) for v in ("LOW", "MEDIUM", "HIGH", "CRITICAL")] == [0, 1, 2, 3]
    assert [weight(v) for v in ("LOW", "MEDIUM", "HIGH", "CRITICAL")] == [1, 2, 3, 4]
    assert worst(["LOW", "HIGH", "MEDIUM"]) == "HIGH"
    assert worst([]) == "LOW"
    assert is_critical("critical") and not is_critical("HIGH")
    # Parser maps are the same objects the engine uses, not copies.
    from app.ingest import base as ingest_base
    assert ingest_base._SEVERITY_LABELS is severity._SEVERITY_LABELS
    assert ingest_base._SYSLOG_SEVERITY is severity._SYSLOG_SEVERITY
    assert ingest_base._WINDOWS_SEVERITY is severity._WINDOWS_SEVERITY


def test_rules_report_severity_from_the_central_scale():
    from app.rules.rule_definitions import STATIC_RULES
    from app.rules.heuristic_engine import SEVERITY_WEIGHT
    assert SEVERITY_WEIGHT is severity.SEVERITY_WEIGHT
    # Every static rule declares a severity from the central scale.
    for rule in STATIC_RULES:
        assert rule.severity in severity.SEVERITY_WEIGHT, rule.rule_id


def test_sigma_level_maps_to_the_central_severity():
    from app.rules.sigma.matcher import level_to_severity
    assert level_to_severity("critical") == "CRITICAL"
    assert level_to_severity("informational") == "INFO"
    assert level_to_severity("unknown-level") == "MEDIUM"


def test_changing_a_rule_severity_changes_the_catalog_response(monkeypatch):
    """The rule catalog feeds GET /api/v1/rules: one source, visible change."""
    from app.rules import rule_definitions as rd
    rule = next(s for s in rd.STATIC_RULES if s.rule_id == "AEGIS-S001")
    before = {r["rule_id"]: r for r in rd.rule_catalog()}["AEGIS-S001"]["severity"]
    monkeypatch.setattr(rule, "severity", "LOW")
    after = {r["rule_id"]: r for r in rd.rule_catalog()}["AEGIS-S001"]["severity"]
    assert before != "LOW"
    assert after == "LOW"
    # The cumulative-score engine reads the same central weight table.
    assert severity.weight(after) == 1


@pytest.mark.asyncio
async def test_a_suppression_never_masks_a_critical_detection(db_session):
    now = datetime.now(timezone.utc)
    db_session.add(Suppression(
        rule_id="sigma-critical", scope={"hostname": "host-a"},
        reason="would hide a critical if the guard were absent",
        expires_at=now + timedelta(hours=1), active=True, suppressed_count=0,
    ))
    await db_session.commit()
    event = SimpleNamespace(hostname="host-a")

    assert await find_matching_suppression(
        db_session, "sigma-critical", event, now=now, severity="CRITICAL"
    ) is None
    assert await is_suppressed(
        db_session, "sigma-critical", event, severity="CRITICAL"
    ) is False
    # Same event at HIGH is still suppressible, proving the refusal is severity-specific.
    assert await find_matching_suppression(
        db_session, "sigma-critical", event, now=now, severity="HIGH"
    ) is not None


@pytest.mark.asyncio
async def test_an_expired_suppression_is_inert(db_session):
    now = datetime.now(timezone.utc)
    db_session.add(Suppression(
        rule_id="sigma-expired", scope={"hostname": "host-a"},
        reason="expired row must not hide anything",
        expires_at=now - timedelta(minutes=1), active=True, suppressed_count=0,
    ))
    await db_session.commit()
    assert await find_matching_suppression(
        db_session, "sigma-expired", SimpleNamespace(hostname="host-a"),
        now=now, severity="HIGH",
    ) is None


@pytest.mark.asyncio
async def test_alert_cooldown_is_bounded_and_scoped_by_severity(monkeypatch):
    from app.services import telemetry_service as ts

    class FakeRedis:
        def __init__(self):
            self.keys = {}

        async def exists(self, key):
            return key in self.keys

        async def setex(self, key, ttl, value):
            self.keys[key] = ttl

    fake = FakeRedis()
    monkeypatch.setattr(ts, "redis_client", fake)
    low = ts._dedupe_key("LOW", "custom:7:proc")
    critical = ts._dedupe_key("CRITICAL", "custom:7:proc")
    assert low != critical and low.startswith("LOW:") and critical.startswith("CRITICAL:")
    assert await ts._suppressed("agent-1", low) is False
    assert await ts._suppressed("agent-1", low) is True
    # A critical detection with the same rule/process is not masked by LOW.
    assert await ts._suppressed("agent-1", critical) is False
    # The dedupe window is bounded by the declared TTL (1 hour).
    assert set(fake.keys.values()) == {ts.ALERT_SUPPRESS_TTL}
    assert ts.ALERT_SUPPRESS_TTL == 3600
    # A suppressed low alert was counted once, not per identical event.
    assert len(fake.keys) == 2


def _alert(agent, technique, process, ts):
    return {"agent_id": agent, "mitre_technique_id": technique,
            "process_name": process, "timestamp": ts}


def test_incident_grouping_is_order_independent_and_never_merges_assets():
    alerts = [
        _alert("a1", "T1204", "powershell.exe", "2026-09-01T10:00:00+00:00"),
        _alert("a1", "T1204", "powershell.exe", "2026-09-01T10:05:00+00:00"),
        _alert("a1", "T1059", "cmd.exe", "2026-09-01T10:00:00+00:00"),
        _alert("a2", "T1204", "powershell.exe", "2026-09-01T10:00:00+00:00"),
    ]
    baseline = {key: sorted(id(a) for a in group)
                for key, group in suggest_groups(alerts).items()}
    rng = random.Random(7)
    for _ in range(10):
        shuffled = list(alerts)
        rng.shuffle(shuffled)
        groups = {key: sorted(id(a) for a in group)
                  for key, group in suggest_groups(shuffled).items()}
        assert groups == baseline
    # Same technique/process/time on two different agents stays two incidents.
    groups = suggest_groups(alerts)
    agents = {key[0] for key in groups}
    assert agents == {"a1", "a2"}
    assert len(groups) == 3
