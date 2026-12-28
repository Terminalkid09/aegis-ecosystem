"""Alert bus payload contract for realtime consumers."""
from datetime import datetime, timezone
from types import SimpleNamespace

from app.services import alert_bus


def test_publish_alert_includes_explanation_source_events_and_mitre():
    q = alert_bus.subscribe()
    try:
        alert = SimpleNamespace(
            id=42,
            severity="HIGH",
            event_type="correlation_lineage",
            process_name="wscript.exe",
            process_path=r"C:\Temp\wscript.exe",
            description="Suspicious child process",
            agent_id="11111111-1111-1111-1111-111111111111",
            timestamp=datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc),
            is_resolved=False,
            mitre_tactic_id="TA0002",
            mitre_tactic_name="Execution",
            mitre_technique_id="T1204",
            mitre_technique_name="User Execution",
            evidence={
                "source_event_ids": ["e1", "e2"],
                "explanation": {"version": 1, "facts": [], "inferences": [], "unknowns": []},
            },
        )
        alert_bus.publish_alert(alert)
        message = q.get_nowait()
        assert message["type"] == "alert"
        assert message["id"] == 42
        assert message["process_name"] == "wscript.exe"
        assert message["mitre_technique_id"] == "T1204"
        assert message["process_path"] == r"C:\Temp\wscript.exe"
        assert message["evidence"]["explanation"]["version"] == 1
        assert message["evidence"]["source_event_ids"] == ["e1", "e2"]
    finally:
        alert_bus.unsubscribe(q)


def test_publish_alert_drops_non_json_evidence_but_keeps_legacy_payload():
    q = alert_bus.subscribe()
    try:
        alert = SimpleNamespace(
            id=43,
            severity="MEDIUM",
            event_type="custom_rule",
            process_name="tool.exe",
            process_path=None,
            description="Custom rule",
            agent_id="11111111-1111-1111-1111-111111111111",
            timestamp=None,
            is_resolved=True,
            evidence={"bad": object()},
        )
        alert_bus.publish_alert(alert)
        message = q.get_nowait()
        assert message["id"] == 43
        assert message["severity"] == "MEDIUM"
        assert message["evidence"] is None
        assert message["is_resolved"] is True
    finally:
        alert_bus.unsubscribe(q)


def test_publish_alert_legacy_object_without_evidence_or_mitre_keeps_legacy_keys():
    q = alert_bus.subscribe()
    try:
        alert = SimpleNamespace(
            id=44,
            severity="LOW",
            event_type="legacy_event",
            process_name="legacy.exe",
            description="Legacy alert",
            agent_id="11111111-1111-1111-1111-111111111111",
            is_resolved=False,
        )
        alert_bus.publish_alert(alert)
        message = q.get_nowait()
        assert message["id"] == 44
        assert message["event_type"] == "legacy_event"
        assert message["process_path"] is None
        assert message["mitre_technique_id"] is None
        assert message["mitre_technique_name"] is None
        assert message["timestamp"] is None
        assert message["evidence"] is None
        assert message["is_resolved"] is False
    finally:
        alert_bus.unsubscribe(q)


def test_publish_alert_malformed_explanation_does_not_invent_fields():
    q = alert_bus.subscribe()
    try:
        evidence = {"source": "legacy", "explanation": "not-an-object"}
        alert = SimpleNamespace(
            id=45,
            severity="MEDIUM",
            event_type="custom_rule",
            process_name="tool.exe",
            process_path=None,
            description="Custom rule",
            agent_id="11111111-1111-1111-1111-111111111111",
            timestamp=None,
            is_resolved=False,
            evidence=evidence,
        )
        alert_bus.publish_alert(alert)
        message = q.get_nowait()
        assert message["evidence"] == evidence
        assert "facts" not in message["evidence"]["explanation"]
    finally:
        alert_bus.unsubscribe(q)
