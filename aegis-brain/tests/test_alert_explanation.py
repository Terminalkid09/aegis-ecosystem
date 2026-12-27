"""Alert explanation contract: facts, inferences, unknowns, separate rationales."""
from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from app.services.alert_explanation import (
    build_anomaly_explanation,
    build_file_event_explanation,
    build_flow_explanation,
    build_heuristic_explanation,
    build_sentinelx_explanation,
    build_siem_explanation,
    build_static_explanation,
    build_ueba_explanation,
    score_static_rules,
)
from app.services.detection_context import build_evidence


def _rule(rule_id, severity, confidence, description="rule description"):
    return SimpleNamespace(
        rule_id=rule_id,
        version="1.0",
        severity=severity,
        confidence=confidence,
        description=description,
        mitre_technique_id="T1059.001",
    )


def _event(**kw):
    base = {
        "event_type": "PROCESS_CREATED",
        "timestamp": datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc),
        "agent_id": "agent-1",
        "hostname": "pc-01",
        "pid": 4242,
        "process_name": "powershell.exe",
        "process_path": "C:\\Temp\\powershell.exe",
        "parent_process_name": "winword.exe",
        "user": "alice",
        "command_line": "powershell -enc AAAA",
        "signature": "unsigned:0x800b0100",
        "quality": "ok",
    }
    base.update(kw)
    return SimpleNamespace(**base)


def _fact_names(explanation):
    return {item["name"] for item in explanation["facts"]}


def _unknown_fields(explanation):
    return {item["field"] for item in explanation["unknowns"]}


def test_static_explanation_separates_facts_inferences_unknowns_and_scores():
    event = _event(publisher=None, file_hash=None, drop_reason="queue_overflow")
    rules = [
        _rule("AEGIS-S003", "HIGH", "high", "Encoded PowerShell command"),
        _rule("AEGIS-S009", "MEDIUM", "low", "Script interpreter usage"),
    ]
    total, overall, best = score_static_rules(rules)
    assert total == 60 and overall == "HIGH" and best.rule_id == "AEGIS-S003"

    ctx = {"prevalence": {"seen_count": 4}}
    evidence = build_evidence(event, rules, ctx)
    explanation = build_static_explanation(event, rules, ctx, overall, total, best)
    evidence["explanation"] = explanation

    assert explanation["version"] == 1
    assert "process.path" in _fact_names(explanation)
    assert "event.quality" in _fact_names(explanation)
    assert "event.drop_reason" in _fact_names(explanation)
    assert "enrichment.prevalence" in _fact_names(explanation)
    # Facts are observed values, not detector conclusions.
    assert "AEGIS-S003" not in _fact_names(explanation)
    inference_types = {item["type"] for item in explanation["inferences"]}
    assert {"rule_match", "identity", "scoring"} <= inference_types
    assert "identity.publisher" in _unknown_fields(explanation)
    assert "identity.file_hash" in _unknown_fields(explanation)
    assert explanation["severity"]["level"] == "HIGH"
    assert explanation["confidence"]["level"] == "high"
    assert "cumulative rule weight 60" in explanation["severity"]["rationale"]
    assert "confidence=high" in explanation["confidence"]["rationale"]
    assert explanation["severity"]["rationale"] != explanation["confidence"]["rationale"]
    assert {c["id"]: c["contribution"] for c in explanation["contributors"]} == {
        "AEGIS-S003": 50,
        "AEGIS-S009": 10,
    }
    # Existing evidence keys remain intact for consumers.
    assert evidence["rules"][0]["id"] == "AEGIS-S003"


def test_trusted_signature_is_an_inference_not_a_hidden_rule():
    event = _event(
        signature="authenticode-trusted",
        publisher="Microsoft Corporation",
        file_hash="a" * 64,
    )
    rules = [_rule("AEGIS-S003", "HIGH", "high")]
    total, overall, best = score_static_rules(rules)
    explanation = build_static_explanation(event, rules, {}, overall, total, best)
    identity = [
        item["statement"] for item in explanation["inferences"]
        if item["type"] == "identity"
    ]
    assert identity and "trusted publisher list" in identity[0]
    assert "identity.signature" in _fact_names(explanation)


def test_heuristic_explanation_reports_max_rule_scoring():
    event = _event()
    rules = [
        _rule("AEGIS-S003", "LOW", "low"),
        _rule("AEGIS-S002", "HIGH", "medium"),
    ]
    explanation = build_heuristic_explanation(event, rules, "HIGH")
    assert explanation["severity"]["level"] == "HIGH"
    assert "highest-severity matched rule AEGIS-S002" in explanation["severity"]["rationale"]
    assert explanation["confidence"]["level"] == "medium"
    assert len(explanation["contributors"]) == 2


def test_ueba_rate_explanation_exposes_baseline_floor_and_threshold():
    item = {
        "kind": "dns_rate",
        "severity": "HIGH",
        "description": "UEBA: DNS rate 5/min anomalous",
        "observed": 5,
        "score": 4.0,
        "threshold": 3.5,
        "baseline": {"median": 1.0, "mad": 0.0, "samples": 3, "scale_floor": 1.0},
        "window": "1m",
        "host": "pc-01",
        "protocol": "dns",
        "quality": "ok",
        "source_events": ["e1", "e2"],
    }
    explanation = build_ueba_explanation(item)
    facts = _fact_names(explanation)
    assert {"ueba.observed", "ueba.threshold", "baseline.median",
            "baseline.mad", "baseline.samples", "baseline.scale_floor"} <= facts
    inference = next(i for i in explanation["inferences"] if i["type"] == "robust_rate")
    assert "5 DNS event(s)" in inference["statement"]
    assert "threshold 3.5" in inference["statement"]
    assert "scale floor 1.0" in inference["statement"]
    assert explanation["severity"]["level"] == "HIGH"
    assert explanation["confidence"]["level"] == "medium"
    assert "statistical rate anomaly" in explanation["severity"]["rationale"]
    assert "baseline buckets" in explanation["confidence"]["rationale"]
    assert explanation["contributors"][0]["id"] == "ueba_dns_rate"


def test_ueba_degraded_login_explanation_downgrades_severity_and_confidence():
    item = {
        "kind": "unusual_login_hour",
        "severity": "LOW",
        "description": "UEBA: login hour unseen, degraded identity",
        "observed": {"hour_utc": 3},
        "score": 2.0,
        "baseline": {"samples": 3, "hour_counts": {"9": 3}},
        "window": "hourly-histogram",
        "host": "pc-01",
        "user": "bob",
        "quality": "degraded",
        "source_events": ["a1"],
    }
    explanation = build_ueba_explanation(item)
    assert explanation["severity"]["level"] == "LOW"
    assert "downgrades severity" in explanation["severity"]["rationale"]
    assert explanation["confidence"]["level"] == "low"
    assert "session_id" in explanation["confidence"]["rationale"]
    assert "session_id" in _unknown_fields(explanation)
    assert "ueba.quality" in _fact_names(explanation)


def test_anomaly_explanation_marks_host_wide_attribution_unknown():
    anomaly = {
        "metric": "cpu_usage",
        "value": 99.0,
        "z_score": 8.0,
        "threshold": 3.0,
        "severity": "HIGH",
        "baseline": {"mean": 81.0, "std": 0.8, "samples": 20,
                     "window_size": 60, "min_samples": 20},
    }
    explanation = build_anomaly_explanation(
        anomaly, severity="LOW", confidence="low", corroborated=False,
        process="unknown", quality=None,
    )
    assert explanation["severity"]["level"] == "LOW"
    assert "without per-process corroboration" in explanation["severity"]["rationale"]
    assert explanation["confidence"]["level"] == "low"
    assert "process.attribution" in _unknown_fields(explanation)
    assert "sensor.quality" in _unknown_fields(explanation)
    assert "baseline.mean" in _fact_names(explanation)
    assert any("standard deviations" in i["statement"] for i in explanation["inferences"])


def test_anomaly_explanation_keeps_corroborated_process_severity():
    anomaly = {
        "metric": "cpu_usage",
        "value": 99.0,
        "z_score": 5.0,
        "threshold": 3.0,
        "severity": "HIGH",
        "baseline": {"mean": 80.0, "std": 1.0, "samples": 20},
    }
    explanation = build_anomaly_explanation(
        anomaly, severity="HIGH", confidence="medium", corroborated=True,
        process="chrome.exe", quality="ok",
    )
    assert explanation["severity"]["level"] == "HIGH"
    assert "corroborated by process 'chrome.exe'" in explanation["severity"]["rationale"]
    assert explanation["confidence"]["level"] == "medium"
    assert "process.attribution" not in _unknown_fields(explanation)


def test_flow_explanation_distinguishes_sigma_and_correlation():
    flow = {
        "flow_id": "f1", "src_ip": "10.1.1.5", "dst_ip": "45.33.32.200",
        "dst_port": 4444, "flow_proto": "tcp", "flow_bytes": 120,
        "flow_packets": 3, "quality": "ok",
    }
    sigma = build_flow_explanation(
        engine="sigma", rule_id="sig-1", rule_title="Tunnel flow",
        severity="MEDIUM", confidence="medium", flow=flow,
        event_id="e1", event_time="2026-12-18T09:00:00+00:00",
        rule_level="medium", mitre_techniques=["T1071"],
    )
    assert any(i["type"] == "rule_match" for i in sigma["inferences"])
    assert "Sigma level 'medium'" in sigma["severity"]["rationale"]
    assert "flow.direction" in _unknown_fields(sigma)
    assert "flow.owner_process" in _unknown_fields(sigma)

    corr = build_flow_explanation(
        engine="correlation", rule_id="corr-1", rule_title="Port sweep",
        severity="HIGH", confidence="medium", flow=flow,
        observed=15, window_seconds=60, group="10.1.1.5",
    )
    assert any(i["type"] == "correlation" for i in corr["inferences"])
    assert "15 event(s) in 60s" in corr["severity"]["rationale"]
    assert "correlation.observed" in _fact_names(corr)


def test_file_event_explanation_marks_unseen_file_content():
    event = _event(
        event_type="YARA_MATCH", process_name="malware_rule",
        command_line="C:\\Temp\\sample.bin", file_hash=None,
    )
    yara = build_file_event_explanation(
        event, kind="yara", path="C:\\Temp\\sample.bin",
        severity="HIGH", mitre_technique_id="T1204",
        mitre_technique_name="User Execution",
    )
    assert yara["severity"]["level"] == "HIGH"
    assert yara["confidence"]["level"] == "medium"
    assert "file.content" in _unknown_fields(yara)
    assert "file.path" in _fact_names(yara)

    fim = build_file_event_explanation(
        event, kind="fim", path="C:\\Tasks\\evil.exe", change="modified",
        severity="MEDIUM", mitre_technique_id="T1547",
        mitre_technique_name="Boot or Logon Autostart Execution",
    )
    assert fim["severity"]["level"] == "MEDIUM"
    assert fim["confidence"]["level"] == "low"
    assert "file.content" in _unknown_fields(fim)
    assert any(i["type"] == "fim_change" for i in fim["inferences"])


def test_sentinelx_explanation_states_coverage_proposal_and_unknowns():
    explanation = build_sentinelx_explanation(
        rule={
            "id": "SX-IP-MALICIOUS", "name": "Public IP malicious",
            "kind": "ip_reputation", "match_label": "malicious",
            "min_confidence": 70, "auto_propose": True,
            "severity": "HIGH",
        },
        verdict={
            "indicator": "45.33.32.156", "indicator_type": "ip",
            "label": "malicious", "confidence": 85, "source": "virustotal",
            "degraded": True,
            "coverage": {"complete": False, "providers": ["virustotal"]},
            "conflicts": ["abuseipdb:clean"],
            "freshness": {"stale": True, "age_seconds": 7200, "cache_hit": True},
        },
        indicator="45.33.32.156",
        indicator_type="ip",
        context={
            "trigger": "alert_enrichment", "source_alert_id": 7,
            "dst_ip": "45.33.32.156", "dst_port": 443,
            "process_name": "curl.exe",
        },
        severity="HIGH",
        proposal_outcome="proposed",
        proposal_rule_id=12,
        proposal_provider="aegis_agent",
        proposal_action="block",
    )
    assert explanation["severity"]["level"] == "HIGH"
    assert "SX-IP-MALICIOUS" in explanation["severity"]["rationale"]
    assert explanation["confidence"]["level"] == "high"
    assert "partial" in explanation["confidence"]["rationale"]
    assert "degraded" in explanation["confidence"]["rationale"]
    facts = _fact_names(explanation)
    assert "verdict.label" in facts
    assert "verdict.coverage" in facts
    assert "verdict.conflicts" in facts
    assert "verdict.freshness.stale" in facts
    assert "context.dst_ip" in facts
    assert "proposal.rule_id" in facts
    unknowns = _unknown_fields(explanation)
    assert "osint.provider_coverage" in unknowns
    assert "proposal.approval" in unknowns
    assert "host.observation" in unknowns
    assert any("admin approval" in item["statement"]
               for item in explanation["inferences"])
    assert any("Providers disagreed" in item["statement"] or "disagreed" in item["statement"]
               for item in explanation["inferences"])
    assert explanation["contributors"][0]["kind"] == "rule"


def test_siem_explanation_lists_missing_event_fields_as_unknowns():
    evidence = {
        "detector": "sigma",
        "rule_id": "siem-1",
        "rule_title": "Suspicious login",
        "rule_level": "high",
        "source": "syslog",
        "source_type": "syslog",
        "event_time": "2026-12-18T09:00:00+00:00",
        "message_excerpt": "failed login",
    }
    explanation = build_siem_explanation(evidence, severity="HIGH", confidence="medium")
    assert explanation["severity"]["level"] == "HIGH"
    assert explanation["confidence"]["level"] == "medium"
    assert "event.hostname" in _unknown_fields(explanation)
    assert "event.event_id" in _unknown_fields(explanation)
    assert "event.ip_pair" in _unknown_fields(explanation)
    assert "event.message_excerpt" in _fact_names(explanation)
    assert "high" in explanation["severity"]["rationale"]
