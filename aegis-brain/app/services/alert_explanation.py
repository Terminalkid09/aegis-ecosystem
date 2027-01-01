"""Structured alert explanations for detection and SOC triage.

Each explanation is additive inside ``Alert.evidence["explanation"]`` and keeps
three separate layers:

* ``facts``: values observed in the event, flow or enrichment context;
* ``inferences``: what the rule, detector, score or attribution concluded;
* ``unknowns``: data that was not reported or not computed.

Severity and confidence have separate rationales. ``contributors`` lists the
rules/detectors that actually contributed to the alert. The builders are pure
and never raise on missing optional fields.
"""
from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Iterable, Optional

from app.core.severity import (
    SEV_CRITICAL,
    SEV_HIGH,
    SEV_LOW,
    SEV_MEDIUM,
    normalize as normalize_severity,
    weight as severity_weight,
)
from app.services.detection_context import (
    evidence_gaps,
    is_signed_verified,
    is_trusted_signed,
    user_role,
)

EXPLANATION_VERSION = 1
STATIC_ALERT_SCORE = {
    SEV_CRITICAL: 100,
    SEV_HIGH: 50,
    SEV_MEDIUM: 25,
    SEV_LOW: 10,
}
_MAX_TEXT = 500


def _clean(value: Any, limit: int = _MAX_TEXT, depth: int = 0) -> Any:
    """JSON-safe bounded value; None for missing/non-finite data."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        try:
            if not math.isfinite(float(value)):
                return None
        except (TypeError, ValueError):
            return None
        return round(float(value), 6) if isinstance(value, float) else value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (list, tuple)):
        items = []
        for item in list(value)[:10]:
            cleaned = _clean(item, limit, depth + 1)
            if cleaned is not None:
                items.append(cleaned)
        return items or None
    if isinstance(value, dict):
        if depth >= 2:
            return None
        out: dict[str, Any] = {}
        for key, item in list(value.items())[:20]:
            cleaned = _clean(item, min(limit, 200), depth + 1)
            if cleaned is not None:
                out[str(key)[:64]] = cleaned
        return out or None
    text = str(value).strip()
    return text[:limit] if text else None


def _fact(facts: list[dict[str, Any]], name: str, value: Any,
          source: str = "event", limit: int = _MAX_TEXT) -> None:
    cleaned = _clean(value, limit)
    if cleaned is not None:
        facts.append({"name": name, "value": cleaned, "source": source})


def _inference(inferences: list[dict[str, Any]], statement: str,
               kind: str = "detector", **extra: Any) -> None:
    item: dict[str, Any] = {"type": kind, "statement": str(statement)[:_MAX_TEXT]}
    for key, value in extra.items():
        cleaned = _clean(value, 200)
        if cleaned is not None:
            item[key] = cleaned
    inferences.append(item)


def _unknown(unknowns: list[dict[str, Any]], field: str, reason: str) -> None:
    unknowns.append({"field": field, "reason": str(reason)[:300]})


def _contributor(contributors: list[dict[str, Any]], *, kind: str, rule_id: str,
                 severity: str, confidence: str, description: str = "",
                 contribution: Any = None, **extra: Any) -> None:
    item: dict[str, Any] = {
        "kind": kind,
        "id": str(rule_id or "unknown")[:100],
        "severity": normalize_severity(severity, default=SEV_LOW),
        "confidence": str(confidence or "medium").lower(),
        "description": str(description or "")[:300],
    }
    if contribution is not None:
        item["contribution"] = contribution
    for key, value in extra.items():
        cleaned = _clean(value, 200)
        if cleaned is not None:
            item[key] = cleaned
    contributors.append(item)


def build_explanation(
    *,
    facts: Iterable[dict[str, Any]],
    inferences: Iterable[dict[str, Any]],
    unknowns: Iterable[dict[str, Any]],
    severity: Any,
    severity_rationale: str,
    confidence: Any,
    confidence_rationale: str,
    contributors: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Assemble the stable explanation object, bounded for Alert.evidence."""
    confidence_label = str(confidence or "medium").strip().lower()
    if confidence_label not in {"low", "medium", "high"}:
        confidence_label = "medium"
    return {
        "version": EXPLANATION_VERSION,
        "facts": list(facts)[:30],
        "inferences": list(inferences)[:20],
        "unknowns": list(unknowns)[:20],
        "severity": {
            "level": normalize_severity(severity, default=SEV_LOW),
            "rationale": str(severity_rationale or "")[:_MAX_TEXT],
        },
        "confidence": {
            "level": confidence_label,
            "rationale": str(confidence_rationale or "")[:_MAX_TEXT],
        },
        "contributors": list(contributors)[:20],
    }


def _event_bits(event: Any, ctx: Optional[dict[str, Any]] = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Facts observed on an EventSchema-like object and missing-field unknowns."""
    facts: list[dict[str, Any]] = []
    unknowns: list[dict[str, Any]] = []
    ctx = ctx or {}
    pairs = [
        ("event.type", getattr(event, "event_type", None)),
        ("event.timestamp", getattr(event, "timestamp", None)),
        ("event.agent_id", getattr(event, "agent_id", None)),
        ("event.hostname", getattr(event, "hostname", None)),
        ("event.quality", getattr(event, "quality", None)),
        ("event.provenance", getattr(event, "provenance", None)),
        ("event.sampling", getattr(event, "sampling", None)),
        ("event.drop_reason", getattr(event, "drop_reason", None)),
        ("process.name", getattr(event, "process_name", None)),
        ("process.path", getattr(event, "process_path", None)),
        ("process.pid", getattr(event, "pid", None)),
        ("process.parent_name", getattr(event, "parent_process_name", None)),
        ("process.parent_pid", getattr(event, "parent_pid", None)),
        ("process.user", getattr(event, "user", None)),
        ("identity.signature", getattr(event, "signature", None)),
        ("identity.publisher", getattr(event, "publisher", None)),
        ("identity.file_hash", getattr(event, "file_hash", None)),
    ]
    seen: set[str] = set()
    for name, value in pairs:
        cleaned = _clean(value)
        if cleaned is not None:
            _fact(facts, name, cleaned)
            seen.add(name)
    user = getattr(event, "user", None)
    if user:
        _fact(facts, "process.user_role", user_role(event), source="derived")
    command_line = getattr(event, "command_line", None)
    if command_line is not None and str(command_line).strip():
        _fact(facts, "process.command_line", command_line)
    else:
        _unknown(unknowns, "process.command_line", "not reported by sensor")

    # Single source of truth for missing process/identity/sensor fields: each
    # unknown carries reason and impact, so a missing PID or signature is not
    # silently shown as a negative fact.
    for gap in evidence_gaps(event):
        if gap["field"] not in seen:
            reason = gap["reason"]
            if gap.get("impact"):
                reason = f"{reason}; {gap['impact']}"
            _unknown(unknowns, gap["field"], reason)

    # Network evidence is optional on process-only sensor events. Report
    # whatever was observed, and keep missing network context explicit instead
    # of letting a process-only alert look fully corroborated.
    event_type = str(getattr(event, "event_type", "") or "").upper()
    network_expected = not event_type.startswith(
        ("FILE_", "FIM_", "YARA", "REGISTRY_", "CONFIG_")
    )
    network_seen = False
    for name, value in (
        ("network.src_ip", getattr(event, "src_ip", None)),
        ("network.dst_ip", getattr(event, "dst_ip", None)),
        ("network.dst_port", getattr(event, "dst_port", None)),
        ("network.direction", getattr(event, "direction", None)),
        ("network.dns_query", getattr(event, "dns_qname", None) or getattr(event, "dns_query", None)),
    ):
        cleaned = _clean(value)
        if cleaned is not None:
            _fact(facts, name, cleaned)
            network_seen = True
    connections = getattr(event, "network_connections", None)
    if isinstance(connections, (list, tuple)) and connections:
        _fact(facts, "network.connections", list(connections)[:5])
        network_seen = True
    elif isinstance(connections, str) and connections.strip():
        _fact(facts, "network.connections", connections)
        network_seen = True
    if network_expected and not network_seen:
        _unknown(
            unknowns, "network.evidence",
            "not reported by sensor; no network evidence for this event",
        )

    prevalence = ctx.get("prevalence") if isinstance(ctx, dict) else None
    if isinstance(prevalence, dict) and prevalence.get("seen_count") is not None:
        _fact(facts, "enrichment.prevalence", prevalence, source="context")
    else:
        _unknown(unknowns, "enrichment.prevalence", "no prior alert history available")
    for key in ("first_seen", "last_seen", "reputation"):
        if isinstance(ctx, dict) and ctx.get(key) is not None:
            _fact(facts, f"enrichment.{key}", ctx.get(key), source="context")
    return facts, unknowns


def static_rule_contribution(rule: Any) -> int:
    """Weight a triggered static rule in the cumulative alert score."""
    if str(getattr(rule, "confidence", None) or "").lower() == "low":
        return 10
    severity = normalize_severity(getattr(rule, "severity", None), default=SEV_LOW)
    return STATIC_ALERT_SCORE.get(severity, 10)


def score_static_rules(triggered: Iterable[Any]) -> tuple[int, str, Optional[Any]]:
    """Return (total_score, overall_severity, best_declared_rule)."""
    rules = list(triggered)
    total = sum(static_rule_contribution(rule) for rule in rules)
    if total >= 100:
        overall = SEV_CRITICAL
    elif total >= 50:
        overall = SEV_HIGH
    elif total >= 25:
        overall = SEV_MEDIUM
    else:
        overall = SEV_LOW
    best = max(
        rules,
        key=lambda r: STATIC_ALERT_SCORE.get(
            normalize_severity(getattr(r, "severity", None), default=SEV_LOW), 10
        ),
        default=None,
    )
    return total, overall, best


def build_static_explanation(
    event: Any,
    triggered: Iterable[Any],
    ctx: Optional[dict[str, Any]],
    overall_severity: Any,
    total_score: int,
    best_res: Optional[Any] = None,
) -> dict[str, Any]:
    """Explain a cumulative static-rule alert (facts, rule hits, score)."""
    rules = list(triggered)
    facts, unknowns = _event_bits(event, ctx)
    inferences: list[dict[str, Any]] = []
    contributors: list[dict[str, Any]] = []

    for rule in rules:
        rid = str(getattr(rule, "rule_id", None) or "unknown")
        sev = normalize_severity(getattr(rule, "severity", None), default=SEV_LOW)
        conf = str(getattr(rule, "confidence", None) or "medium").lower()
        desc = str(getattr(rule, "description", None) or "")
        contribution = static_rule_contribution(rule)
        _contributor(
            contributors,
            kind="rule",
            rule_id=rid,
            severity=sev,
            confidence=conf,
            description=desc,
            contribution=contribution,
            version=getattr(rule, "version", None),
            mitre=getattr(rule, "mitre_technique_id", None),
        )
        _inference(
            inferences,
            f"Rule {rid} matched at declared severity {sev} with confidence {conf}: {desc}",
            kind="rule_match",
            rule_id=rid,
            severity=sev,
            confidence=conf,
        )

    signature = getattr(event, "signature", None)
    if is_trusted_signed(event):
        _inference(
            inferences,
            "Authenticode signature is valid and the publisher is in the trusted publisher list.",
            kind="identity",
        )
    elif is_signed_verified(event):
        _inference(
            inferences,
            "Authenticode signature is valid, but the publisher is not in the trusted publisher list.",
            kind="identity",
        )
    elif signature is not None and str(signature).strip():
        _inference(
            inferences,
            f"Signature state '{str(signature)[:80]}' is not an Authenticode-trusted signature; the binary is treated as unverified.",
            kind="identity",
        )

    _inference(
        inferences,
        (
            f"Cumulative rule weight {total_score} maps to {normalize_severity(overall_severity)} "
            "(thresholds: MEDIUM>=25, HIGH>=50, CRITICAL>=100; low-confidence rules contribute 10)."
        ),
        kind="scoring",
        score=total_score,
    )

    if best_res is None:
        _, _, best_res = score_static_rules(rules)
    if best_res is not None:
        best_id = getattr(best_res, "rule_id", None) or "unknown"
        best_sev = normalize_severity(getattr(best_res, "severity", None), default=SEV_LOW)
        best_conf = str(getattr(best_res, "confidence", None) or "medium").lower()
        best_contrib = static_rule_contribution(best_res)
        severity_rationale = (
            f"{normalize_severity(overall_severity)}: cumulative rule weight {total_score} "
            f"(thresholds MEDIUM>=25, HIGH>=50, CRITICAL>=100; low-confidence rules count 10); "
            f"highest-declared rule {best_id} ({best_sev}, confidence={best_conf}) "
            f"contributes {best_contrib}."
        )
    else:
        best_id, best_conf = "unknown", "medium"
        severity_rationale = (
            f"{normalize_severity(overall_severity)}: cumulative rule weight {total_score}; "
            "no contributing rule metadata was available."
        )

    confidence_level = best_conf if best_conf in {"low", "medium", "high"} else "medium"
    if confidence_level == "low":
        confidence_rationale = (
            f"Low: the highest-declared contributing rule {best_id} declares confidence=low; "
            "its weight is capped at 10."
        )
    elif confidence_level == "high":
        confidence_rationale = (
            f"High: the highest-declared contributing rule {best_id} declares confidence=high; "
            f"{len(rules)} rule(s) matched."
        )
    else:
        confidence_rationale = (
            f"Medium: the highest-declared contributing rule {best_id} declares confidence=medium; "
            f"{len(rules)} rule(s) matched."
        )
    if len(rules) > 1:
        mitre_map = ", ".join(
            f"{str(getattr(r, 'rule_id', None) or 'unknown')}="
            f"{getattr(r, 'mitre_technique_id', None) or 'unmapped'}"
            for r in rules
        )
        best_mitre = (
            getattr(best_res, "mitre_technique_id", None) or "unmapped"
            if best_res is not None else "unmapped"
        )
        _inference(
            inferences,
            f"Contributor MITRE mapping: {mitre_map}. Alert-level MITRE uses the "
            f"highest-declared contributor {best_id} ({best_mitre}); every matched "
            "rule remains listed in evidence.contributors.",
            kind="mitre_mapping",
        )
    quality = getattr(event, "quality", None)
    if quality not in (None, "", "ok"):
        confidence_rationale += f" Event quality is '{str(quality)[:64]}'."
    confidence_rationale += " Detector confidence reflects rule specificity, not analyst confirmation."

    return build_explanation(
        facts=facts,
        inferences=inferences,
        unknowns=unknowns,
        severity=overall_severity,
        severity_rationale=severity_rationale,
        confidence=confidence_level,
        confidence_rationale=confidence_rationale,
        contributors=contributors,
    )


def build_heuristic_explanation(
    event: Any,
    triggered: Iterable[Any],
    severity: Any,
    description: str = "",
) -> dict[str, Any]:
    """Explain the legacy Redis-consumer path, which uses max-rule severity."""
    rules = list(triggered)
    facts, unknowns = _event_bits(event, {})
    inferences: list[dict[str, Any]] = []
    contributors: list[dict[str, Any]] = []
    for rule in rules:
        rid = str(getattr(rule, "rule_id", None) or "custom")
        sev = normalize_severity(getattr(rule, "severity", None), default=SEV_LOW)
        conf = str(getattr(rule, "confidence", None) or "medium").lower()
        desc = str(getattr(rule, "description", None) or "")
        _contributor(
            contributors, kind="rule", rule_id=rid, severity=sev,
            confidence=conf, description=desc,
            contribution=severity_weight(sev),
        )
        _inference(
            inferences,
            f"Rule {rid} matched at severity {sev} with confidence {conf}: {desc}",
            kind="rule_match", rule_id=rid, severity=sev, confidence=conf,
        )
    best = max(
        rules,
        key=lambda r: severity_weight(normalize_severity(getattr(r, "severity", None), default=SEV_LOW)),
        default=None,
    )
    best_id = str(getattr(best, "rule_id", None) or "custom") if best is not None else "unknown"
    best_conf = str(getattr(best, "confidence", None) or "medium").lower() if best is not None else "medium"
    confidence_level = best_conf if best_conf in {"low", "medium", "high"} else "medium"
    _inference(
        inferences,
        f"Legacy consumer scoring keeps the highest-severity matched rule ({best_id}); "
        f"{len(rules)} rule(s) matched.",
        kind="scoring", rule_id=best_id,
    )
    severity_rationale = (
        f"{normalize_severity(severity)}: highest-severity matched rule {best_id} "
        f"among {len(rules)} contributor(s) (legacy max-rule scoring)."
    )
    confidence_rationale = (
        f"{confidence_level.capitalize()}: based on contributing rule {best_id} confidence "
        f"({best_conf}); detector confidence is not analyst confirmation."
    )
    if len(rules) > 1:
        mitre_map = ", ".join(
            f"{str(getattr(r, 'rule_id', None) or 'custom')}="
            f"{getattr(r, 'mitre_technique_id', None) or 'unmapped'}"
            for r in rules
        )
        best_mitre = (
            getattr(best, "mitre_technique_id", None) or "unmapped"
            if best is not None else "unmapped"
        )
        _inference(
            inferences,
            f"Contributor MITRE mapping: {mitre_map}. Alert-level MITRE uses the "
            f"highest-severity contributor {best_id} ({best_mitre}); every matched "
            "rule remains listed in evidence.contributors.",
            kind="mitre_mapping",
        )
    return build_explanation(
        facts=facts,
        inferences=inferences,
        unknowns=unknowns,
        severity=severity,
        severity_rationale=severity_rationale,
        confidence=confidence_level,
        confidence_rationale=confidence_rationale,
        contributors=contributors,
    )


def build_ueba_explanation(
    item: dict[str, Any],
    *,
    event_quality: Optional[str] = None,
) -> dict[str, Any]:
    """Explain one UEBA signal with its baseline and quality constraints."""
    kind = str(item.get("kind") or "signal")
    severity = normalize_severity(item.get("severity"), default=SEV_MEDIUM)
    effective_quality = item.get("quality") or event_quality
    confidence_level = "low" if effective_quality not in (None, "ok") else "medium"
    facts: list[dict[str, Any]] = []
    inferences: list[dict[str, Any]] = []
    unknowns: list[dict[str, Any]] = []

    _fact(facts, "ueba.kind", kind, "detector")
    _fact(facts, "ueba.host", item.get("host"), "detector")
    _fact(facts, "ueba.process_name", item.get("process_name"), "detector")
    _fact(facts, "ueba.user", item.get("user"), "detector")
    _fact(facts, "ueba.protocol", item.get("protocol"), "detector")
    _fact(facts, "ueba.observed", item.get("observed"), "detector")
    _fact(facts, "ueba.window", item.get("window"), "detector")
    _fact(facts, "ueba.score", item.get("score"), "detector")
    _fact(facts, "ueba.threshold", item.get("threshold"), "detector")
    _fact(facts, "ueba.quality", effective_quality, "detector")
    baseline = item.get("baseline") if isinstance(item.get("baseline"), dict) else {}
    for key, value in baseline.items():
        if key == "hour_counts":
            continue
        _fact(facts, f"baseline.{key}", value, "baseline")
    source_events = item.get("source_events") or []
    if isinstance(source_events, (list, tuple)) and source_events:
        _fact(facts, "source_event_count", len(source_events), "provenance")
        _fact(facts, "source_events", list(source_events)[:5], "provenance")
    else:
        _unknown(unknowns, "source_events", "no contributing event ids recorded")

    if kind == "new_process":
        _inference(
            inferences,
            (
                f"Process '{item.get('observed')}' was not previously seen on host "
                f"'{item.get('host')}' after warm-up: {baseline.get('host_events')} host "
                f"events processed, {baseline.get('known_processes')} other known process(es)."
            ),
            kind="first_seen",
        )
        if item.get("score") is None:
            _unknown(unknowns, "ueba.score", "not computed for the first-seen detector")
        severity_rationale = (
            f"{severity}: first-seen process after host warm-up is unusual context, "
            "not proof of compromise; the detector assigns MEDIUM."
        )
        if confidence_level == "low":
            confidence_rationale = (
                f"Low: sensor quality is '{str(effective_quality)[:64]}', so the event is not "
                "treated as fully trustworthy evidence."
            )
        else:
            confidence_rationale = (
                f"Medium: host process history is based on {baseline.get('host_events')} events "
                f"after a cold start of {item.get('cold_start_events')}; no binary reputation "
                "or signature is part of this signal."
            )
    elif kind == "unusual_login_hour":
        observed = item.get("observed") if isinstance(item.get("observed"), dict) else {}
        hour = observed.get("hour_utc")
        samples = baseline.get("samples")
        _inference(
            inferences,
            (
                f"Login for user '{item.get('user')}' at {hour}:00 UTC has zero prior "
                f"occurrences in a histogram of {samples} previous session(s); "
                f"score is log2({samples}+1) = {item.get('score')}."
            ),
            kind="histogram",
        )
        if effective_quality not in (None, "ok"):
            _unknown(unknowns, "session_id", "missing or degraded session identity")
            severity_rationale = (
                f"{severity}: login hour is unseen, but the detector downgrades severity "
                f"from MEDIUM because identity quality is '{str(effective_quality)[:64]}'."
            )
            confidence_rationale = (
                "Low: identity is degraded (missing session_id), so the hour attribution "
                "may belong to a shared or incomplete session."
            )
        else:
            severity_rationale = (
                "MEDIUM: login hour is absent from all prior sessions in the user's UTC histogram."
            )
            confidence_rationale = (
                f"Medium: session identity is complete and the histogram has {samples} prior "
                "sessions; no authentication outcome or location is assessed."
            )
    elif kind in {"dns_rate", "tcp_rate"}:
        protocol = str(item.get("protocol") or kind.split("_", 1)[0]).upper()
        threshold = item.get("threshold")
        scale_floor = baseline.get("scale_floor")
        statement = (
            f"Observed {item.get('observed')} {protocol} event(s) in one minute on host "
            f"'{item.get('host')}' against baseline median {baseline.get('median')} and "
            f"MAD {baseline.get('mad')}; robust score {item.get('score')}"
        )
        if threshold is not None:
            statement += f" exceeds threshold {threshold}"
        if scale_floor is not None:
            statement += f" (minimum count scale floor {scale_floor})"
        statement += "."
        _inference(inferences, statement, kind="robust_rate", protocol=protocol)
        severity_rationale = (
            f"{severity}: per-minute {protocol} count exceeds the robust baseline threshold; "
            "this is a statistical rate anomaly, not a confirmed compromise."
        )
        confidence_rationale = (
            f"Medium: deterministic one-minute counts over {baseline.get('samples')} completed "
            "baseline buckets; payload content, process attribution and malice are not assessed."
        )
    else:
        _inference(inferences, str(item.get("description") or f"UEBA signal {kind}"), kind="detector")
        severity_rationale = f"{severity}: severity assigned by the UEBA detector."
        confidence_rationale = f"{confidence_level.capitalize()}: quality={effective_quality!r}."

    if effective_quality not in (None, "ok") and kind not in {"unusual_login_hour"}:
        _unknown(unknowns, "ueba.quality", f"event quality is '{effective_quality}'")
    elif effective_quality is None and kind not in {"unusual_login_hour"}:
        _unknown(unknowns, "ueba.quality", "sensor quality not reported; treated as ok by the gate")

    contributors = [
        {
            "kind": "detector",
            "id": f"ueba_{kind}",
            "severity": severity,
            "confidence": confidence_level,
            "description": str(item.get("description") or "")[:300],
            "window": str(item.get("window") or "")[:64],
            "observed": _clean(item.get("observed")),
            "score": _clean(item.get("score")),
        }
    ]
    return build_explanation(
        facts=facts,
        inferences=inferences,
        unknowns=unknowns,
        severity=severity,
        severity_rationale=severity_rationale,
        confidence=confidence_level,
        confidence_rationale=confidence_rationale,
        contributors=contributors,
    )


def build_anomaly_explanation(
    anomaly: dict[str, Any],
    *,
    severity: Any,
    confidence: Any,
    corroborated: bool,
    process: str = "unknown",
    quality: Optional[str] = None,
    profile_adjustment: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Explain a Z-score resource anomaly and its process attribution."""
    metric = str(anomaly.get("metric") or "metric")
    value = anomaly.get("value")
    z_score = anomaly.get("z_score")
    threshold = anomaly.get("threshold")
    baseline = anomaly.get("baseline") if isinstance(anomaly.get("baseline"), dict) else {}
    facts: list[dict[str, Any]] = []
    inferences: list[dict[str, Any]] = []
    unknowns: list[dict[str, Any]] = []

    _fact(facts, "anomaly.metric", metric, "detector")
    _fact(facts, "anomaly.value", value, "detector")
    _fact(facts, "anomaly.z_score", z_score, "detector")
    _fact(facts, "anomaly.threshold", threshold, "detector")
    _fact(facts, "anomaly.process", process, "detector")
    _fact(facts, "anomaly.context", "process-attributed" if corroborated else "host-wide", "detector")
    _fact(facts, "anomaly.quality", quality, "event")
    for key in ("mean", "std", "median", "mad", "scale", "scale_source",
                "samples", "window_size", "min_samples"):
        if baseline.get(key) is not None:
            _fact(facts, f"baseline.{key}", baseline.get(key), "baseline")
    for key in ("absolute_threshold", "meets_absolute_threshold", "capacity_only",
                "persistence", "persistence_min", "sampling_status"):
        if anomaly.get(key) is not None:
            _fact(facts, f"anomaly.{key}", anomaly.get(key), "detector")
    if not baseline:
        _unknown(unknowns, "baseline", "baseline statistics were not supplied by the detector")
    if anomaly.get("contributors"):
        _fact(facts, "anomaly.contributors", anomaly.get("contributors"), "detector")

    mean = baseline.get("mean")
    scale_source = str(baseline.get("scale_source") or "")
    if (
        scale_source == "mad"
        and baseline.get("median") is not None
        and z_score is not None
        and threshold is not None
    ):
        statement = (
            f"Metric {metric}={value} is a robust z-score of {z_score} above baseline median "
            f"{baseline.get('median')} (MAD {baseline.get('mad')}, scale {baseline.get('scale')}, "
            f"{baseline.get('samples')} sample(s)); threshold is {threshold}."
        )
    elif mean is not None and z_score is not None and threshold is not None:
        statement = (
            f"Metric {metric}={value} is {z_score} standard deviations above baseline mean "
            f"{mean} (std {baseline.get('std')}, {baseline.get('samples')} sample(s)); "
            f"threshold is {threshold}."
        )
    elif z_score is not None:
        statement = (
            f"Metric {metric}={value} has z-score {z_score}"
            + (f" above threshold {threshold}" if threshold is not None else "")
            + "."
        )
    else:
        statement = f"Metric {metric}={value} was flagged by the anomaly detector."
    _inference(inferences, statement, kind="z_score")
    if anomaly.get("absolute_threshold") is not None or anomaly.get("persistence") is not None:
        capacity_note = (
            " Below the absolute capacity threshold the alert is emitted only when "
            "corroborated by suspicious indicators on the same host/window."
            if anomaly.get("meets_absolute_threshold") is False else ""
        )
        _inference(
            inferences,
            (
                f"Absolute threshold {anomaly.get('absolute_threshold')} "
                f"(met={anomaly.get('meets_absolute_threshold')}); persistence "
                f"{anomaly.get('persistence')} sample(s); single spike is not HIGH/CRITICAL."
                f"{capacity_note}"
            ),
            kind="severity_gate",
        )
    for item in (anomaly.get("unknowns") or []):
        if isinstance(item, str):
            _unknown(unknowns, f"detector.{item}", "not supplied or not computed by the anomaly engine")
    if profile_adjustment:
        _fact(facts, "profile.detection_profile", profile_adjustment.get("detection_profile"), "policy")
        if profile_adjustment.get("profile_applied"):
            _inference(
                inferences,
                (
                    f"Dev profile adjusted context-sensitive severity from "
                    f"{profile_adjustment.get('original_severity')} to {normalize_severity(severity)}; "
                    "the alert and raw telemetry are retained."
                ),
                kind="profile_adjustment",
            )

    if corroborated:
        _inference(
            inferences,
            f"The spike is attributed to process '{process}' from per-process load samples.",
            kind="attribution",
            process=process,
        )
    else:
        _inference(
            inferences,
            "No per-process load sample attributes the spike; it is reported as a host-wide observation.",
            kind="attribution",
        )
        _unknown(
            unknowns,
            "process.attribution",
            "no per-process load data; the spike cannot be attributed to a specific process",
        )
    if quality is None:
        _unknown(unknowns, "sensor.quality", "not reported")

    if corroborated:
        severity_rationale = (
            f"{normalize_severity(severity)}: statistical spike z={z_score} exceeds threshold "
            f"{threshold} and is corroborated by process '{process}'; engine severity is kept."
        )
        if profile_adjustment and profile_adjustment.get("profile_applied"):
            severity_rationale += " Dev profile downgraded this context-sensitive detection one level."
        confidence_rationale = (
            f"Medium: z-score based on {baseline.get('samples', 'reported')} baseline sample(s), "
            f"with process '{process}' as attribution; no root-cause or packet confirmation."
        )
    else:
        severity_rationale = (
            f"{normalize_severity(severity)}: host-wide spike z={z_score} exceeds threshold "
            f"{threshold}, but without per-process corroboration it is downgraded to LOW."
        )
        confidence_rationale = (
            "Low: host-wide statistical observation without per-process corroboration."
        )
    description = (
        f"Anomaly engine flagged {metric} (z={z_score}, threshold={threshold}) "
        f"for process '{process}'."
    )
    contributors = [{
        "kind": "detector",
        "id": f"anomaly_engine:{metric}",
        "severity": normalize_severity(severity, default=SEV_LOW),
        "confidence": str(confidence or "medium").lower(),
        "description": description[:300],
        "observed": _clean(value),
        "score": _clean(z_score),
    }]
    return build_explanation(
        facts=facts,
        inferences=inferences,
        unknowns=unknowns,
        severity=severity,
        severity_rationale=severity_rationale,
        confidence=confidence,
        confidence_rationale=confidence_rationale,
        contributors=contributors,
    )


def build_flow_explanation(
    *,
    engine: str,
    rule_id: str,
    rule_title: str,
    severity: Any,
    confidence: Any,
    flow: dict[str, Any],
    event_id: Optional[str] = None,
    event_time: Optional[str] = None,
    observed: Any = None,
    window_seconds: Any = None,
    group: Any = None,
    rule_level: Any = None,
    mitre_techniques: Optional[Iterable[Any]] = None,
    source_event_ids: Optional[Iterable[Any]] = None,
) -> dict[str, Any]:
    """Explain a Sigma or correlation alert raised on NETWORK_FLOW metadata."""
    flow = flow if isinstance(flow, dict) else {}
    facts: list[dict[str, Any]] = []
    inferences: list[dict[str, Any]] = []
    unknowns: list[dict[str, Any]] = []
    _fact(facts, "detector", f"flow-{engine}", "detector")
    _fact(facts, "rule.id", rule_id, "detector")
    _fact(facts, "rule.title", rule_title, "detector")
    _fact(facts, "event.id", event_id, "event")
    _fact(facts, "event.time", event_time, "event")
    for key in (
        "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "flow_proto",
        "direction", "flow_state", "dns_qname", "owner_process", "flow_sensor",
        "flow_bytes", "flow_packets", "quality", "loopback", "flow_truncated",
    ):
        _fact(facts, f"flow.{key}", flow.get(key), "flow")
    for key in ("direction", "owner_process", "quality"):
        if flow.get(key) is None:
            _unknown(unknowns, f"flow.{key}", "not reported by sensor")
    if mitre_techniques:
        _fact(facts, "rule.mitre_techniques", list(mitre_techniques), "detector")

    if engine == "sigma":
        _inference(
            inferences,
            (
                f"Sigma rule {rule_id} '{rule_title}' matched the normalized flow metadata"
                + (f" at level '{rule_level}'" if rule_level else "")
                + "."
            ),
            kind="rule_match",
            rule_id=rule_id,
        )
        severity_rationale = (
            f"{normalize_severity(severity, default=SEV_LOW)}: Sigma level "
            f"'{rule_level or 'unknown'}' mapped through the central severity scale."
        )
        confidence_rationale = (
            f"{str(confidence or 'medium').capitalize()}: deterministic Sigma match on flow "
            "metadata; packet payload and host process state were not observed."
        )
    else:
        _fact(facts, "correlation.observed", observed, "detector")
        _fact(facts, "correlation.window_seconds", window_seconds, "detector")
        _fact(facts, "correlation.group", group, "detector")
        _fact(facts, "correlation.source_event_ids", source_event_ids, "detector")
        _inference(
            inferences,
            (
                f"Correlation rule {rule_id} '{rule_title}' matched: {observed} event(s) "
                f"in {window_seconds}s for group '{group or 'unknown'}'."
            ),
            kind="correlation",
            rule_id=rule_id,
            observed=observed,
            window_seconds=window_seconds,
        )
        severity_rationale = (
            f"{normalize_severity(severity, default=SEV_MEDIUM)}: correlation threshold met "
            f"({observed} event(s) in {window_seconds}s); severity is declared by the rule."
        )
        confidence_rationale = (
            "Medium: deterministic correlation over flow metadata within the declared window; "
            "event timestamps and flow completeness are not independently validated."
        )
    contributors = [{
        "kind": "rule",
        "id": str(rule_id or "unknown")[:100],
        "severity": normalize_severity(severity, default=SEV_MEDIUM),
        "confidence": str(confidence or "medium").lower(),
        "description": str(rule_title or "")[:300],
    }]
    return build_explanation(
        facts=facts,
        inferences=inferences,
        unknowns=unknowns,
        severity=severity,
        severity_rationale=severity_rationale,
        confidence=confidence,
        confidence_rationale=confidence_rationale,
        contributors=contributors,
    )


def build_sentinelx_explanation(
    *,
    rule: dict[str, Any],
    verdict: dict[str, Any],
    indicator: str,
    indicator_type: str,
    context: Optional[dict[str, Any]] = None,
    severity: Any,
    proposal_outcome: Optional[str] = None,
    proposal_rule_id: Any = None,
    proposal_provider: Optional[str] = None,
    proposal_action: Optional[str] = None,
    proposal_note: Optional[str] = None,
) -> dict[str, Any]:
    """Explain a SentinelX verdict alert.

    Facts come from the matched SentinelX rule, the OSINT verdict and the
    triggering alert/flow context. The explanation states provider coverage
    or degradation and that a draft policy proposal still needs approval.
    """
    rule = rule if isinstance(rule, dict) else {}
    verdict = verdict if isinstance(verdict, dict) else {}
    context = context if isinstance(context, dict) else {}
    facts: list[dict[str, Any]] = []
    unknowns: list[dict[str, Any]] = []
    inferences: list[dict[str, Any]] = []

    _fact(facts, "indicator", indicator, "verdict")
    _fact(facts, "indicator.type", indicator_type, "verdict")
    _fact(facts, "rule.id", rule.get("id"), "rule")
    _fact(facts, "rule.name", rule.get("name"), "rule")
    _fact(facts, "rule.kind", rule.get("kind"), "rule")
    _fact(facts, "rule.match_label", rule.get("match_label"), "rule")
    _fact(facts, "rule.min_confidence", rule.get("min_confidence"), "rule")
    _fact(facts, "rule.auto_propose", rule.get("auto_propose"), "rule")
    label = str(verdict.get("label") or "unknown").lower()
    _fact(facts, "verdict.label", label, "osint")
    _fact(facts, "verdict.confidence", verdict.get("confidence"), "osint")
    _fact(facts, "verdict.source", verdict.get("source"), "osint")
    _fact(facts, "verdict.degraded", bool(verdict.get("degraded")), "osint")
    _fact(facts, "verdict.coverage", verdict.get("coverage"), "osint")
    _fact(facts, "verdict.conflicts", verdict.get("conflicts"), "osint")
    freshness = verdict.get("freshness") if isinstance(verdict.get("freshness"), dict) else {}
    _fact(facts, "verdict.freshness.stale", freshness.get("stale"), "osint")
    _fact(facts, "verdict.freshness.age_seconds", freshness.get("age_seconds"), "osint")
    _fact(facts, "verdict.freshness.cache_hit", freshness.get("cache_hit"), "osint")
    for key in (
        "trigger", "flow_id", "src_ip", "src_port", "dst_ip", "dst_port",
        "dns_qname", "flow_proto", "owner_process", "source_alert_id",
        "source_event_type", "process_name", "process_path",
        "indicator_fields", "source_urls", "source_command_line",
    ):
        if context.get(key) is not None:
            _fact(facts, f"context.{key}", context.get(key), "context")
    if proposal_rule_id is not None:
        _fact(facts, "proposal.rule_id", proposal_rule_id, "policy")
        _fact(facts, "proposal.outcome", proposal_outcome, "policy")
        _fact(facts, "proposal.provider", proposal_provider, "policy")
        _fact(facts, "proposal.action", proposal_action, "policy")

    confidence_pct = 0
    try:
        confidence_pct = int(float(verdict.get("confidence") or 0))
    except (TypeError, ValueError):
        confidence_pct = 0
    confidence_pct = max(0, min(100, confidence_pct))
    confidence_level = (
        "high" if confidence_pct >= 80
        else "medium" if confidence_pct >= 50
        else "low"
    )

    _inference(
        inferences,
        (
            f"SentinelX rule {rule.get('id') or 'unknown'} matched {indicator_type or 'indicator'} "
            f"'{indicator}' with OSINT verdict '{label}' at {confidence_pct}% confidence."
        ),
        kind="verdict",
        rule_id=rule.get("id"),
        label=label,
        confidence=confidence_pct,
    )
    coverage = verdict.get("coverage") if isinstance(verdict.get("coverage"), dict) else {}
    coverage_complete = bool(coverage.get("complete"))
    degraded = bool(verdict.get("degraded"))
    if degraded or not coverage_complete:
        _inference(
            inferences,
            "Provider coverage is partial or degraded; the verdict is not a complete OSINT result.",
            kind="coverage",
        )
        _unknown(
            unknowns,
            "osint.provider_coverage",
            "one or more OSINT providers are missing, failed, stale or degraded",
        )
    conflicts = verdict.get("conflicts") if isinstance(verdict.get("conflicts"), list) else []
    if conflicts:
        _inference(
            inferences,
            "OSINT providers disagreed: " + ", ".join(str(item) for item in conflicts[:5]),
            kind="conflict",
        )
    if proposal_rule_id is not None:
        _inference(
            inferences,
            (
                f"A draft policy proposal {proposal_rule_id} ({proposal_provider or 'policy'} "
                f"{proposal_action or 'block'}) was created in state "
                f"{proposal_outcome or 'proposed'}; it requires admin approval before application."
            ),
            kind="proposal",
            rule_id=proposal_rule_id,
        )
        _unknown(
            unknowns,
            "proposal.approval",
            "draft policy proposal is not applied until an admin approves it",
        )
    elif proposal_note:
        _inference(
            inferences,
            f"No policy proposal was created: {proposal_note}",
            kind="proposal",
        )
    _unknown(
        unknowns,
        "host.observation",
        "OSINT verdict is external reputation context, not an independent observation on the host",
    )
    _unknown(
        unknowns,
        "osint.provider_raw",
        "raw provider payloads are kept in the OSINT cache/report, not duplicated in the explanation",
    )

    severity_rationale = (
        f"{normalize_severity(severity, default=SEV_HIGH)}: declared by SentinelX rule "
        f"{rule.get('id') or 'unknown'} for a {label} {indicator_type or 'indicator'} verdict."
    )
    confidence_rationale = (
        f"{confidence_level.capitalize()}: OSINT verdict confidence is {confidence_pct}%; "
        f"provider coverage is {'complete' if coverage_complete else 'partial'}"
        f"{' and degraded' if degraded else ''}. "
        "Confidence reflects OSINT aggregation, not analyst confirmation."
    )
    contributors = [{
        "kind": "rule",
        "id": str(rule.get("id") or "sentinelx")[:100],
        "severity": normalize_severity(severity, default=SEV_HIGH),
        "confidence": confidence_level,
        "description": str(rule.get("description") or rule.get("name") or "")[:300],
    }]
    return build_explanation(
        facts=facts,
        inferences=inferences,
        unknowns=unknowns,
        severity=severity,
        severity_rationale=severity_rationale,
        confidence=confidence_level,
        confidence_rationale=confidence_rationale,
        contributors=contributors,
    )


def build_file_event_explanation(
    event: Any,
    *,
    kind: str,
    path: str,
    change: str = "modified",
    severity: Any,
    mitre_technique_id: Optional[str] = None,
    mitre_technique_name: Optional[str] = None,
) -> dict[str, Any]:
    """Explain a FIM file change or YARA match alert."""
    facts, unknowns = _event_bits(event, {})
    inferences: list[dict[str, Any]] = []
    _fact(facts, "file.path", path, "event")
    _fact(facts, "file.change", change if kind == "fim" else None, "event")
    _fact(facts, "detector", f"file-{kind}", "detector")
    _fact(facts, "rule.mitre_technique_id", mitre_technique_id, "detector")
    _fact(facts, "rule.mitre_technique_name", mitre_technique_name, "detector")
    if kind == "yara":
        rule_name = getattr(event, "process_name", None) or "unknown"
        _inference(
            inferences,
            f"YARA rule '{rule_name}' matched file path '{path}'.",
            kind="signature_match", rule_name=rule_name,
        )
        severity_rationale = (
            f"{normalize_severity(severity, default=SEV_HIGH)}: YARA match is declared HIGH "
            "by the file-event detector."
        )
        confidence_level = "medium"
        confidence_rationale = (
            "Medium: deterministic YARA rule match reported by the sensor; Brain did not "
            "re-scan the file bytes or verify the file signer."
        )
        _unknown(unknowns, "file.content", "file bytes were not re-scanned by Brain")
    else:
        _inference(
            inferences,
            f"File integrity monitoring reported '{change}' on '{path}' (MITRE {mitre_technique_id or 'unmapped'}).",
            kind="fim_change",
            change=change,
        )
        severity_rationale = (
            f"{normalize_severity(severity, default=SEV_MEDIUM)}: file change declared by FIM; "
            "MITRE technique is mapped from the path category."
        )
        confidence_level = "low"
        confidence_rationale = (
            "Low: FIM reports a file change without content, signer or causal process context."
        )
        _unknown(unknowns, "file.content", "file content and previous version were not compared by Brain")
    contributors = [{
        "kind": "detector",
        "id": f"file_{kind}",
        "severity": normalize_severity(severity, default=SEV_MEDIUM),
        "confidence": confidence_level,
        "description": f"{kind.upper()} detection on {path}"[:300],
    }]
    return build_explanation(
        facts=facts,
        inferences=inferences,
        unknowns=unknowns,
        severity=severity,
        severity_rationale=severity_rationale,
        confidence=confidence_level,
        confidence_rationale=confidence_rationale,
        contributors=contributors,
    )


def build_siem_explanation(
    evidence: dict[str, Any],
    *,
    severity: Any,
    confidence: Any,
) -> dict[str, Any]:
    """Explain a SIEM Sigma/correlation alert built from normalized log events."""
    evidence = evidence if isinstance(evidence, dict) else {}
    detector = str(evidence.get("detector") or "sigma")
    rule_id = str(evidence.get("rule_id") or "unknown")
    title = str(evidence.get("rule_title") or rule_id)
    facts: list[dict[str, Any]] = []
    unknowns: list[dict[str, Any]] = []
    inferences: list[dict[str, Any]] = []
    for key in (
        "source", "source_type", "event_id", "event_time", "hostname", "user",
        "src_ip", "dst_ip", "process_name", "message_excerpt",
    ):
        _fact(facts, f"event.{key}", evidence.get(key), "log")
    _fact(facts, "detector", detector, "detector")
    _fact(facts, "rule.id", rule_id, "detector")
    _fact(facts, "rule.title", title, "detector")
    _fact(facts, "rule.level", evidence.get("rule_level"), "detector")
    if evidence.get("observed") is not None:
        _fact(facts, "correlation.observed", evidence.get("observed"), "detector")
        _fact(facts, "correlation.window_seconds", evidence.get("window_seconds"), "detector")
        _fact(facts, "correlation.group", evidence.get("group_label"), "detector")
        _fact(facts, "correlation.source_event_ids", evidence.get("source_event_ids"), "log")
    for key in ("hostname", "event_id"):
        if evidence.get(key) is None:
            _unknown(unknowns, f"event.{key}", "not supplied by the log source")
    if evidence.get("src_ip") is None and evidence.get("dst_ip") is None:
        _unknown(unknowns, "event.ip_pair", "neither source nor destination IP is present in the normalized event")

    if detector == "correlation":
        _inference(
            inferences,
            (
                f"Correlation rule {rule_id} '{title}' matched: {evidence.get('observed')} "
                f"event(s) in {evidence.get('window_seconds')}s"
                + (f" for group '{evidence.get('group_label')}'" if evidence.get("group_label") else "")
                + "."
            ),
            kind="correlation",
            rule_id=rule_id,
        )
        severity_rationale = (
            f"{normalize_severity(severity, default=SEV_MEDIUM)}: correlation threshold met "
            f"({evidence.get('observed')} event(s) in {evidence.get('window_seconds')}s); "
            "severity is declared by the correlation rule."
        )
        confidence_rationale = (
            "Medium: deterministic correlation over normalized log events in the rule window; "
            "no analyst verification was performed."
        )
    else:
        _inference(
            inferences,
            (
                f"Sigma rule {rule_id} '{title}' matched the normalized log event"
                + (f" at level '{evidence.get('rule_level')}'" if evidence.get("rule_level") else "")
                + "."
            ),
            kind="rule_match",
            rule_id=rule_id,
        )
        severity_rationale = (
            f"{normalize_severity(severity, default=SEV_MEDIUM)}: Sigma rule level "
            f"'{evidence.get('rule_level') or 'unknown'}' mapped through the central severity scale."
        )
        confidence_rationale = (
            "Medium: deterministic Sigma match on normalized log fields; the raw source event "
            "was not manually verified."
        )
    contributors = [{
        "kind": "rule",
        "id": rule_id[:100],
        "severity": normalize_severity(severity, default=SEV_MEDIUM),
        "confidence": str(confidence or "medium").lower(),
        "description": title[:300],
    }]
    return build_explanation(
        facts=facts,
        inferences=inferences,
        unknowns=unknowns,
        severity=severity,
        severity_rationale=severity_rationale,
        confidence=confidence,
        confidence_rationale=confidence_rationale,
        contributors=contributors,
    )


def build_correlation_engine_explanation(
    event: Any,
    *,
    detector: str,
    event_type: str,
    severity: Any,
    description: str = "",
    correlation_facts: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Explain an endpoint correlation alert (brute force, lineage, beacon).

    The legacy correlation engine keeps aggregate counters in Redis: it does
    not retain the identifiers of the earlier events that reached the
    threshold. The explanation states that limit instead of inventing a list
    of source events.
    """
    detector_name = str(detector or "correlation").strip().lower() or "correlation"
    facts_in = correlation_facts if isinstance(correlation_facts, dict) else {}
    facts, unknowns = _event_bits(event, {})
    inferences: list[dict[str, Any]] = []
    _fact(facts, "detector", "endpoint-correlation", "detector")
    _fact(facts, "detector.kind", detector_name, "detector")
    _fact(facts, "rule.id", event_type, "detector")
    _fact(facts, "rule.description", description, "detector")
    for name, value in facts_in.items():
        _fact(facts, name, value, "detector")
    reason = str(facts_in.get("correlation.reason") or "")

    if detector_name == "bruteforce":
        _inference(
            inferences,
            (
                f"Correlation engine counted {facts_in.get('correlation.count')} failed "
                f"authentication event(s) within {facts_in.get('correlation.window_seconds')}s "
                f"for user '{getattr(event, 'user', None) or 'unknown'}'."
            ),
            kind="correlation",
            rule_id=event_type,
            observed=facts_in.get("correlation.count"),
            window_seconds=facts_in.get("correlation.window_seconds"),
        )
        severity_rationale = (
            f"{normalize_severity(severity, default=SEV_CRITICAL)}: declared by the "
            "brute-force correlation detector once the failure threshold is reached."
        )
    elif detector_name == "lineage":
        if reason == "suspicious_parent_child":
            _inference(
                inferences,
                (
                    f"Parent process '{getattr(event, 'parent_process_name', None) or 'unknown'}' "
                    f"spawned child '{getattr(event, 'process_name', None) or 'unknown'}'; "
                    "the pair is in the suspicious parent-child table."
                ),
                kind="correlation",
                rule_id=event_type,
            )
        else:
            _inference(
                inferences,
                (
                    f"Child process '{getattr(event, 'process_name', None) or 'unknown'}' "
                    "was spawned by a parent previously flagged as suspicious."
                ),
                kind="correlation",
                rule_id=event_type,
            )
        severity_rationale = (
            f"{normalize_severity(severity, default=SEV_HIGH)}: declared by the "
            "lineage correlation detector for the matched parent-child relationship."
        )
    elif detector_name == "beacon":
        _inference(
            inferences,
            (
                f"Connections to {facts_in.get('correlation.remote_host') or 'a public IP'} "
                f"occurred at regular intervals (average "
                f"{facts_in.get('correlation.avg_interval_s')}s, variance "
                f"{facts_in.get('correlation.variance')}), which the beacon detector "
                "treats as possible command-and-control traffic."
            ),
            kind="correlation",
            rule_id=event_type,
            observed=facts_in.get("correlation.samples"),
            window_seconds=facts_in.get("correlation.window_seconds"),
        )
        severity_rationale = (
            f"{normalize_severity(severity, default=SEV_HIGH)}: declared by the "
            "beacon correlation detector after the periodic-connection check passed."
        )
    else:
        _inference(
            inferences,
            f"Correlation detector '{detector_name}' emitted this alert.",
            kind="correlation",
            rule_id=event_type,
        )
        severity_rationale = (
            f"{normalize_severity(severity, default=SEV_MEDIUM)}: declared by the "
            "correlation detector."
        )

    _unknown(
        unknowns,
        "correlation.prior_event_ids",
        "correlation counters do not retain the identifiers of earlier contributing events",
    )
    confidence_rationale = (
        "Medium: deterministic aggregation of observed events; prior contributing "
        "events are represented by counters and were not independently re-read."
    )
    contributors = [{
        "kind": "detector",
        "id": f"correlation_{detector_name}",
        "severity": normalize_severity(severity, default=SEV_MEDIUM),
        "confidence": "medium",
        "description": (description or event_type or detector_name)[:300],
    }]
    return build_explanation(
        facts=facts,
        inferences=inferences,
        unknowns=unknowns,
        severity=severity,
        severity_rationale=severity_rationale,
        confidence="medium",
        confidence_rationale=confidence_rationale,
        contributors=contributors,
    )
