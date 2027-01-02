"""Kraken dynamic assessment layer.

Turns raw provider evidence (CAPEv2 report or native guest observations) into
an explicit, explainable verdict with a confidence level, separates static
artifact signatures from observed behaviour, and fuses the result with the
static triage in a hybrid assessment.

This module never executes a sample and never replaces the provider's raw
score: it records that score as evidence and states any verdict adjustment.
"""
from __future__ import annotations

import math
from typing import Any

DYNAMIC_ASSESSMENT_ID = "kraken-dynamic-assessment-v1"
DYNAMIC_ASSESSMENT_VERSION = "1.0"
HYBRID_ASSESSMENT_ID = "kraken-hybrid-assessment-v1"
HYBRID_ASSESSMENT_VERSION = "1.0"

_ARTIFACT_CATEGORIES = frozenset({"static", "packer"})
_ARTIFACT_NAME_PREFIXES = ("static_pe_", "pe_")
_ARTIFACT_EXACT_NAMES = frozenset({"invalid_authenticode_signature"})
_VALID_VERDICTS = frozenset({"malicious", "suspicious", "unknown", "benign"})
_CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}


def _finite_float(value: Any) -> float | None:
    """Return a finite number, or None for non-numeric/NaN/Infinity values."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def _int_value(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) else default
    if isinstance(value, str):
        try:
            number = float(value.strip())
        except (ValueError, OverflowError):
            return default
        if not math.isfinite(number):
            return default
        return int(number)
    return default


def _clean_categories(value: Any, limit: int = 12) -> list[str]:
    raw = value if isinstance(value, list) else ([value] if isinstance(value, str) else [])
    out: list[str] = []
    for item in raw:
        text = str(item or "").strip().lower()[:64]
        if text and text not in out:
            out.append(text)
        if len(out) >= limit:
            break
    return out


def classify_signature_item(item: dict[str, Any]) -> dict[str, Any]:
    """Classify one provider signature as artifact-only or behavioral."""
    categories = _clean_categories(item.get("categories"))
    name = str(item.get("action") or item.get("name") or "").strip().lower()
    alert = item.get("alert") is True
    # An explicit provider alert is never discarded as a static artifact,
    # even when the name or category also looks like a PE/packer check.
    artifact_only = not alert and (
        any(category in _ARTIFACT_CATEGORIES for category in categories)
        or name in _ARTIFACT_EXACT_NAMES
        or any(name.startswith(prefix) for prefix in _ARTIFACT_NAME_PREFIXES)
    )
    severity = _int_value(item.get("severity"), 0)
    confidence_raw = item.get("confidence")
    confidence = _int_value(confidence_raw, 0) if confidence_raw is not None else None
    return {
        "artifact_only": artifact_only,
        "behavioral": not artifact_only,
        "severity": severity,
        "confidence": confidence,
        "alert": alert,
        "categories": categories,
    }


def _confidence_from_score(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def assess_dynamic_evidence(
    *,
    source: str,
    raw_verdict: str,
    raw_malscore: float | None,
    score: int,
    score_available: bool,
    machine_status: str | None,
    machine_failed: bool,
    process_count: int,
    signature_items: list[dict[str, Any]],
    signature_categories: dict[str, int] | None = None,
    behavior_counts: dict[str, int] | None = None,
    commands_count: int = 0,
    dns_count: int = 0,
    network_count: int = 0,
    mitre_count: int = 0,
    api_call_count: int = 0,
) -> dict[str, Any]:
    """Build the Kraken dynamic assessment from normalized provider evidence."""
    base = str(raw_verdict or "unknown").strip().lower()
    if base not in _VALID_VERDICTS:
        base = "unknown"
    raw_malscore_value = _finite_float(raw_malscore)
    execution_observed = process_count > 0
    artifact_count = 0
    behavioral_count = 0
    behavioral_medium = 0
    behavioral_high = 0
    for item in signature_items:
        if not isinstance(item, dict):
            continue
        info = classify_signature_item(item)
        if info["artifact_only"]:
            artifact_count += 1
        else:
            behavioral_count += 1
            if info["alert"] or info["severity"] >= 3:
                behavioral_high += 1
            elif info["severity"] >= 2:
                behavioral_medium += 1

    verdict = base
    adjustment: str | None = None
    if machine_failed and not execution_observed:
        if base != "unknown":
            adjustment = f"{base}->unknown"
        verdict = "unknown"
    elif source == "capev2":
        if base in ("benign", "unknown") and score_available:
            if behavioral_high > 0 or behavioral_medium > 0:
                if base != "suspicious":
                    verdict = "suspicious"
                    adjustment = f"{base}->suspicious"
            elif (
                base == "unknown"
                and execution_observed
                and raw_malscore_value is not None
                and 0.0 <= raw_malscore_value < 3.0
            ):
                # The raw CAPE score is in the unknown band and all recorded
                # signatures are low-severity or static-artifact checks. With
                # an observed process and a non-failed guest the behavioral
                # evidence supports no-threat findings rather than "unknown".
                verdict = "benign"
                adjustment = "unknown->benign"

    confidence_score = 0
    reasons: list[str] = []
    if score_available:
        confidence_score += 10
        reasons.append("numeric provider score available (+10)")
    if execution_observed:
        confidence_score += 20
        reasons.append(f"{process_count} process(es) observed in the guest (+20)")
    else:
        confidence_score -= 15
        reasons.append("no process observed in the guest (-15)")
    if machine_failed:
        penalty = 10 if execution_observed else 25
        confidence_score -= penalty
        reasons.append(f"guest machine status '{machine_status}' (-{penalty})")
    else:
        confidence_score += 10
        reasons.append("guest machine not reported failed (+10)")
    if behavioral_high:
        confidence_score += 30
        reasons.append(f"{behavioral_high} high-severity behavioral signature(s) (+30)")
    elif behavioral_medium:
        confidence_score += 15
        reasons.append(f"{behavioral_medium} medium-severity behavioral signature(s) (+15)")
    elif behavioral_count:
        confidence_score += 5
        reasons.append(f"{behavioral_count} low-severity behavioral signature(s) (+5)")
    if artifact_count and not behavioral_count:
        confidence_score -= 10
        reasons.append("only static-artifact signatures (-10)")
    elif artifact_count:
        reasons.append(f"{artifact_count} static-artifact signature(s) kept as evidence, not behavioral proof")

    extra = 0
    if commands_count:
        extra += 5
        reasons.append("executed command line(s) observed (+5)")
    behavior = behavior_counts or {}
    writes = sum(
        _int_value(behavior.get(key), 0)
        for key in (
            "files_written", "files_deleted", "registry_keys_written",
            "registry_keys_deleted", "services_created", "services_started",
            "mutexes",
        )
    )
    if writes:
        extra += 5
        reasons.append("file/registry/service/mutex activity observed (+5)")
    if api_call_count:
        extra += 5
        reasons.append(f"{api_call_count} API call(s) recorded (+5)")
    if dns_count or network_count:
        extra += 3
        reasons.append("network/DNS evidence recorded (+3)")
    if mitre_count:
        extra += 5
        reasons.append(f"{mitre_count} ATT&CK technique(s) mapped (+5)")
    extra = min(20, extra)
    if extra:
        confidence_score += extra
    confidence_score = max(0, min(100, confidence_score))
    confidence = _confidence_from_score(confidence_score)

    explanation: list[str] = []
    if adjustment == "unknown->benign":
        explanation.append(
            "Kraken assessment adjusted the verdict from unknown to benign: a process was observed, "
            "the guest did not report a failed state, and no medium/high-severity behavioral signature "
            "was recorded; the raw score came from static-artifact or low-severity signatures."
        )
    elif adjustment == "benign->unknown":
        explanation.append(
            "CAPEv2 malscore 0 with zero observed processes and a failed guest does not demonstrate "
            "benign behaviour; verdict is unknown."
        )
    elif adjustment and adjustment.endswith("->suspicious"):
        explanation.append(
            f"Kraken assessment raised the verdict from {base} to suspicious because "
            f"{behavioral_high + behavioral_medium} medium/high-severity behavioral signature(s) were recorded."
        )
    elif adjustment and adjustment.endswith("->unknown"):
        explanation.append(
            f"Guest machine status '{machine_status}' with no observed process overrides the raw "
            f"'{base}' mapping: absence of completed execution is not a safety verdict."
        )
    if behavioral_count or artifact_count:
        explanation.append(
            f"Signature split: {behavioral_count} behavioral ({behavioral_medium} medium, "
            f"{behavioral_high} high/or alert) and {artifact_count} static-artifact-only."
        )

    limits = [
        "Kraken dynamic assessment is derived from provider evidence and explicit rules; it is not an "
        "antivirus or safety verdict",
    ]
    if not execution_observed:
        limits.append("no process was observed in the guest: absence of activity is not proof of safety")
    if machine_failed:
        limits.append(
            f"the guest machine reported '{machine_status}': the run may be incomplete (provider timeout or failure)"
        )
    if artifact_count:
        limits.append(
            "static-artifact signatures (PE metadata, packer, Authenticode) are kept as evidence but are not "
            "treated as behavioral execution proof"
        )
    limits.append(
        "one guest run only; sandbox-aware samples can hide behaviour and no guest Aegis telemetry is connected"
    )

    return {
        "methodology": {
            "id": DYNAMIC_ASSESSMENT_ID,
            "version": DYNAMIC_ASSESSMENT_VERSION,
            "source": source,
            "not_antivirus_verdict": True,
            "adjustment": adjustment,
        },
        "verdict": verdict,
        "raw_verdict": base,
        "adjusted": adjustment,
        "score": score if score_available else None,
        "raw_malscore": raw_malscore_value,
        "score_available": bool(score_available),
        "confidence": confidence,
        "confidence_score": confidence_score,
        "confidence_reasons": reasons,
        "execution": {
            "observed": execution_observed,
            "process_count": process_count,
            "machine_status": machine_status,
            "machine_failed": bool(machine_failed),
        },
        "signatures": {
            "total": len([item for item in signature_items if isinstance(item, dict)]),
            "behavioral": behavioral_count,
            "behavioral_medium": behavioral_medium,
            "behavioral_high": behavioral_high,
            "artifact_only": artifact_count,
            "categories": dict(sorted((signature_categories or {}).items())),
        },
        "behavior": {
            "counts": dict(behavior or {}),
            "commands": commands_count,
            "dns_records": dns_count,
            "network_items": network_count,
            "mitre_techniques": mitre_count,
            "api_calls": api_call_count,
        },
        "explanation": explanation,
        "limits": limits,
        "not_safety_verdict": True,
    }


def _max_confidence(*values: str | None) -> str:
    best = "low"
    for value in values:
        if _CONFIDENCE_ORDER.get(str(value or "low").lower(), 0) > _CONFIDENCE_ORDER[best]:
            best = str(value).lower()
    return best


def build_hybrid_assessment(
    *,
    static_verdict: str | None,
    static_score: int | None,
    static_band: str | None,
    detonation_status: str | None,
    dynamic_verdict: str | None,
    dynamic_assessment: dict[str, Any] | None = None,
    dynamic_score: int | None = None,
) -> dict[str, Any]:
    """Fuse static triage verdict with the dynamic assessment.

    Hybrid verdicts use ``malicious | suspicious | unknown | benign``. Static
    indicators never disappear when the dynamic run is missing, failed, or
    benign; a clean static result never becomes benign unless the dynamic run
    observed real execution without medium/high behavioral signals.

    When ``dynamic_assessment`` is present, its assessed verdict is
    authoritative: a stale or inconsistent ``dynamic_verdict`` from the
    caller must not override a fail-closed assessment adjustment.
    """
    assessment = dynamic_assessment if isinstance(dynamic_assessment, dict) else {}
    dyn_conf = str(assessment.get("confidence") or "low").lower()
    if dyn_conf not in _CONFIDENCE_ORDER:
        dyn_conf = "low"
    assessed_verdict = str(assessment.get("verdict") or "").strip().lower()
    if assessed_verdict in _VALID_VERDICTS:
        dyn_verdict = assessed_verdict
    else:
        dyn_verdict = str(dynamic_verdict or "unknown").strip().lower()
    if dyn_verdict not in _VALID_VERDICTS:
        dyn_verdict = "unknown"
    execution = assessment.get("execution") if isinstance(assessment.get("execution"), dict) else {}
    execution_observed = execution.get("observed") is True
    completed = detonation_status == "completed"
    static_detected = static_verdict == "indicators_observed"
    static_clean = static_verdict == "no_indicators_in_declared_checks"
    static_band_value = str(static_band or "").lower()
    static_strong = static_band_value in ("high", "critical")

    reasons: list[str] = []
    limits: list[str] = []
    if not completed:
        if static_detected:
            verdict = "suspicious"
            confidence = "low"
            reasons.append("static indicators observed; dynamic run did not complete")
        else:
            verdict = "unknown"
            confidence = "low"
            reasons.append("dynamic run did not complete and static checks are not a safety verdict")
        limits.append("dynamic evidence incomplete or unavailable")
    elif dyn_verdict == "malicious":
        verdict = "malicious"
        confidence = _max_confidence(dyn_conf, "high" if static_detected else "medium")
        reasons.append("dynamic assessment is malicious")
        if static_detected:
            reasons.append("static indicators corroborate the dynamic verdict")
    elif dyn_verdict == "suspicious":
        verdict = "suspicious"
        if static_detected and dyn_conf == "high":
            confidence = "high"
        elif static_detected or dyn_conf in ("high", "medium"):
            confidence = "medium"
        else:
            confidence = "low"
        reasons.append("dynamic assessment is suspicious")
        if static_detected:
            reasons.append("static indicators corroborate the dynamic verdict")
    elif dyn_verdict == "benign":
        if static_detected:
            verdict = "suspicious"
            confidence = "medium"
            reasons.append(
                "static indicators remain despite a dynamic benign assessment; static evidence is not erased"
            )
            limits.append("static and dynamic disagree: review the static findings and guest coverage")
        elif static_clean or static_verdict in (None, ""):
            if execution_observed:
                verdict = "benign"
                confidence = "medium"
                reasons.append("static checks were clean and the guest observed process execution without medium/high behavioral signals")
                limits.append("benign here means no threat indicator in this run; it is not a guarantee of safety")
            else:
                verdict = "unknown"
                confidence = "low"
                reasons.append("dynamic verdict is benign but no process was observed; absence of activity is not proof of safety")
        else:
            verdict = "unknown"
            confidence = "low"
            reasons.append("static verdict is inconclusive")
    else:
        if static_detected:
            verdict = "suspicious"
            confidence = "medium" if static_strong else "low"
            reasons.append("static indicators observed while the dynamic assessment is unknown")
            limits.append("dynamic evidence did not resolve the static indicators")
        else:
            verdict = "unknown"
            confidence = "low"
            reasons.append("no static indicator and no resolved dynamic verdict")

    explanation = list(reasons)
    if static_verdict is not None:
        explanation.append(
            f"Static source: verdict={static_verdict}, score={static_score if static_score is not None else 'not scored'}, "
            f"band={static_band or 'not_assessed'}."
        )
    explanation.append(
        f"Dynamic source: status={detonation_status or 'unknown'}, verdict={dyn_verdict}, "
        f"confidence={dyn_conf}, execution_observed={str(execution_observed).lower()}"
        + (f", score={dynamic_score}" if dynamic_score is not None else "")
        + "."
    )
    if not limits:
        limits.append("hybrid assessment is a lab decision aid, not an antivirus or safety guarantee")
    dynamic_confidence_score = _int_value(assessment.get("confidence_score"), 0)
    if confidence == "high":
        hybrid_confidence_score = max(70, min(100, dynamic_confidence_score or 85))
    elif confidence == "medium":
        hybrid_confidence_score = min(69, max(dynamic_confidence_score, 55))
    else:
        hybrid_confidence_score = min(35, max(dynamic_confidence_score, 20))
    return {
        "methodology": {
            "id": HYBRID_ASSESSMENT_ID,
            "version": HYBRID_ASSESSMENT_VERSION,
            "not_antivirus_verdict": True,
        },
        "verdict": verdict,
        "confidence": confidence,
        "confidence_score": hybrid_confidence_score,
        "static": {
            "verdict": static_verdict,
            "score": static_score,
            "band": static_band,
        },
        "dynamic": {
            "status": detonation_status,
            "verdict": dyn_verdict,
            "raw_verdict": assessment.get("raw_verdict"),
            "confidence": dyn_conf,
            "score": dynamic_score,
            "execution_observed": execution_observed,
            "adjusted": assessment.get("adjusted"),
        },
        "signals": reasons,
        "explanation": explanation,
        "limits": limits,
        "not_safety_verdict": True,
    }
