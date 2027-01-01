#!/usr/bin/env python3
"""Measure AP-127 detection quality on a frozen, labelled corpus.

The corpus is JSONL: each line has a ``label`` of ``malicious`` or ``benign``
and an ``event`` object accepted by the Brain's EventSchema. No malware is
executed; this reads recorded events. A production claim requires real
benign/malicious traffic and the operator's labelled corpus; the command can
run on a synthetic fixture for engine regression only.

The positional argument is either a labelled JSONL file or a corpus split
directory (``benign.jsonl`` + ``suspicious.jsonl`` in the corpus-v2 layout;
``malformed.jsonl`` rows are counted separately and not scored).

Run from the repository root with the Brain on PYTHONPATH:
    PYTHONPATH=aegis-brain .venv315/Scripts/python.exe \
      scripts/detection_quality_corpus.py corpus.jsonl --enforce
    PYTHONPATH=aegis-brain .venv315/Scripts/python.exe \
      scripts/detection_quality_corpus.py aegis-brain/tests/corpus/validation
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any


def _load_rows(path: Path) -> list[dict[str, Any]]:
    rows = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"invalid JSON on line {lineno}: {exc}") from exc
        label = row.get("label")
        event = row.get("event")
        if label not in {"malicious", "benign"} or not isinstance(event, dict):
            raise SystemExit(f"line {lineno}: label must be malicious|benign and event an object")
        row_out = {"label": label, "event": event}
        if isinstance(row.get("scenario"), str):
            row_out["scenario"] = row["scenario"]
        rows.append(row_out)
    if not rows:
        raise SystemExit("corpus is empty")
    return rows


def _load_split_dir(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Load the corpus-v2 split layout (benign.jsonl / suspicious.jsonl).

    The split files carry ``expect`` (rule ids), not ``label``; the label is
    the file itself (benign = negative, suspicious = malicious). Malformed
    rows are not valid events and are reported, never scored.
    """
    rows: list[dict[str, Any]] = []
    files: dict[str, Any] = {}
    digest = hashlib.sha256()
    for name, label in (("benign.jsonl", "benign"), ("suspicious.jsonl", "malicious")):
        part = path / name
        if not part.exists():
            raise SystemExit(f"missing {part}")
        raw = part.read_bytes()
        files[name] = {"lines": 0, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
        digest.update(name.encode() + b"\0" + hashlib.sha256(raw).digest())
        for lineno, line in enumerate(raw.decode("utf-8").splitlines(), 1):
            if not line.strip():
                continue
            row = json.loads(line)
            event = row.get("event")
            if not isinstance(event, dict):
                raise SystemExit(f"{name}:{lineno}: event must be an object")
            row_out = {"label": label, "event": event}
            if isinstance(row.get("scenario"), str):
                row_out["scenario"] = row["scenario"]
            rows.append(row_out)
            files[name]["lines"] += 1
    malformed = path / "malformed.jsonl"
    if malformed.exists():
        raw = malformed.read_bytes()
        files["malformed.jsonl"] = {
            "lines": sum(1 for x in raw.decode("utf-8").splitlines() if x.strip()),
            "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw),
        }
    if not rows:
        raise SystemExit("corpus split is empty")
    return rows, {"sha256": digest.hexdigest(), "files": files}


def _group_key(event: Any) -> str:
    hostname = str(getattr(event, "hostname", None) or "unknown")
    timestamp = getattr(event, "timestamp", None)
    day = timestamp.date().isoformat() if isinstance(timestamp, datetime) else "unknown"
    return f"{hostname}/{day}"


def _ratio(num: int, den: int) -> float:
    return num / den if den else 0.0


_RULE_FAMILIES = ("static", "sigma", "custom", "other")


def _rule_family(rule_id: str) -> str:
    rid = (rule_id or "").lower()
    if rid.startswith("aegis-s"):
        return "static"
    if "sigma" in rid:
        return "sigma"
    if rid.startswith("custom") or rid == "custom":
        return "custom"
    return "other"


def _sensor_quality(event: Any) -> str:
    quality = str(getattr(event, "quality", None) or "ok").strip().lower()
    if quality in {"", "ok", "none"}:
        return "ok"
    if quality.startswith("degraded") or "degraded" in quality:
        return "degraded_sensor"
    if "truncated" in quality or "missing" in quality or quality.startswith("incomplete"):
        return "incomplete_telemetry"
    return quality[:64]


def _row_dimensions(event: Any) -> dict[str, str]:
    os_name = str(getattr(event, "os", None) or "unknown")
    event_type = str(getattr(event, "event_type", None) or "").upper()
    has_flow = bool(getattr(event, "flow_sensor", None) or getattr(event, "flow_id", None)
                    or event_type in {"NETWORK_FLOW", "NETWORK_CONNECTION"})
    sensor_family = "network" if has_flow else os_name.lower()
    return {
        "os": os_name.lower(),
        "sensor_family": sensor_family,
        "sensor_quality": _sensor_quality(event),
    }


def _dimension_bucket() -> dict[str, int]:
    return {"tp": 0, "fn": 0, "fp": 0, "tn": 0}


def _finalize_dimension(stats: dict[str, dict[str, int]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, counts in sorted(stats.items()):
        tp, fp, tn = counts["tp"], counts["fp"], counts["tn"]
        positives = tp + fp
        negatives = fp + tn
        out[name] = {
            "samples": sum(counts.values()),
            **counts,
            "recall": round(_ratio(tp, tp + counts["fn"]), 4),
            "precision": round(_ratio(tp, positives), 4),
            "false_positive_rate": round(_ratio(fp, negatives), 4),
        }
    return out


async def _measure(rows: list[dict[str, Any]]) -> dict[str, Any]:
    from app.api.schemas.common import EventSchema
    from app.rules.heuristic_engine import HeuristicEngine

    engine = HeuristicEngine()
    groups: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
    benign_host_days: set[str] = set()
    rule_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"malicious_fired": 0, "benign_fired": 0}
    )
    severity_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"tp": 0, "fp": 0}
    )
    scenario_stats: dict[str, dict[str, Any]] = {}
    dimension_stats: dict[str, dict[str, dict[str, int]]] = {
        "os": defaultdict(_dimension_bucket),
        "sensor_family": defaultdict(_dimension_bucket),
        "sensor_quality": defaultdict(_dimension_bucket),
    }
    rule_family_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"malicious_triggered": 0, "benign_triggered": 0}
    )
    results = []
    for row in rows:
        event = EventSchema(**row["event"])
        result = await engine.analyze(event)
        detected = bool(result.is_threat)
        malicious = row["label"] == "malicious"
        outcome = "tp" if malicious and detected else "fn" if malicious else "fp" if detected else "tn"
        host_day = _group_key(event)
        groups[host_day][outcome] += 1
        if not malicious:
            benign_host_days.add(host_day)
        if detected:
            severity_stats[result.severity][outcome] += 1
        dimensions = _row_dimensions(event)
        for dim_name, dim_value in dimensions.items():
            dimension_stats[dim_name][dim_value][outcome] += 1
        rule_ids = []
        for triggered in getattr(result, "triggered_rules", []):
            rule_id = getattr(triggered, "rule_id", "unknown") or "unknown"
            rule_ids.append(rule_id)
            key = "malicious_fired" if malicious else "benign_fired"
            rule_stats[rule_id][key] += 1
            family_key = "malicious_triggered" if malicious else "benign_triggered"
            rule_family_stats[_rule_family(rule_id)][family_key] += 1
        scenario = row.get("scenario")
        if scenario:
            stats = scenario_stats.setdefault(
                scenario, {"label": row["label"], "rows": 0, "detected_rows": 0,
                          "rules": set()}
            )
            stats["rows"] += 1
            if detected:
                stats["detected_rows"] += 1
            stats["rules"].update(rule_ids)
        results.append({
            "label": row["label"],
            "scenario": scenario,
            "detected": detected,
            "outcome": outcome,
            "host_day": host_day,
            "severity": result.severity if detected else "NONE",
            "rules": sorted(set(rule_ids)),
            "dimensions": dimensions,
        })
    totals = {key: sum(group[key] for group in groups.values()) for key in ("tp", "fn", "fp", "tn")}
    positives = totals["tp"] + totals["fp"]
    negatives = totals["fp"] + totals["tn"]
    recall = _ratio(totals["tp"], totals["tp"] + totals["fn"])
    fpr = _ratio(totals["fp"], negatives)
    precision = _ratio(totals["tp"], positives)
    specificity = _ratio(totals["tn"], totals["tn"] + totals["fp"])
    f1 = _ratio(2 * precision * recall, precision + recall)
    denom = ((totals["tp"] + totals["fp"]) * (totals["tp"] + totals["fn"]) *
             (totals["tn"] + totals["fp"]) * (totals["tn"] + totals["fn"]))
    mcc = ((totals["tp"] * totals["tn"] - totals["fp"] * totals["fn"]) / denom ** 0.5) if denom else 0.0
    per_rule = {}
    for rule_id, counts in sorted(rule_stats.items()):
        tp_rule = counts["malicious_fired"]
        fp_rule = counts["benign_fired"]
        rule_positives = tp_rule + fp_rule
        per_rule[rule_id] = {
            "malicious_fired": tp_rule,
            "benign_fired": fp_rule,
            "precision": round(_ratio(tp_rule, rule_positives), 4),
            "true_positive_share": round(_ratio(tp_rule, totals["tp"]), 4),
            "false_positive_rate_on_benign": round(_ratio(fp_rule, max(1, totals["tn"] + totals["fp"])), 4),
        }
    host_days = len(benign_host_days)
    scenarios = {
        name: {
            "label": stats["label"],
            "rows": stats["rows"],
            "detected_rows": stats["detected_rows"],
            "rules": sorted(stats["rules"]),
        }
        for name, stats in sorted(scenario_stats.items())
    }
    detected_scenarios = sum(1 for stats in scenarios.values()
                            if stats["label"] == "malicious" and stats["detected_rows"] > 0)
    malicious_scenarios = sum(1 for stats in scenarios.values() if stats["label"] == "malicious")
    benign_scenarios = sum(1 for stats in scenarios.values() if stats["label"] == "benign")
    per_rule_family = {
        family: {
            **counts,
            "precision": round(_ratio(counts["malicious_triggered"],
                                      counts["malicious_triggered"] + counts["benign_triggered"]), 4),
        }
        for family, counts in sorted(rule_family_stats.items())
    }
    return {
        "schema": "aegis-detection-quality-corpus-v1",
        "samples": len(rows),
        "metrics": {
            **totals,
            "recall": round(recall, 4),
            "false_negative_rate": round(1.0 - recall, 4),
            "false_positive_rate": round(fpr, 4),
            "precision": round(precision, 4),
            "specificity": round(specificity, 4),
            "f1": round(f1, 4),
            "mcc": round(mcc, 4),
            "benign_host_days": host_days,
            "false_positives_per_host_day": round(_ratio(totals["fp"], host_days), 4),
            "false_negatives_per_host_day": round(_ratio(totals["fn"], host_days), 4),
            "scenarios_total": len(scenarios),
            "malicious_scenarios": malicious_scenarios,
            "benign_scenarios": benign_scenarios,
            "scenarios_detected": detected_scenarios,
            "scenario_detection_rate": round(_ratio(detected_scenarios, malicious_scenarios), 4),
        },
        "severity_breakdown": {level: dict(counts) for level, counts in sorted(severity_stats.items())},
        "dimensions": {
            name: _finalize_dimension(stats) for name, stats in dimension_stats.items()
        },
        "per_rule": per_rule,
        "per_rule_family": per_rule_family,
        "scenarios": scenarios,
        "host_day": dict(groups),
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--min-recall", type=float, default=0.95)
    parser.add_argument("--max-fpr", type=float, default=0.05)
    parser.add_argument("--enforce", action="store_true",
                        help="exit 1 when a threshold is not met")
    parser.add_argument("--no-results", action="store_true",
                        help="omit per-row results from the JSON report (summary only)")
    args = parser.parse_args()
    if args.corpus.is_dir():
        rows, corpus_meta = _load_split_dir(args.corpus)
        report = asyncio.run(_measure(rows))
        report["corpus_sha256"] = corpus_meta["sha256"]
        report["corpus_files"] = corpus_meta["files"]
    else:
        raw = args.corpus.read_bytes()
        report = asyncio.run(_measure(_load_rows(args.corpus)))
        report["corpus_sha256"] = hashlib.sha256(raw).hexdigest()
    report["corpus"] = str(args.corpus)
    report["thresholds"] = {"min_recall": args.min_recall, "max_fpr": args.max_fpr}
    if args.no_results:
        report.pop("results", None)
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.json_out:
        args.json_out.write_text(text, encoding="utf-8")
    print(text, end="")
    metrics = report["metrics"]
    failed = metrics["recall"] < args.min_recall or metrics["false_positive_rate"] > args.max_fpr
    if failed and args.enforce:
        print("AP-127 gate FAILED", file=sys.stderr)
        return 1
    if failed:
        print("AP-127 gate would fail; rerun with --enforce for a blocking check", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
