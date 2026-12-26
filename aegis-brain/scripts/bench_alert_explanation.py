#!/usr/bin/env python3
"""Pure microbenchmark for the additive alert explanation payload.

This measures only the in-process cost of ``build_evidence`` +
``build_static_explanation`` + JSON encoding on one synthetic static-rule
alert. It does not start Brain, PostgreSQL, Redis, FastAPI, a worker, or any
network client, and it is not a measurement of whole-stack throughput or RSS.

The procedure is intentionally small and repeatable; run it only in a
non-concurrent window, then record the JSON summary with the host/Python
version. Defaults match the historical procedure: 20 000 alerts per sample,
7 repetitions per mode, 200 warm-up alerts per mode, alternating mode order,
and 300 retained evidence objects for ``tracemalloc``.

Example:
    .venv315/Scripts/python.exe aegis-brain/scripts/bench_alert_explanation.py
    .venv315/Scripts/python.exe aegis-brain/scripts/bench_alert_explanation.py \
        --alerts 5000 --repeat 5 --json-out docs/benchmarks/5.0/raw/bench-explanation.json
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.rules.rule_definitions import RuleResult  # noqa: E402
from app.services.alert_explanation import (  # noqa: E402
    build_static_explanation,
    score_static_rules,
)
from app.services.detection_context import build_evidence  # noqa: E402


def _sample():
    event = SimpleNamespace(
        event_type="PROCESS_CREATED",
        timestamp=datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc),
        agent_id="bench-agent",
        hostname="bench-pc",
        pid=4242,
        process_name="powershell.exe",
        process_path=r"C:\Temp\powershell.exe",
        parent_process_name="winword.exe",
        user="alice",
        command_line="powershell -enc AAAA",
        signature="unsigned:0x800b0100",
        publisher=None,
        file_hash=None,
        quality="ok",
        provenance="bench",
        sampling=None,
    )
    rule = RuleResult(
        triggered=True,
        rule_id="AEGIS-S003",
        version="1.0",
        severity="HIGH",
        confidence="high",
        description="Encoded PowerShell command",
        mitre_technique_id="T1059.001",
    )
    ctx = {"prevalence": {"seen_count": 4}}
    total, overall, best = score_static_rules([rule])
    return event, [rule], ctx, total, overall, best


def _build_one(with_explanation: bool):
    event, rules, ctx, total, overall, best = _SAMPLE
    evidence = build_evidence(event, rules, ctx)
    if with_explanation:
        evidence["explanation"] = build_static_explanation(
            event, rules, ctx, overall, total, best,
        )
    blob = json.dumps(evidence, separators=(",", ":"), default=str)
    return evidence, blob


def _measure_mode(with_explanation: bool, alerts: int) -> dict:
    wall_start = time.perf_counter()
    cpu_start = time.process_time()
    payload_bytes = 0
    for _ in range(alerts):
        _, blob = _build_one(with_explanation)
        payload_bytes += len(blob.encode("utf-8"))
    cpu_s = time.process_time() - cpu_start
    wall_s = time.perf_counter() - wall_start
    return {
        "wall_ms_per_alert": (wall_s * 1000.0) / alerts,
        "cpu_ms_per_alert": (cpu_s * 1000.0) / alerts,
        "payload_bytes_per_alert": payload_bytes / alerts,
    }


def _warmup(alerts: int) -> None:
    for mode in (False, True):
        for _ in range(alerts):
            _build_one(mode)


def _measure_memory(with_explanation: bool, alerts: int) -> dict:
    tracemalloc.start()
    try:
        base_current, _ = tracemalloc.get_traced_memory()
        retained = []
        for _ in range(alerts):
            evidence, _ = _build_one(with_explanation)
            retained.append(evidence)
        current, peak = tracemalloc.get_traced_memory()
        # Keep the list alive through the measurement; clear it before stop.
        count = len(retained)
        retained.clear()
        return {
            "alerts": alerts,
            "retained_kib_per_alert": ((current - base_current) / 1024.0) / count,
            "peak_kib_total": peak / 1024.0,
        }
    finally:
        tracemalloc.stop()


def _summarize(values: list[float]) -> dict:
    return {
        "median": statistics.median(values),
        "min": min(values),
        "max": max(values),
    }


def run(alerts: int, repeat: int, warmup: int, memory_alerts: int) -> dict:
    if alerts < 1 or repeat < 1 or warmup < 0 or memory_alerts < 1:
        raise ValueError("alerts/repeat/memory-alerts must be positive; warmup >= 0")
    _warmup(warmup)
    samples: dict[str, list[dict]] = {"without": [], "with": []}
    for index in range(repeat):
        order = ("without", "with") if index % 2 == 0 else ("with", "without")
        for mode in order:
            samples[mode].append(_measure_mode(mode == "with", alerts))

    result_modes = {}
    for mode, rows in samples.items():
        result_modes[mode] = {
            "wall_ms_per_alert": _summarize(
                [row["wall_ms_per_alert"] for row in rows],
            ),
            "cpu_ms_per_alert": _summarize(
                [row["cpu_ms_per_alert"] for row in rows],
            ),
            "payload_bytes_per_alert": _summarize(
                [row["payload_bytes_per_alert"] for row in rows],
            ),
            "memory": _measure_memory(mode == "with", memory_alerts),
        }
    return {
        "procedure": {
            "alerts_per_sample": alerts,
            "repetitions_per_mode": repeat,
            "warmup_per_mode": warmup,
            "memory_alerts": memory_alerts,
            "alternating_order": True,
            "scope": "pure build_evidence + build_static_explanation + json.dumps; no DB/Redis/HTTP/stack",
        },
        "modes": result_modes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alerts", type=int, default=20000)
    parser.add_argument("--repeat", type=int, default=7)
    parser.add_argument("--warmup", type=int, default=200)
    parser.add_argument("--memory-alerts", type=int, default=300)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    global _SAMPLE
    _SAMPLE = _sample()
    result = run(args.alerts, args.repeat, args.warmup, args.memory_alerts)
    text = json.dumps(result, indent=2, sort_keys=True)
    print(text)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text + "\n", encoding="utf-8")
    return 0


_SAMPLE = None

if __name__ == "__main__":
    raise SystemExit(main())
