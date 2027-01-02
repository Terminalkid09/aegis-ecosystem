"""Re-normalize saved CAPEv2 benchmark reports with the current Kraken code.

The live adapter results captured during the benchmark run are kept untouched
in ``cape-live/<sample>/adapter-result.json``; this script reads the saved raw
``cape-report.json`` files and writes ``renormalized-result.json`` plus an
aggregate ``post-run-renormalization.json`` so the settled normalization
behaviour can be compared with the captured run.

Usage (from ``services/kraken``):
    python scripts/k5_renormalize_cape_evidence.py --dir ../../docs/benchmarks/5.0/raw/file-analysis-2026-12-31
"""
from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.services.detonation import normalize_cape_report  # noqa: E402
from app.services.dynamic_assessment import build_hybrid_assessment  # noqa: E402


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", required=True)
    args = parser.parse_args()
    base = Path(args.dir)
    live_dir = base / "cape-live"
    static_by_id: dict[str, dict[str, Any]] = {}
    static_path = base / "static-results.json"
    if static_path.is_file():
        static_payload = _load(static_path)
        for item in static_payload.get("samples") or []:
            if isinstance(item, dict) and item.get("id"):
                static_by_id[str(item["id"])] = item
    rows: list[dict[str, Any]] = []
    for sample_dir in sorted(path for path in live_dir.iterdir() if path.is_dir()):
        report_path = sample_dir / "cape-report.json"
        report_gz_path = sample_dir / "cape-report.json.gz"
        adapter_path = sample_dir / "adapter-result.json"
        if not adapter_path.is_file() or not (report_path.is_file() or report_gz_path.is_file()):
            continue
        if report_path.is_file():
            report = _load(report_path)
        else:
            report = json.loads(gzip.decompress(report_gz_path.read_bytes()).decode("utf-8"))
        captured = _load(adapter_path)
        expected_sha = str(captured.get("sample_sha256") or captured.get("sha256") or "")
        run_id = str(captured.get("run_id") or "") or None
        normalized = normalize_cape_report(report, expected_sha, task_id=run_id)
        static_row = static_by_id.get(sample_dir.name, {})
        normalized["hybrid_assessment"] = build_hybrid_assessment(
            static_verdict=str(static_row.get("verdict")) if static_row.get("verdict") else None,
            static_score=static_row.get("risk_score") if isinstance(static_row.get("risk_score"), int) else None,
            static_band=str(static_row.get("risk_band")) if static_row.get("risk_band") else None,
            detonation_status="completed",
            dynamic_verdict=normalized.get("verdict"),
            dynamic_assessment=normalized.get("assessment"),
            dynamic_score=normalized.get("score"),
        )
        normalized["captured_adapter_verdict"] = captured.get("verdict")
        normalized["captured_adapter_score"] = captured.get("score")
        normalized["captured_machine_status"] = captured.get("machine_status")
        (sample_dir / "renormalized-result.json").write_text(
            json.dumps(normalized, indent=2) + "\n", encoding="utf-8"
        )
        rows.append({
            "id": sample_dir.name,
            "run_id": run_id,
            "captured_verdict": captured.get("verdict"),
            "captured_score": captured.get("score"),
            "verdict": normalized.get("verdict"),
            "raw_verdict": normalized.get("raw_verdict"),
            "confidence": normalized.get("confidence"),
            "confidence_score": normalized.get("confidence_score"),
            "adjusted": (normalized.get("assessment") or {}).get("adjusted"),
            "hybrid_verdict": (normalized.get("hybrid_assessment") or {}).get("verdict"),
            "hybrid_confidence": (normalized.get("hybrid_assessment") or {}).get("confidence"),
            "score": normalized.get("score"),
            "malscore": normalized.get("malscore"),
            "score_available": normalized.get("score_available"),
            "machine_status": normalized.get("machine_status"),
            "signature_count": normalized.get("signature_count"),
            "behavioral_signature_count": (normalized.get("assessment") or {}).get("signatures", {}).get("behavioral"),
            "artifact_signature_count": (normalized.get("assessment") or {}).get("signatures", {}).get("artifact_only"),
            "process_tree_count": len(normalized.get("process_tree") or []),
            "dns_history_count": len(normalized.get("dns_history") or []),
            "behavior_count": len(normalized.get("behavior") or []),
            "mitre_count": len(normalized.get("mitre") or []),
            "commands_count": len(normalized.get("commands") or []),
            "api_call_count": normalized.get("api_call_count"),
            "verdict_changed": captured.get("verdict") != normalized.get("verdict"),
            "verdict_reason": normalized.get("verdict_reason"),
        })
    payload = {
        "schema": "kraken.file_benchmark.renormalization.v1",
        "source": str(live_dir),
        "note": (
            "Raw reports captured live; normalization re-evaluated with the current "
            "Kraken code after the benchmark run. Captured adapter-result.json files "
            "are unchanged."
        ),
        "samples": rows,
    }
    (base / "post-run-renormalization.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
