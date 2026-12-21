#!/usr/bin/env python3
"""AP-127 detection-quality gate with corpus provenance enforcement.

Wraps ``detection_quality_corpus.py`` and refuses a production claim unless
the corpus SHA-256 matches the operator's declared digest and the label
provenance (who labelled it, by what rule) is recorded. A synthetic/lab corpus
is still measurable with ``--lab-only``; its report is explicitly marked
``production_claim: false``.

Exit codes: 0 = gate passed/measurement complete, 1 = threshold failed with
``--enforce``, 2 = missing provenance, checksum mismatch or invalid corpus.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT / "aegis-brain"))
from detection_quality_corpus import _load_rows, _load_split_dir, _measure


def _load(corpus: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if corpus.is_dir():
        return _load_split_dir(corpus)
    raw = corpus.read_bytes()
    return _load_rows(corpus), {"sha256": hashlib.sha256(raw).hexdigest(), "files": None}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--expected-sha256", default=None,
                        help="operator-declared SHA-256 of the labelled corpus")
    parser.add_argument("--label-source", default=None,
                        help="who produced the labels (required for production)")
    parser.add_argument("--label-rule", default=None,
                        help="labelling rule or rubric (required for production)")
    parser.add_argument("--lab-only", action="store_true",
                        help="synthetic/lab corpus: never a production claim")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--min-recall", type=float, default=0.95)
    parser.add_argument("--max-fpr", type=float, default=0.05)
    parser.add_argument("--enforce", action="store_true")
    args = parser.parse_args(argv)

    if not args.corpus.exists():
        print(f"corpus not found: {args.corpus}", file=sys.stderr)
        return 2
    if not args.lab_only:
        missing = [name for name, value in (
            ("--expected-sha256", args.expected_sha256),
            ("--label-source", args.label_source),
            ("--label-rule", args.label_rule),
        ) if not value]
        if missing:
            print("production corpus gate refused: missing " + ", ".join(missing)
                  + " (use --lab-only for synthetic fixtures)", file=sys.stderr)
            return 2

    rows, meta = _load(args.corpus)
    digest = meta["sha256"]
    if args.expected_sha256 and digest.lower() != args.expected_sha256.lower():
        print(f"SHA-256 mismatch: expected {args.expected_sha256.lower()}, got {digest}",
              file=sys.stderr)
        return 2

    report = asyncio.run(_measure(rows))
    report["corpus"] = str(args.corpus)
    report["corpus_sha256"] = digest
    if meta.get("files") is not None:
        report["corpus_files"] = meta["files"]
    report["lab_only"] = bool(args.lab_only)
    report["production_claim"] = not args.lab_only
    report["provenance"] = {
        "label_source": args.label_source if not args.lab_only else "repository synthetic/lab fixture",
        "label_rule": args.label_rule if not args.lab_only else "lab generator labels",
    }
    report["thresholds"] = {"min_recall": args.min_recall, "max_fpr": args.max_fpr}
    report["misses"] = [
        {"index": index, "host_day": row["host_day"], "label": row["label"]}
        for index, row in enumerate(report.pop("results"))
        if row["outcome"] in ("fn", "fp")
    ]

    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text, encoding="utf-8")
    print(text, end="")
    metrics = report["metrics"]
    failed = metrics["recall"] < args.min_recall or metrics["false_positive_rate"] > args.max_fpr
    if failed and args.enforce:
        print("AP-127 gate FAILED", file=sys.stderr)
        return 1
    if failed:
        print("AP-127 gate would fail; rerun with --enforce to block", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
