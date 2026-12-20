#!/usr/bin/env python3
"""U4: replay a UEBA JSONL corpus through the baseline engine and score alerts.

This script keeps the result honest:
* it computes FP/FN only for rows carrying a binary label (benign|malicious);
* unlabeled rows are counted separately and never inflate detection claims;
* it records the corpus SHA-256 and marks the result lab-only unless
  --corpus-kind public-dataset or operator-corpus is explicitly supplied.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace


class MemoryRedis:
    """Async in-memory Redis subset for deterministic corpus replay."""

    def __init__(self):
        self.data, self.hashes, self.lists, self.sets = {}, {}, {}, {}

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.data:
            return False
        self.data[key] = value
        return True

    async def incr(self, key):
        self.data[key] = int(self.data.get(key, 0)) + 1
        return self.data[key]

    async def sismember(self, key, member):
        return member in self.sets.get(key, set())

    async def sadd(self, key, member):
        self.sets.setdefault(key, set()).add(member)

    async def scard(self, key):
        return len(self.sets.get(key, set()))

    async def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    async def hget(self, key, field):
        return self.hashes.get(key, {}).get(field)

    async def hset(self, key, mapping=None):
        self.hashes.setdefault(key, {}).update(mapping or {})

    async def hincrby(self, key, field, amount=1):
        bucket = self.hashes.setdefault(key, {})
        bucket[field] = int(bucket.get(field, 0)) + amount
        return bucket[field]

    async def lpush(self, key, value):
        self.lists.setdefault(key, []).insert(0, value)

    async def ltrim(self, key, start, end):
        self.lists[key] = self.lists.get(key, [])[start:end + 1]

    async def lrange(self, key, start, end):
        return list(self.lists.get(key, []))

    async def expire(self, key, seconds):
        return True


def _event(row: dict, index: int) -> SimpleNamespace | None:
    try:
        ts = datetime.fromisoformat(str(row.get("ts", "")).replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    kind = str(row.get("kind") or "").upper()
    return SimpleNamespace(
        timestamp=ts, event_type=kind, hostname=row.get("host") or "unknown",
        agent_id=row.get("host") or "unknown", user=row.get("user"),
        session_id=row.get("session_id"), process_name=row.get("process_name"),
        process_path=row.get("process_path"), command_line=row.get("command_line"),
        dst_ip=row.get("dst_ip"), dns_qname=row.get("dns_qname"),
        flow_proto=row.get("flow_proto"),
        event_id=str(row.get("event_id") or f"corpus:{index}"), label=row.get("label") or "unlabeled",
    )


async def evaluate(corpus_path: str, corpus_kind: str, min_samples: int,
                   threshold: float, cold_start_events: int) -> dict:
    import sys
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "aegis-brain"))
    from app.services.ueba import UEBAEngine  # local import keeps --help usable

    payload = Path(corpus_path).read_bytes()
    sha = hashlib.sha256(payload).hexdigest()
    rows = [json.loads(line) for line in payload.decode("utf-8").splitlines() if line.strip()]
    engine = UEBAEngine(client=MemoryRedis(), min_samples=min_samples,
                        threshold=threshold, cold_start_events=cold_start_events)
    labels, fired, per_host_day = Counter(), set(), defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    per_source = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "alerts": 0, "unlabeled": 0})
    alert_kinds: Counter = Counter()
    misses, unlabeled = [], 0
    for index, row in enumerate(rows):
        label = str(row.get("label") or "unlabeled").lower()
        labels[label] += 1
        event = _event(row, index)
        if event is None:
            continue
        alerts = await engine.analyze_event(event)
        event_id = str(row.get("event_id") or "")
        parts = event_id.split(":")
        source = parts[1] if len(parts) >= 2 and parts[0] == "lanl" else "other"
        if source == "flow":
            source = "flows"
        src_bucket = per_source[source]
        if alerts:
            fired.add(index)
            src_bucket["alerts"] += 1
            for alert in alerts:
                alert_kinds[str(alert.get("kind") or "unknown")] += 1
        day = event.timestamp.astimezone(timezone.utc).date().isoformat()
        bucket = per_host_day[f"{event.hostname}|{day}"]
        if label == "malicious":
            if alerts:
                bucket["tp"] += 1
                src_bucket["tp"] += 1
            else:
                bucket["fn"] += 1
                src_bucket["fn"] += 1
                misses.append({"index": index, "ts": row.get("ts"), "host": event.hostname,
                               "process_name": event.process_name, "reason": "no UEBA alert"})
        elif label == "benign":
            if alerts:
                bucket["fp"] += 1
                src_bucket["fp"] += 1
        else:
            unlabeled += 1
            src_bucket["unlabeled"] += 1
    tp = sum(v["tp"] for v in per_host_day.values())
    fp = sum(v["fp"] for v in per_host_day.values())
    fn = sum(v["fn"] for v in per_host_day.values())
    precision = round(tp / (tp + fp), 4) if tp + fp else 0.0
    recall = round(tp / (tp + fn), 4) if tp + fn else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0
    return {
        "corpus": Path(corpus_path).name,
        "corpus_sha256": sha,
        "corpus_kind": corpus_kind,
        "rows": len(rows),
        "label_distribution": dict(labels),
        "unlabeled_rows": unlabeled,
        "alerts_events": len(fired),
        "tp": tp, "fp": fp, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "per_source": dict(sorted(per_source.items())),
        "alert_kinds": dict(sorted(alert_kinds.items())),
        "per_host_day": dict(sorted(per_host_day.items())),
        "misses": misses[:100],
        "config": {"min_samples": min_samples, "threshold": threshold,
                   "cold_start_events": cold_start_events, "state": "in-memory replay"},
        "claim": ("lab-only; no production detection-rate claim" if corpus_kind == "lab"
                  else f"{corpus_kind}; see manifest for license and provenance"),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate UEBA baseline on a JSONL corpus.")
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--corpus-kind", choices=["lab", "public-dataset", "operator-corpus"], default="lab")
    parser.add_argument("--min-samples", type=int, default=20)
    parser.add_argument("--threshold", type=float, default=3.5)
    parser.add_argument("--cold-start-events", type=int, default=50)
    args = parser.parse_args(argv)
    import asyncio
    report = asyncio.run(evaluate(args.corpus, args.corpus_kind, args.min_samples,
                                  args.threshold, args.cold_start_events))
    Path(args.report).parent.mkdir(parents=True, exist_ok=True)
    Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("corpus", "corpus_sha256", "corpus_kind",
                                              "rows", "label_distribution", "tp", "fp", "fn",
                                              "precision", "recall", "f1", "per_source",
                                              "alert_kinds", "claim")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
