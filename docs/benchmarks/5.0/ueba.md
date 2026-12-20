# Wave 6 — UEBA statistical and explainable

Date: 2026-12-20
Branch: `5.0/integration-w3-w4`
Status: engine, exporter and evaluator implemented; lab evidence only.

## What is implemented

- **U0 exporter** — `scripts/export_ueba_corpus.py` exports `siem_events`
  (PostgreSQL or SQLite) or normalizes a raw JSONL file into the UEBA format
  (`ts`, `host`, `user`, `session_id`, `kind`, `process_*`, `command_line`,
  `label`) and writes a manifest with SHA-256, row count, label distribution
  and degraded-identity count. Labels come only from operator label windows;
  rows without a window stay `unlabeled`.
- **U1 login session** — `derive_login_session()` derives `(host, user,
  session_id)` from `PROCESS_CREATED` and marks `quality=degraded` when `user`
  or `session_id` is empty. The existing `EventSchema.session_id` field is used.
- **U2 baseline engine** — `aegis-brain/app/services/ueba.py` keeps state in
  Redis, not in worker memory:
  - host/process first-seen memory with `cold_start_events` (default 50);
  - per-user UTC hourly login histogram with `min_samples` (default 20);
  - per-host DNS/TCP one-minute rate baseline using median/MAD robust score
    (threshold 3.5, window 180 completed minutes).
  Every alert carries observed value, baseline, score, window and source
  event ids.
- **U3 integration** — `redis_consumer` turns UEBA signals into normal Alerts
  (`event_type=ueba_*`), never blocks/isolates/remediates, and a UEBA failure
  never drops the event. Alerts are bounded by a per-key cooldown (900 s).
- **U4 evaluator** — `scripts/eval_ueba_corpus.py` replays a corpus through the
  engine and writes per-host/day TP/FP/FN, label distribution, misses and the
  corpus SHA-256. The claim field is forced to `lab-only` unless the operator
  passes a public-dataset or operator-corpus kind.

## Lab evidence (not a production detection-rate claim)

- Raw lab input: `docs/benchmarks/5.0/raw/ueba-lab-raw.jsonl`
- Label windows: `docs/benchmarks/5.0/raw/ueba-lab-labels.jsonl`
- Corpus: `docs/benchmarks/5.0/raw/ueba-lab-corpus.jsonl`
  SHA-256 `135ee806a7fb5d7743fe750f355c43f0360a302659dd11f00184ebc7c8787dd5`
- Manifest: `docs/benchmarks/5.0/raw/ueba-lab-corpus.manifest.json`
- Report: `docs/benchmarks/5.0/raw/ueba-lab-report.json`
- Configuration: `min_samples=3`, `threshold=3.5`, `cold_start_events=3`
- Result: 5 rows (4 benign, 1 malicious), TP 1, FP 0, FN 0, **lab-only**.

## Public dataset (LANL CC0) status

LANL Comprehensive Multi-Source Cyber-Security Events (CC0, DOI
10.17021/1179829) remains the accepted public dataset for a non-lab
evaluation. It is not downloaded in this change: `proc` + `flows` + `dns` +
`auth` are about 11 GB. The exporter/evaluator accept a normalized JSONL and
label windows, so the dataset can be mapped and pinned by SHA-256 outside the
git tree when the operator downloads it. No production claim is made from the
lab corpus, and the operator corpus is still needed for a customer-production
claim.
