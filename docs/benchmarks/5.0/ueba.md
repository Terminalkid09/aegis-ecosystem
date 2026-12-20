# Wave 6 — UEBA statistical and explainable

Date: 2026-12-20
Branch: `5.0/integration-w3-w4`
Status: engine, exporter and evaluator implemented; lab evidence plus a
LANL cyber1 public-dataset auth baseline (diagnostic, not production).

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

## Public dataset (LANL cyber1, CC0) — full download verified and auth baseline

LANL Comprehensive Multi-Source Cyber-Security Events (CC0, DOI
10.17021/1179829) was downloaded in full outside the git tree (`redteam` 4.8
KiB, `dns` 177 MiB, `flows` 1.1 GiB, `proc` 2.2 GiB, `auth` 7.2 GiB) and all
five archives passed `sha256sum -c` against the official `SHA256SUMS.txt`.
Evidence and instructions: `docs/benchmarks/5.0/raw/lanl-cyber1-2026-12-20/`.

Mapping (`scripts/map_lanl_to_ueba.py`) now handles LANL `auth`, `proc`,
`flows` and `dns` rows; the UEBA engine also evaluates explicit `AUTH_LOGON`
events for the login-hour signal (no fake process event). The full auth
archive was scanned once (1,051,430,459 lines): 702 exact redteam matches
(701 `Success` + 1 `Fail`) plus a deterministic 1:50,000 benign sample
(21,028 rows). The corpus has 9,679 mapped rows (8,978 benign sample, 701
malicious), 1,585 hosts, 5,719 users and SHA-256
`0189970fea6812c6baf1ed0c2628689985416deae056b51ae6ee313957b913c6`; 14 unique
redteam tuples (47 rows) have no matching auth row.

Diagnostic replay with `--corpus-kind public-dataset --min-samples 3
--threshold 3.5 --cold-start-events 0`: TP 108, FP 821, FN 593, precision
11.63%, recall 15.41%, F1 13.25%. This is **not a production detection-rate
claim**: benign rows are a sample (each user has far fewer than the default
`min_samples=20` history), sampled non-redteam rows are pseudo-negatives, and
only the auth login-hour signal is exercised. `proc`/`flows`/`dns` window
labels for a second corpus remain open work; the operator corpus is still
needed for a customer-production claim.
