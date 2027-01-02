# Wave 6 — UEBA statistical and explainable

Date: 2026-12-20
Branch: `5.0/integration-w3-w4`
Status: engine, exporter and evaluator implemented; lab evidence, a LANL
cyber1 auth baseline and the full multi-source LANL corpus (auth + proc +
flows + dns; diagnostic, not production).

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

Mapping (`scripts/map_lanl_to_ueba.py`) handles LANL `auth`, `proc`, `flows`
and `dns` rows; LANL DNS rows map `resolved_host` to `dst_ip` with
`flow_proto="dns"`, and the UEBA engine buckets `flow_proto=="dns"` as DNS
even without a qname. The engine also evaluates explicit `AUTH_LOGON`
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
only the auth login-hour signal is exercised. The operator corpus is still
needed for a customer-production claim.

## Full multi-source LANL corpus (auth + proc + flows + dns) — diagnostic

`scripts/build_lanl_corpus.py` builds a merged corpus with all four sources
and `redteam.txt.gz`, reusing the auth selection and deriving labels for the
other sources around redteam events (declared in the manifest):

- `proc`: `host == redteam source_host` and `|dt| <= 60 s`;
- `flows`: `(src_host, dst_host) == redteam (src, dst)` and `|dt| <= 60 s`;
- `dns`: `src_host == redteam source_host` and `|dt| <= 300 s`;
- `auth`: official redteam exact tuple; benign rows: deterministic 1:50,000
  sample of non-redteam raw lines.

Result: 20,889 mapped rows (19,165 benign, 1,724 malicious): auth 9,679
(701 malicious), proc 7,588 (816 derived-malicious), flows 2,792 (193),
dns 830 (14); 6,024 hosts, 8,506 users; corpus SHA-256
`6c3bbdc42191427eee3a1ebec9f7475ee215fe05bbb8f6182bf90f2a4d0f1b3d`.
Evidence and full provenance:
`docs/benchmarks/5.0/raw/lanl-cyber1-2026-12-20/full/`.

Diagnostic replay (`--corpus-kind public-dataset`, same reduced-history
settings as the auth baseline): TP 119, FP 5,445, FN 1,605, precision
2.14%, recall 6.90%, F1 3.27%; per source auth 109/965/592, proc 9/4,478/807,
flows 1/2/192, dns 0/0/14 (TP/FP/FN); alert kinds `new_process` 3,733,
`unusual_login_hour` 1,833, `tcp_rate` 21. This is **not a production
detection-rate claim**: only auth labels are official LANL row-level ground
truth, the other labels are derived from source host/pair and time windows,
and the 1:50,000 benign sample destroys minute-rate baselines. The operator
corpus is still needed for a customer-production claim.

## Live pipeline verification (2026-12-22, w3 stack)

Enrolled Linux agent `live-sentinelx-agent`
(`c91dd947-f221-4a70-a952-17d089e61ace`) posted 51 real
`/api/v1/telemetry/report` `PROCESS_CREATED` events (50 warm-up events, then a
new process at 03:00 UTC with the same user seen 50 times at 02:00 UTC;
all 51 accepted `ok`). Postgres `alerts` for that agent:

- id 102 `MEDIUM` `ueba_new_process`: "UEBA: first-seen process
  'ueba-new-process' on live-ueba-agent after 51 events" (host
  `live-ueba-agent`).
- id 103 `MEDIUM` `ueba_unusual_login_hour`: "UEBA: login for
  'ueba-live-user' at 03:00 UTC, an hour not seen in 50 previous sessions",
  score 5.67.

This proves the report path reaches the UEBA engine and persists explainable
alerts on the live stack. It is a synthetic lab probe, not a detection-rate
claim; the operator corpus remains required for production evidence.

## Session 04 — rate episode dedupe and live FP baseline (2026-12-29)

Scope: `aegis-brain/app/services/ueba.py` (owned by Session 04); no threshold
or global suppression was added. Existing gates remain: loopback, zero-payload,
degraded/truncated/sampled flows are skipped before rate counting; cooldown,
history floor (`min_scale`), long-gap/out-of-order and corrupt-state handling
are unchanged.

Change: a sustained TCP/DNS rate anomaly is now one alert episode instead of
one alert per cooldown window. The bucket is still marked `flagged=1` on every
anomalous sample (including samples suppressed by cooldown or by an already
open episode), so the anomalous minute is never learned as baseline. The rate
state carries `alerted=1` while the episode is open; rolling into a normal
minute that closes without anomaly clears the episode and re-arms detection.
Legacy state without the `alerted` field is handled conservatively
(`flagged=1` implied an alert had fired).

Evidence (offline/unit tests; no production claim):

- `aegis-brain/tests/test_false_positive_gates.py::test_ueba_rate_excludes_loopback_zero_payload_and_degraded`
- `aegis-brain/tests/test_false_positive_gates.py::test_ueba_rate_sustained_episode_suppressed_until_normal_minute`
  (burst alerts once; simulated cooldown expiry still suppresses the repeat;
  anomalous bucket not added to history; after one normal minute a new burst
  alerts again)
- existing `aegis-brain/tests/test_ueba.py` baseline/cooldown/out-of-order/
  corrupt-state tests remain green.

Status: all UEBA evidence here is **lab-only / LANL-only** (see above).
The operator labelled corpus and customer-production claim remain **BLOCKED**;
live w3 probe results above are synthetic lab probes, not a detection-rate
claim.


## Session 04 follow-up — legacy consumer parity and unknown labels (2026-12-30)

No threshold or baseline change in this follow-up. UEBA alert explanations
share the explicit missing-field contract: absent signature trust is represented
as `unknown` (tri-state) instead of `TrustedSigned=False`; the same static alert
reasoner is used by HTTP alerts. The legacy Redis consumer now applies the same
policy gates as HTTP (signed known app paths, trusted noisy rules, agent helper,
dev host) through `HeuristicEngine.analyze`, so a benign signed dev-workstation
event does not alert only because it arrived through the legacy path; anomalous
UEBA episodes still follow the episode/cooldown logic above. Evidence:
`tests/test_heuristic_engine.py`, `tests/test_ueba.py`,
`tests/test_false_positive_gates.py`. UEBA remains lab-only/LANL-only; the
operator corpus is still BLOCKED.
