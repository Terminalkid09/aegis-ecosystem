# Brain Detection session 09 — containment end-to-end, detection quality and GA ledger (2026-12-30)

This document records the GA follow-up on branch `5.0/par-brain-detection`
(worktree `aegis-wt-brain-detection`). It is local evidence, not a production
or GA claim. No UI change was made in this pass.

## Containment remediation end-to-end

New integration test
`aegis-brain/tests/integration/test_containment_remediation_e2e.py`
(commit `dc32475`) uses real disposable PostgreSQL 16 and Redis 7 and real HTTP
endpoints. It exercises:

1. malware/persistence alert -> `POST /telemetry/alerts/{id}/containment-request`
   with `confirm=true`, `kill_process_tree` and `remove_persistence`;
   response is `pending_approval`, no command is in Redis, resolve returns 409
   with `unverified remediation`;
2. explicit approval of both actions -> each remediation is `queued`; re-approval
   is idempotent and does not duplicate the queued command;
3. agent `GET /telemetry/commands/batch` claims both real queue commands with
   distinct `delivery_id`, correct `pid`/`process_name`;
4. `POST /telemetry/commands/ack` with `delivery_id` and `status=ok` moves each
   remediation to `ack_ok`; resolve is still 409 with `unverified remediation`;
5. `POST /telemetry/remediations/{id}/verify` with `outcome=attested` and fresh
   target-bound evidence moves both rows to `operator_attested` (`verified=false`);
   resolve without `confirm_risk` is still 409 for active malware signals;
6. resolve with `confirm_risk=true` and reason succeeds (200); audit
   `resolve_alert` records both remediations with `operator_attestation`.

Second test: with `COMMAND_QUEUE_MAX=1`, approving a second command fails
explicitly (`status=failed`, details contain queue full), only one command is
queued, no false `queued`/verified state, and resolve stays blocked (409).

Targeted run: **2 passed** in 2.21 s on disposable PostgreSQL/Redis.

Limits: no real agent process, firewall, DNS or host command is executed. The
test proves Brain API/DB/Redis orchestration, approval gating, queue delivery
at the claim/ACK boundary and resolve truth, not endpoint enforcement.

## Detection quality — lab-v2 (synthetic, regression only)

Command (each split, `--enforce --no-results`):

```bash
PYTHONPATH=aegis-brain python scripts/detection_quality_corpus.py \
  docs/benchmarks/5.0/corpus/lab-v2/<split> \
  --json-out docs/benchmarks/5.0/raw/detection-quality-lab-<split>-ga-2026-12-30.json \
  --enforce --no-results
```

All three `--enforce` runs exit 0. Raw files:
`docs/benchmarks/5.0/raw/detection-quality-lab-{training,validation,regression}-ga-2026-12-30.json`.

| Split | Samples | TP | FP | FN | TN | Precision | Recall | FPR | Malicious scenarios | Corpus SHA-256 (prefix) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| training | 362 | 120 | 0 | 0 | 242 | 1.0 | 1.0 | 0.0 | 65/65 | `59d2ce2a0a5f7902` |
| validation | 362 | 120 | 0 | 0 | 242 | 1.0 | 1.0 | 0.0 | 65/65 | `697569e1dd8df225` |
| regression | 362 | 120 | 0 | 0 | 242 | 1.0 | 1.0 | 0.0 | 65/65 | `6fde6cd0bef299ed` |

- `benign_host_days=108` per split; false positives and false negatives per
  host-day = 0.0.
- Severity TP split per split: CRITICAL 32, HIGH 65, MEDIUM 23; FP 0 in every
  bucket.
- Dimensions `os` (windows/linux/network) and `sensor_family`
  (windows/linux/network): recall 1.0, FPR 0.0, 0 FN/FP in all buckets.
  `sensor_quality` rows with `degraded_sensor` and `incomplete_telemetry` are
  benign-only (12 TN each, no malicious rows); they show no FP, not a recall
  result.
- `per_rule`: 15 static rules fire (`AEGIS-S001`..`AEGIS-S015`), all with
  `benign_fired=0` and precision 1.0. Rules `AEGIS-S016`..`AEGIS-S022` do not
  appear in lab-v2 (input telemetry families absent): this is a corpus coverage
  gap, not 7 false negatives. They remain covered by unit positive/negative
  tests in `tests/test_detection_rules.py`.
- The 31 Sigma YAML rules are not scored by this corpus; they are covered by
  compilation/matching/quality tests (`test_sigma_quality.py`,
  `test_sigma_engine.py`).
- Targeted quality regression (`test_detection_rules.py`,
  `test_sigma_quality.py`, `test_sigma_engine.py`,
  `test_false_positive_gates.py`, `test_false_positive_regressions.py`):
  **215 passed** in 2.95 s; raw
  `docs/benchmarks/5.0/raw/detection-quality-targeted-ga-2026-12-30.txt`.

Limits: lab-v2 is a deterministic synthetic corpus (`production_claim=false`);
zero FP on a constructed fixture cannot show FP reduction. The operational
labelled corpus with verified provenance/checksum remains missing, so AUD-29-13
stays `blocked`; no production precision/recall/FPR claim is made.

## Final Brain suite

Full suite against disposable PostgreSQL 16 (`127.0.0.1:25437`, db
`aegis_test`) and Redis 7 (`127.0.0.1:26384`), `REQUIRE_INTEGRATION=1`, `-x`,
locust stress ignored: **1436 passed, 9 skipped** in 170.35 s, exit 0. Raw:
`docs/benchmarks/5.0/raw/brain-full-suite-2026-12-30-session09-ga.txt`.
The 9 skipped tests are environment-gated (YARA/dnsmasq or equivalent) and are
not counted as passes.

## GA ledger and matrix

`docs/PLAN_5.0/STATUS.md` now carries the session 08 block and this session 09
block; `docs/AEGIS_CLAIM_MATRIX.md` maps the new protection/containment/SentinelX
proposal claims and this evidence to code, tests, raw output and limits.

GA is not reached. Open/blocked items remain the gate `docs/RELEASE_CHECKLIST_5.0.md`
§6 and blockers B1–B15: operational labelled corpus, real OSINT/Telegram/OIDC
credentials, 7-day soak, elevated Windows/OpenWrt/K8s/HA/CAPE hosts, remote CI,
signed packaging/clean install, real screen-reader/manual UI review, and native
sound support (not supported by the client). No push, merge, tag, live command,
firewall/DNS apply, agent change or production deployment was performed.
