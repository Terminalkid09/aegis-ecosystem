# Detection quality baseline — 5.0 WS-DT

Date: 2026-12-16
Branch: `5.0/ws-dt-detection` (base `dev` at `ce07cc1`)
Owner: WS-DT; reviewed by WS-Q before citation.

## What this document is, and what it is not

This is the **reproducible regression baseline** on the corpus versioned in the
repository (`corpus-v2`, three disjoint splits: training, validation,
regression). The corpus is a **constructed fixture** and is not real
production traffic. It has **zero false positives** on all three splits, so it
cannot show a reduction of false positives: any "FP reduced" claim on this set
would be arithmetic on zero. No production precision or recall claim is made
here. The operator-supplied real corpus required for such a claim is specified
in the [DQ6 requirement](#dq6--real-corpus-requirement) section below, and the
task is recorded as **blocked on that input** in `docs/PLAN_5.0/STATUS.md`.

## Method

Two independent measurements are recorded; their definitions of a hit differ
and both are stated.

1. **Static replay** (`app/services/replay.py::score_corpus`, engine
   `static-replay-v1`, 22 static rules `AEGIS-S001`..`AEGIS-S022`):
   - **TP**: a `suspicious.jsonl` row where **all** rules listed in its
     `expect` field fired (fail-closed: missing one expected rule = FN).
   - **FP**: any rule hit on a `benign.jsonl` row (per-rule FP counts hits).
   - **FN**: a suspicious row missing at least one expected rule.
   - Extra hits on suspicious rows are informational and not penalised.
   - Malformed rows must be rejected as invalid, never crash.
   - No severity threshold is used: any static-rule hit counts.
2. **Labelled-corpus CLI** (`scripts/detection_quality_corpus.py`, heuristic
   engine `analyze()`): TP if a `suspicious.jsonl` row produced
   `is_threat=true`; FP if a `benign.jsonl` row did. Malformed rows are not
   scored. This is the AP-127 gate command.

Neither measurement executes malware; both read recorded/synthetic events.

## Corpus identity (`corpus-v2`)

| Split | benign.jsonl | suspicious.jsonl | malformed.jsonl |
|---|---|---|---|
| training (root) | 12 rows · `763ed43949ae1a403f393cdd97ce9be4c1cc854a9b480a62fb8f3bb06d378cbe` | 12 rows · `75e28f5a67d85ab28eda3f688d717417a03ef846db26d507d796bc4889aacc69` | 6 rows · `289bb095dfc217b6094719992c42689408282529872563847a489c68c784d74c` |
| validation | 9 rows · `f61e7edbaa7ea3a5a483307da5a9e68c925e9b04dd773260148f7bba323c11db` | 16 rows · `90dfba7ce2435d1458974c386e6e9260ed7de9808b522a83c214b818a6b77562` | 4 rows · `66e01ac9f2af365361d63bf9ba7e16e4114eb8b342bba21862975324b180aeae` |
| regression | 6 rows · `f6f872a4df80531221485658321e6fdf767a5f3ce7c8caf1ca20a35280d2c1b4` | 7 rows · `d9e27fa568e9a6a2b588b2a3ee6846ba3349e298b5ce3d841ae5d0a234f43512` | 2 rows · `db080bc1f25dc939516b402c3f189ca41871d539bb53ef72b911e9e071f6e5d7` |

Label distribution: 27 benign rows, 35 suspicious (malicious) rows, 12
malformed rows. Combined split-directory digests (`scripts/detection_quality_corpus.py`
directory-mode sha256 over `name\0sha256(file)`): training
`dc7374894c2770d7…`, validation `7216049cc0b4aca7…`, regression
`e34be2c7f47608ec…` (full digests are in the raw JSON reports).

## Aggregate results

### Static replay (`score_corpus`, all 22 static rules)

| Split | TP | FP | FN | Precision | Recall | F1 | Malformed rejected |
|---|---:|---:|---:|---:|---:|---:|---:|
| training | 12 | 0 | 0 | 1.0 | 1.0 | 1.0 | 5 / 6 invalid |
| validation | 16 | 0 | 0 | 1.0 | 1.0 | 1.0 | 3 / 4 invalid |
| regression | 7 | 0 | 0 | 1.0 | 1.0 | 1.0 | 1 / 2 invalid |

False positives per host-day: 0.0 (assumed host-days = 1.0). `mttd_seconds`
and `triage_seconds` are not measurable in replay (live timestamps only).

### AP-127 heuristic gate (`scripts/detection_quality_corpus.py`)

| Split | Samples scored | TP | FP | FN | TN | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| training | 24 | 12 | 0 | 0 | 12 | 1.0 | 1.0 | 0.0 |
| validation | 25 | 16 | 0 | 0 | 9 | 1.0 | 1.0 | 0.0 |
| regression | 13 | 7 | 0 | 0 | 6 | 1.0 | 1.0 | 0.0 |

Raw reports: `docs/benchmarks/5.0/raw/detection-quality-{training,validation,regression}.json`
and `docs/benchmarks/5.0/raw/detection-rule-stats.json`.

### Reproduce

From the repository root, with the Brain test environment available:

```bash
# all three splits via the AP-127 CLI (accepts a split directory now)
PYTHONPATH=aegis-brain python scripts/detection_quality_corpus.py \
  aegis-brain/tests/corpus --json-out docs/benchmarks/5.0/raw/detection-quality-training.json
PYTHONPATH=aegis-brain python scripts/detection_quality_corpus.py \
  aegis-brain/tests/corpus/validation --json-out docs/benchmarks/5.0/raw/detection-quality-validation.json
PYTHONPATH=aegis-brain python scripts/detection_quality_corpus.py \
  aegis-brain/tests/corpus/regression --json-out docs/benchmarks/5.0/raw/detection-quality-regression.json

# static replay per-rule report (same numbers as this table)
cd aegis-brain && python -c "import json; from app.services.replay import score_all_splits; print(json.dumps(score_all_splits(), indent=1))"
```

Checksums must match the manifest table above; `corpus-v2` manifests live in
`aegis-brain/tests/corpus/manifest.json`, `validation/manifest.json`,
`regression/manifest.json`.

## DQ2 — per-rule baseline (every rule file)

### Static rules (`app/rules/rule_definitions.py`, 22 rules)

| Rule | Name | TP training | TP validation | TP regression | FP all splits | FN all splits |
|---|---|---:|---:|---:|---:|---:|
| AEGIS-S001 | Known Attack Tool | 2 | 2 | 1 | 0 | 0 |
| AEGIS-S002 | Suspicious Parent-Child | 1 | 1 | 1 | 0 | 0 |
| AEGIS-S003 | Malware Family | 1 | 1 | 1 | 0 | 0 |
| AEGIS-S004 | Suspicious Execution Path | 0 | 2 | 0 | 0 | 0 |
| AEGIS-S005 | Privilege Escalation | 1 | 1 | 1 | 0 | 0 |
| AEGIS-S006 | Double Extension | 1 | 1 | 1 | 0 | 0 |
| AEGIS-S007 | Encoded Command | 1 | 1 | 1 | 0 | 0 |
| AEGIS-S008 | Persistence Path | 1 | 1 | 0 | 0 | 0 |
| AEGIS-S009 | Script Interpreter Abuse | 0 | 1 | 0 | 0 | 0 |
| AEGIS-S010 | Network Tool in Suspicious Path | 0 | 1 | 0 | 0 | 0 |
| AEGIS-S011 | DLL Hijacking | 1 | 1 | 0 | 0 | 0 |
| AEGIS-S012 | LOLBin Abuse | 1 | 1 | 0 | 0 | 0 |
| AEGIS-S013 | High Thread Count | 1 | 1 | 0 | 0 | 0 |
| AEGIS-S014 | Network Beacon | 1 | 1 | 1 | 0 | 0 |
| AEGIS-S015 | Persistence Autorun | 1 | 1 | 1 | 0 | 0 |
| AEGIS-S016 | Autorun Registry Write | 0 | 0 | 0 | 0 | 0 |
| AEGIS-S017 | Scheduled Task Creation | 0 | 0 | 0 | 0 | 0 |
| AEGIS-S018 | Discovery Commands | 0 | 0 | 0 | 0 | 0 |
| AEGIS-S019 | Security Control Tampering | 0 | 0 | 0 | 0 | 0 |
| AEGIS-S020 | Event Log Clearing | 0 | 0 | 0 | 0 | 0 |
| AEGIS-S021 | Recovery Destruction | 0 | 0 | 0 | 0 | 0 |
| AEGIS-S022 | Kernel Module Change | 0 | 0 | 0 | 0 | 0 |

Specificity: no static rule fires on any benign row in any split (FP = 0
everywhere); per-rule precision is defined (1.0) only where TP > 0.

**Zero-hit rules (no TP in any split):** `AEGIS-S016` (Autorun Registry Write),
`AEGIS-S017` (Scheduled Task Creation), `AEGIS-S018` (Discovery Commands),
`AEGIS-S019` (Security Control Tampering), `AEGIS-S020` (Event Log Clearing),
`AEGIS-S021` (Recovery Destruction), `AEGIS-S022` (Kernel Module Change).

Disposition — kept as rare/critical detections, not deleted, and made testable:
each has dedicated unit tests in `aegis-brain/tests/` (S016–S021 referenced in
4 test files each, S022 in 3) covering both positive and allowlisted negative
cases. They remain a **coverage gap in corpus-v2** because the fixture has no
rows for their telemetry families (registry writes, scheduled tasks,
tamper/log-clear/recovery actions, kernel module loads). DQ6 therefore
requires explicit positive and negative real samples for these seven rule
families. Deleting them would remove detections for techniques T1547.001,
T1053.005, T1087/T1082/T1016, T1562, T1070.001, T1490 and T1547.006 with zero
evidence from this corpus that they are dead in the field.

Partial-split zeroes are coverage gaps of individual splits, not dead rules:
S004/S009/S010 have TP only in validation; S008/S011/S012/S013 have TP in
training and validation but none in regression. No rule was moved between
splits after measurement.

Field dependencies (cross-check against WS-S sensor inventory): static rules
consume endpoint telemetry fields already normalized by the Brain
(`process_name`, `process_path`, `command_line`, `parent_process_name`,
`file_path`, `registry_path`, `thread_count`, `module_name`, `module_action`,
`hostname`). S022 depends on Linux kernel-module telemetry from the unified
agent; S016–S021 depend on Windows Event/registry/task telemetry from the
endpoint profile. When a sensor profile does not provide the field, the rule
simply cannot fire — it must not be counted as evidence of quality. The real
corpus request below requires those fields to be present for the relevant
families.

### Sigma rules (`app/rules/sigma/rules/`, 20 YAML files)

`deception_credential_stuffing.yml`, `deception_lateral_scan.yml`,
`deception_malware_download.yml`, `deception_post_auth_commands.yml`,
`deception_smb_netntlm.yml`, `deception_ssh_bruteforce.yml`,
`firewall_denied_admin_ports.yml`, `linux_ssh_authentication_failure.yml`,
`linux_ssh_root_login.yml`, `proxy_executable_download.yml`,
`suricata_malware_alert.yml`, `win_admin_group_member_added.yml`,
`win_failed_logon_builtin_account.yml`, `win_log_cleared.yml`,
`win_powershell_encoded_command.yml`, `win_process_from_user_writable_dir.yml`,
`win_scheduled_task_created.yml`, `win_service_installed_suspicious_path.yml`,
`zeek_dns_long_query_tunneling.yml`, `zeek_dns_suspicious_tld.yml`.

**Not scored by corpus-v2**: the corpus rows target the static-rule event
schema; Sigma matching requires normalized ingested events from Syslog/Zeek/
Suricata/Windows/proxy/firewall sources and no `expect` entries reference a
Sigma rule id. They have zero measured hits here — a coverage gap, not a
quality claim. Unit tests exercise Sigma compilation/matching elsewhere in
`aegis-brain/tests/`. DQ6 requires real rows from the corresponding sensors so
each of these rules can be measured (TP/FP/FN) in the next baseline.

### Correlation rules (`app/rules/correlation/`, 6 YAML files)

`bruteforce_then_success.yml`, `multi_sensor_same_ip.yml`, `port_sweep.yml`,
`proxy_denied_burst.yml`, `ssh_bruteforce_threshold.yml`,
`win_persistence_burst.yml`.

**Not scored by corpus-v2**: they are stateful/Redis windows over event
streams, not single-event static rules; replay scores single rows. Their
determinism and thresholds are covered by the DQ5 tests below. Real corpus
measurement requires multi-event sequences with timestamps, listed in DQ6.

## DQ3 — suppressions and dedupe

- `app/services/suppressions.py`: `find_matching_suppression` and
  `is_suppressed` accept `severity`; a `critical` severity returns `None`
  before the DB query, so the suppression can neither hide the alert nor
  increment `suppressed_count`. `siem_pipeline.py` passes the computed Sigma
  (`level_to_severity(match.level)`) and correlation severity to the guard.
- Expiry: the query filters `expires_at > now`, and the active flag is
  required; an expired row is inert (tested).
- Ingest cooldown (`app/services/telemetry_service.py::_suppressed`): TTL is
  bounded and declared (`ALERT_SUPPRESS_TTL = 3600` seconds; triage mute
  `TRIAGE_MUTE_TTL = 86400 * 7`). The severity is now part of the cache key, so
  a LOW alert cannot hide a CRITICAL alert for the same rule/process within
  the window. The alert's `agent_id` is part of the key, so two distinct
  assets are never merged.
- Tests: `aegis-brain/tests/test_detection_quality.py`
  (`test_a_suppression_never_masks_a_critical_detection`,
  `test_an_expired_suppression_is_inert`,
  `test_alert_cooldown_is_bounded_and_scoped_by_severity`). Removing the
  `is_critical` early return makes the first test fail.

## DQ4 — one severity source

`aegis-brain/app/core/severity.py` is the authoritative source: canonical
values `info | low | medium | high | critical` (C2), `SEVERITY_RANK`,
`SEVERITY_WEIGHT`, label/syslog/Windows normalization maps, `normalize`,
`rank`, `weight`, `worst`, `is_critical`, `level_to_severity`.

- All `aegis-brain/app/**/*.py` files now use the `SEV_*` constants from this
  module for the five severity literals; a grep for `"(LOW|MEDIUM|HIGH|CRITICAL|INFO)"`
  in `aegis-brain/app` (excluding `core/severity.py`) returns **0** matches.
- `database/models.py` re-exports `SEVERITY_RANK`; `rules/heuristic_engine.py`
  re-exports `SEVERITY_WEIGHT`; `ingest/base.py` keeps its public helper
  `normalize_severity` but delegates to `core.severity.normalize` and aliases
  the same map objects; `rules/sigma/matcher.py::level_to_severity` delegates
  to `core.severity.level_to_severity`; Sigma/kraken alert construction uses
  the same normalizer.
- Tests: `test_c2_severity_scale_has_one_source_and_orders_correctly`,
  `test_rules_report_severity_from_the_central_scale`,
  `test_sigma_level_maps_to_the_central_severity`,
  `test_changing_a_rule_severity_changes_the_catalog_response` (the rule
  catalog is the response of `GET /api/v1/rules`).
- Known remaining gap (explicit): frontend color/label maps in
  `frontend/src/components/pages/*` still compare severity strings locally;
  no second *ordering/scale* table exists there, but UI consolidation is left
  to WS-U (U2+).

## DQ5 — deterministic grouping and correlation

- `app/services/incident_grouping.py::suggest_groups` uses a pure `group_key`
  derived from `(agent_id, mitre_technique_id, process_name)` (normalized) and
  fixed windows; it does not depend on input order or wall-clock sleeps.
  Test: `test_incident_grouping_is_order_independent_and_never_merges_assets`
  shuffles the same alert batch 10 times (seed 7) and asserts identical group
  membership, and asserts that the same technique/process/time on two agents
  stays two distinct incidents.
- Correlation thresholds/events (`app/rules/correlation_engine.py`,
  `app/services/correlation.py`, YAML in `app/rules/correlation/`) are
  declared in one place: rule YAML (threshold, window_seconds, group_by) and
  Redis keys with TTL equal to the declared window. Sequence rules order by
  event timestamp by design (the YAML sequence step is the ordering contract).
- Restart loss: Redis correlation state is ephemeral; an incident whose state
  lived only in Redis is not reconstructed after a consumer restart. This loss
  is documented here; thresholds/windows will be named in `docs/ARCHITECTURE.md`
  by WS-D (D2).

## DQ6 — real corpus requirement

Status: **format/size/split requirements met by a lab-generated labelled corpus;
operator real corpus still not supplied**. `docs/benchmarks/5.0/corpus/lab-v1/`
(`lab-corpus-v1`, dataset sha256
`258872086b50a7ceb940b59372e3442b42ab60c6dc2e9cbc931187a68472bdf3`)
contains 240 scored rows and 24 malformed rows per split with disjoint hosts
and day ranges. It is synthetic, lab-generated from fixture templates — not
operator, pilot or production telemetry — and does not support a production
detection claim. `corpus-v2` remains the fixture described above and is
labelled as such in every report. The requirement below stays the specification
for the operator/WS-Q real set.

### Format and files

- JSONL, one event per line: `{"label": "malicious"|"benign", "event": {...}}`
  where `event` is accepted by the Brain `EventSchema` (or a split directory
  with `benign.jsonl`, `suspicious.jsonl`, `malformed.jsonl` and a
  `manifest.json` containing per-file line counts, bytes and sha256, matching
  `tests/corpus/manifest.json`). Malformed rows go only in
  `malformed.jsonl` (unparsable/invalid events, expected to be rejected).
- Required labels vocabulary: exactly `malicious`, `benign`. No third label,
  no unlabeled rows in the scored files. Split provenance must be recorded in
  the manifest (`dataset_version`, source, capture dates, collector version).
- Every row keeps the original event timestamp and host identity; do not
  re-time or re-host events.

### Size and split

- Minimum 200 scored rows per split: at least **100 benign** and at least
  **100 malicious** rows per split (at least 1:1 negatives per positive; 2:1
  preferred for precision confidence). The 1:1 minimum applies to each of
  `training`, `validation`, `regression`; splits must be disjoint by host and
  by time window (no event, host or day shared across splits).
- Malformed: at least 20 rows per split, mixing truncation, invalid JSON
  types, missing required fields and unknown event types.

### OS and telemetry mix

Cover all three sensor families, with the platform distribution stated in the
manifest:

- **Windows endpoint** (≈50%): process creation with command line and parent,
  registry autorun writes (S016), scheduled task creation (S017), discovery
  commands (S018), security-control tampering (S019), event-log clearing
  (S020), shadow-copy/recovery destruction (S021), encoded PowerShell, LOLBins,
  DLL/execution paths.
- **Linux endpoint** (≈25%): process and parent, file path, kernel module
  loads/unloads (S022), SSH auth success/failure, credential access patterns.
- **Network** (≈25%): Zeek/Suricata/firewall/proxy events, DNS qnames/long
  queries/suspicious TLDs, SMB and lateral movement, firewall denials,
  multi-sensor same-IP sequences, port sweeps.
- Real sources only (recorded from lab/pilot sensors or sanitized production
  exports); no synthetic generators, no hand-written events. Benign rows must
  be sampled across working hours and idle periods and include user activity,
  admin scripts, installers, backups, scheduled jobs and monitoring agents so
  false positives are measurable.

### Operational definition of false positive

A **false positive** is a benign-labelled row (labelled benign by the asset
owner/SOC using ground truth, not by the detector) for which at least one
alert is created in the scored pipeline (`score_corpus` static hit, or
heuristic `is_threat=true` for the AP-127 CLI). A malicious row with no alert
is a **false negative**. Partial static-rule coverage (expected rules missing)
is an FN as defined by `score_corpus`. Duplicate alerts for the same
rule/asset within the declared cooldown window are not counted as new TPs;
suppressed critical alerts are a defect and count as FN for the suppressed
rule.

### Lab-generated labelled corpus (`lab-corpus-v1`)

- Location: `docs/benchmarks/5.0/corpus/lab-v1/{training,validation,regression}/`
  with `benign.jsonl`, `suspicious.jsonl`, `malformed.jsonl`, per-split
  `manifest.json`, and a dataset-level `manifest.json`.
- Generator: `scripts/generate_lab_corpus.py` (deterministic seeds 5101/5202/5303;
  templates from `aegis-brain/tests/corpus`; new hosts, agent ids, timestamps,
  pids and network enrichment). Every scored row carries `label` and `event`
  accepted by `EventSchema`; malformed rows mix truncated JSON, invalid JSON
  types, missing required fields and unknown/non-string event types.
- Provenance in each manifest: `provenance.kind = "lab-generated"`,
  `production_claim = false`, template source, generator, capture-date window.
  Per-file sha256/bytes/lines and the split manifest sha256 are recorded.

| Split | Day window (UTC) | Host prefix | Benign | Malicious | Malformed | Windows / Linux / Network | Manifest sha256 |
|---|---|---|---:|---:|---:|---|---|
| training | 2026-11-02..06 | `lab-trn-*` | 120 | 120 | 24 | 120 / 60 / 60 | `e450fa7ef06099fe…` |
| validation | 2026-11-16..20 | `lab-val-*` | 120 | 120 | 24 | 120 / 60 / 60 | `f19985f3bf95fd0e…` |
| regression | 2026-11-30..12-04 | `lab-reg-*` | 120 | 120 | 24 | 120 / 60 / 60 | `6eec622e003919ab…` |

Splits share no host (distinct prefixes), no day (disjoint windows) and no event.

Measured with the AP-127 CLI (`--enforce`, raw reports stored under
`docs/benchmarks/5.0/raw/detection-quality-lab-*.json`):

| Split | Samples | TP | FP | FN | TN | Precision | Recall | FPR | Corpus sha256 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| training | 240 | 120 | 6 | 0 | 114 | 0.9524 | 1.0 | 0.05 | `e700c14d63996574…` |
| validation | 240 | 120 | 6 | 0 | 114 | 0.9524 | 1.0 | 0.05 | `9eb04b96f2ee1eca…` |
| regression | 240 | 120 | 6 | 0 | 114 | 0.9524 | 1.0 | 0.05 | `3466cba654f5a6fb…` |

All three runs exit 0 with thresholds `min_recall=0.95`, `max_fpr=0.05`. The
6 FPs per split are the same benign lab network rows (`curl` from
`/usr/bin/curl` with an outbound public HTTPS flow) flagged by heuristic
`AEGIS-S014` (Network Beacon); they are a measured lab finding, not a
production false-positive rate. Reproduce:

```
python scripts/generate_lab_corpus.py
PYTHONPATH=aegis-brain .venv315/Scripts/python.exe scripts/detection_quality_corpus.py docs/benchmarks/5.0/corpus/lab-v1/validation --enforce --json-out docs/benchmarks/5.0/raw/detection-quality-lab-validation.json
```

These numbers are measured on the lab-generated corpus, not on
operator/pilot/production traffic. A production claim still requires the
operator corpus below with valid manifest hashes and provenance.

Follow-up 2026-12-27 (lab-only, still `production_claim=false`): the S014
false positives above were fixed in `rule_network_beacon` (standard-path
network clients alert only with download/piping abuse arguments). The table
is kept as the historical pre-fix measurement; post-fix raw reports are
`docs/benchmarks/5.0/raw/detection-quality-lab-{training,validation,regression}-2026-12-27.json`.
All three splits now exit 0 with TP=120, FP=0, FN=0, TN=120
(precision=1.0, recall=1.0, FPR=0.0) on this synthetic lab corpus; this is
not a production false-positive rate or a GA claim.

External public replay (2026-12-19): `detection-quality-real.md` measures
596 real goodware rows (Nextron evtx-baseline) and 1,503 OTRF attack-scenario
process-creation rows. It is public external data, not an operator corpus,
uses conservative scenario-level labels and only EventID 1 fields. It does
not change the production-claim requirement; it is the first real-data
signal (FPR 4.53%, precision 0.797, row recall 7.05%, scenario detection
71/105, gate fails recall) and raw is `raw/detection-quality-real-v1.json`.

### Acceptance for using the real corpus in a claim

- Manifest hashes match; split provenance and disjointness are verified.
- Both commands in [Reproduce](#reproduce) run on the operator corpus with
  `--enforce` for the AP-127 CLI, and the raw JSON is stored under
  `docs/benchmarks/5.0/raw/` with the dataset checksum in the report.
- The baseline document is updated with the measured metric table and the
  statement "measured on operator corpus `<version>` (sha256 `<digest>`)".
  Until then every metric in this file remains a fixture regression number,
  not a production claim.
