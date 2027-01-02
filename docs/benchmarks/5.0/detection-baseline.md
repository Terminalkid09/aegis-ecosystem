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

## Session 04 — AUD-29-13 gate status and live FP/duplicate hardening (2026-12-29)

### Gate status: `BLOCKED` (input: labelled operational corpus)

No labelled operator/pilot/production corpus with manifest provenance,
checksum and split disjointness is present in this worktree or authorized for
this session. Therefore:

- all numbers below are **lab-only / regression-only**;
- **no precision, recall or FPR claim is made for production traffic**;
- AUD-29-13 remains `BLOCKED` on the labelled operational corpus; the external
  historical replay in `detection-quality-real.md` (public goodware/OTRF
  scenarios, FPR 4.53%, recall 7.05%) was not rerun because its input
  `.tmp/real-corpus/real-v1.jsonl` is not present locally.

### Gate runs executed 2026-12-29

Exact command used per split (from this worktree root):

```bash
PYTHONPATH=aegis-brain ../aegis-ecosystem/.venv315/Scripts/python.exe \
  scripts/detection_quality_corpus.py <corpus-dir> \
  --enforce --min-recall 0.95 --max-fpr 0.05 --json-out <raw.json>
```

| Corpus | Split | Samples | TP | FP | FN | TN | Precision | Recall | FPR | Exit | Raw |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| corpus-v2 (`aegis-brain/tests/corpus`) | training | 24 | 12 | 0 | 0 | 12 | 1.0 | 1.0 | 0.0 | 0 | `raw/detection-quality-training-2026-12-29.json` |
| corpus-v2 (`.../validation`) | validation | 25 | 16 | 0 | 0 | 9 | 1.0 | 1.0 | 0.0 | 0 | `raw/detection-quality-validation-2026-12-29.json` |
| corpus-v2 (`.../regression`) | regression | 13 | 7 | 0 | 0 | 6 | 1.0 | 1.0 | 0.0 | 0 | `raw/detection-quality-regression-2026-12-29.json` |
| lab-v1 (`docs/benchmarks/5.0/corpus/lab-v1/...`) | training | 240 | 120 | 0 | 0 | 120 | 1.0 | 1.0 | 0.0 | 0 | `raw/detection-quality-lab-training-2026-12-29.json` |
| lab-v1 (`.../validation`) | validation | 240 | 120 | 0 | 0 | 120 | 1.0 | 1.0 | 0.0 | 0 | `raw/detection-quality-lab-validation-2026-12-29.json` |
| lab-v1 (`.../regression`) | regression | 240 | 120 | 0 | 0 | 120 | 1.0 | 1.0 | 0.0 | 0 | `raw/detection-quality-lab-regression-2026-12-29.json` |

These are synthetic fixture results, not a production claim. Per-rule
traceability (MITRE, source/fields, severity/confidence, FP rationale, tests,
OS coverage, zero-hit gaps) is in `detection-rules-matrix.md`.

### Baseline before/after per affected rule/family/source/OS

The audit snapshot (`docs/benchmarks/5.0/ui-audit.md`, 4.3.0 live) is a
historical observation, not current ground truth. Base commit `7383012`
already contained the loopback/zero-byte/degraded gates from earlier work;
Session 04 verified them with positive/negative tests and added the remaining
missing duplicate and uncertainty controls.

| Rule / family | Source -> OS | Before (audit snapshot / base behavior) | After (this branch) | Evidence |
|---|---|---|---|---|
| `corr-port-sweep` / `corr-flow-port-sweep` | Syslog/flow sweeps -> all OS | 4.3.0 snapshot: alerts from `127.0.0.1` loopback; base already excluded loopback | Loopback/`localhost`/`::1` sweeps produce no alert; external sender still fires; no global suppression added | `test_false_positive_gates.py::test_port_sweep_correlation_excludes_loopback_but_fires_external` (covers both flow and firewall port-sweep rules) |
| Live flow detections (Sigma/correlation adapter) | `NETWORK_FLOW` -> all OS | Snapshot: closed/0-byte/loopback flows produced alerts | Skip loopback-only, zero-payload, closed-without-payload, truncated/sampled, degraded-sensor flows; metadata-only (no payload/PCAP) | `test_detection_quality.py`, `test_false_positive_gates.py` (`flow_detection_skip_reason`, `evaluate_flow`) |
| UEBA rate (`tcp_rate`/`dns_rate`) | `NETWORK_FLOW`/DNS -> all OS | Local/zero-payload/degraded excluded at base; sustained burst re-alerted after each cooldown window | One alert per sustained anomalous episode; repeated anomalous buckets still marked `flagged` (not learned); episode re-arms only after a normal minute closes; baseline/gap/out-of-order/corrupt handling unchanged | New `test_false_positive_gates.py::test_ueba_rate_sustained_episode_suppressed_until_normal_minute`; existing `test_ueba.py` |
| Resource anomaly (`statistical_anomaly`) | Heartbeat CPU/RAM -> all OS (Windows/Linux) | Base: every consecutive anomalous sample emitted an anomaly; Redis consumer path had no alert-level dedupe; HTTP path had separate `_suppressed` | Engine-level episode: new episode emits (MEDIUM), escalation emits (HIGH), same/lower severity suppressed and episode TTL refreshed (bounded by `max_gap_s`), normal sample clears episode and re-arms; outliers never learned; host-wide alerts remain LOW/uncorroborated | New `test_false_positive_gates.py::test_anomaly_episode_suppresses_repeats_and_rearms_after_normal_sample`; existing `test_dev_workload_profile.py::test_anomaly_outlier_not_learned_and_persistence_reaches_high` |
| Static/heuristic explanation (context) | Process alerts -> all OS | Process-only alert could lack explicit network-evidence and contributor-MITRE unknowns; single alert-level MITRE looked inconsistent with multi-rule summary | Explanation adds `network.evidence` unknown when no network fields; adds network facts when present; emits `mitre_mapping` inference listing every contributor rule and the highest-declared rule used for alert-level MITRE; degraded quality stays visible in confidence rationale | New `test_alert_explanation.py::test_static_explanation_marks_missing_network_and_reconciles_mitre_map` |

### Residual limits / handoff

- `telemetry_service.py`: resolved in the 2026-12-30 follow-up below. The
  static alert reason now uses tri-state signature trust: a missing signature
  is reported as `TrustedSigned=unknown` (or `signed_publisher_not_reported`),
  not as `False`; untrusted/invalid signatures stay explicit.
- CAPE/VM/host real evidence, 7-day soak, clean-host and production signature
  checks are outside this session and remain not verified.


### Session 04 follow-up — explicit gaps, trust tri-state, legacy consumer parity and badges (2026-12-30)

Scope: complete Brain detection hardening without inventing thresholds or
global suppressions. Status remains **lab-only**; no production claim.

Changes:
- Missing-field handling is explicit: `detection_context.evidence_gaps(event)`
  returns `{field, reason, impact}` for PID, command line, parent, user, hostname,
  signature and event-quality gaps. `build_evidence` adds `missing_fields`,
  `identity.trust_state` and `provenance.drop_reason`; `cmdline` no longer falls
  back to `process_path`; a missing `user` yields `role=None`. Alert
  explanations list each unknown field with its impact and do not add negative
  facts for absent fields.
- Signature trust is tri-state: `signature_trust_state(event)` distinguishes
  `not_reported`, `trusted`, `signed_publisher_not_reported`,
  `signed_untrusted_publisher`, `unsigned_or_invalid` and `unverified`.
  `trusted_signed_label(event)` returns `True`, `False` or `unknown`; the static
  alert reason uses it, and `identity.trusted` stays boolean for compatibility.
- Policy parity for the legacy Redis consumer path: `HeuristicEngine.analyze`
  now applies the same `alert_policy`/`execution_trust` gates as the HTTP path
  (canary log-only, known signed app paths, trusted noisy rules at low
  confidence, agent helper PowerShell, dev-host activity). A signed known app in
  a user-writable path no longer alerts through the legacy path; unsigned
  variants still alert. No new rule, threshold or global suppression was added.
- OSINT stays mock/offline but scans more fields and propagates provenance:
  `sentinelx.extract_alert_indicators_detailed` scans description, process
  name/path, event type and nested evidence (depth 6) for public IPs, domains,
  URLs and sha256-style hashes, returning `field_sources`, `indicator_fields`,
  `source_command_line` and `fields_scanned`; flow extraction also reads
  `dns_answers`, `dns_queries`, `http_host`, `sni` and `url`.
  `alert_enrichment` stores `_extraction` in the threat report, publishes bus
  events and calls `telegram_notifier.notify_alert(db, item)` after commit for
  each created SentinelX alert (separate try/except boundaries).
- Explicit badges/notes: `provider_health` adds `badge`
  (`blocked`/`unverified`/`ok`/`degraded`), `degraded` and `note`;
  `/api/v1/sentinelx/rules` adds `osint_status` (`mode`, `badge`
  `LAB-ONLY`/`DEGRADED`/`OK`, `degraded`, `blocked`, `degraded_providers`,
  `unverified`, `note`). `/api/v1/detections/coverage` and
  `/api/v1/detections/network-coverage` add an additive `validation` object:
  `badge=BLOCKED`, `gate=AUD-29-13`, `scope=lab-only` and an explicit note that
  runtime coverage is not a production precision/recall claim.
- Frontend `SentinelX` shows the OSINT status badge/note and per-provider
  health badge/note; the stale "configured yes/no only" note was replaced.
  `npm run build` (`tsc -b && vite build`) passed from the worktree; the UI was
  not visually inspected in a browser in this session.

Verification (2026-12-30):
- Brain full suite on disposable PostgreSQL 16 / Redis 7 (`REQUIRE_INTEGRATION=1`,
  `pytest tests -q --import-mode=importlib -p no:cacheprovider --no-cov -rs`,
  exit 0): **1365 passed, 8 skipped**. Skips: 4 YARA tests (`yara-python`
  unavailable in the host venv) and 4 dnsmasq-binary tests (dnsmasq not installed
  in the host venv). Raw log:
  `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-30-session04-followup.txt`.
- `ruff check app tests --select E9,F63,F7,F82` -> `All checks passed!`;
  `compileall -q app tests` -> exit 0; `git diff --check` -> exit 0.
- Gate rerun on 2026-12-30 with the same `--enforce --min-recall 0.95
  --max-fpr 0.05` command: all six splits exit 0. Raw files:
  `raw/detection-quality-lab-{training,validation,regression}-2026-12-30.json`
  (TP/FP/FN/TN 120/0/0/120 each) and
  `raw/detection-quality-{training,validation,regression}-2026-12-30.json`
  (12/0/0/12, 16/0/0/9, 7/0/0/6). These are synthetic lab fixtures only;
  `production_claim=false`.
- Pilot logs review: the only pilot soak artifact
  (`raw/brain-soak-pilot-2026-12-27.txt`) is a 17-second, 2-agent summary
  (16 reports/16 accepted, no event payload or labels). `raw/etw-burst-2026-12-19.jsonl`
  has 301 real dev-host ETW rows but no labels, provenance manifest or split.
  Neither is a labelled operational corpus with checksum/provenance, so
  AUD-29-13 remains **BLOCKED** and no production precision/recall/FPR claim is
  made.
- Live OSINT providers (VirusTotal/AbuseIPDB/Shodan) and real Telegram delivery
  remain **BLOCKED** (no credentials/quota); only offline/mocked paths are
  tested. Native notification sound is not supported by the client and was not
  simulated.

## Session 05 — FP hardening from partial operational corpus (2026-12-31)

Input: local partial build `build-partial-20261231` from the redacted Windows
laptop 24h capture (raw not committed; corpus SHA-256
`a6641ea78c39fe2fd16d16fd354427f80dafd74b310176b1676e71981519833a`,
`capture_complete=false`, 19,597 benign rows + 3 malicious simulation rows).
This is an interim, non-production measurement; the final 24h build is still
being captured and AUD-29-13 remains blocked.

Before (`raw/detection-quality-operational-partial-20261231-before-rule-hardening.json`):
TP 3, FN 0, FP 437, TN 19,160, recall 1.0, FPR 2.23%, precision 0.0068,
F1 0.0135, MCC 0.0816; 3/3 malicious scenarios detected. FP rules: S009 366,
S004 99, S012 73, S007 4. All FP rows came from ETW process events with
`quality=etw-no-command-line`.

After rule versions `AEGIS-S007/S009/S012` 1.1
(`raw/detection-quality-operational-partial-20261231-after-rule-hardening.json`):
TP 3, FN 0, FP 105, TN 19,492, recall 1.0, FPR 0.54%, precision 0.0278,
F1 0.0541, MCC 0.1662; 3/3 scenarios still detected. FP rules: S004 99,
S009 34, S012 5, S007 3.

Changes:
- S007 (encoded command): scans `command_line` first; when absent, reads only
  legacy arguments after an executable extension (or a path with no directory
  separator) instead of matching `\x64` in a real Windows directory path.
- S009/S012 (interpreters / LOLBins): recognize default standard install paths
  (Microsoft Store PowerShell under `WindowsApps\Microsoft.PowerShell_*`,
  per-user python.org `AppData\Local\Programs\Python\Python3xx`, Node.js under
  `Program Files\nodejs\node.exe`). Suspicious command-line context or
  user/temp paths still fire; no generic `Program Files` allowlist was added.
- Tests: new regressions in `tests/test_detection_hardening.py`; the synthetic
  dev fixture now expects the standard Node.js path to be silent in S009.

Residual limits: 105 FP rows remain on this partial build — 99 hit S004
(user-writable Desktop project trees, package installers and security-software
ProgramData), 34 hit S009 on a project `.venv` Python, 5 hit S012 (Git for
Windows `curl.exe`), 3 hit S007. The dev-workload execution-trust gate is not
applied by the offline corpus replay; production filtering depends on it.

Verification:
- `pytest tests/test_detection_hardening.py tests/test_detection_rules.py
  tests/test_dev_workload_profile.py tests/test_false_positive_gates.py
  tests/test_execution_trust.py -q` -> **236 passed**.
- `scripts/tests/test_lab_corpus_v2.py scripts/tests/test_build_operational_corpus.py`
  -> **5 passed**.
- `detection_quality_corpus.py --enforce --min-recall 0.95 --max-fpr 0.05` on
  `corpus/lab-v2/{training,validation,regression}` -> all 3 exit 0, unchanged
  TP 120 / FP 0 / FN 0 / TN 242, precision/recall 1.0 each.
- `ruff check` on changed files -> All checks passed; `git diff --check` exit 0.
## Session 06 — Final 24h operational corpus and gate (2026-12-31)

Input: redacted operational corpus built after the local 24h capture completed
(`capture_complete=true`; Event Log ended 2026-12-31T16:17Z, ETW ended
2026-12-31T16:27Z). Corpus:
`docs/benchmarks/5.0/corpus/operational/windows-laptop-20261230T161729Z`
(75,305 rows: 75,302 benign, 3 malicious simulation rows; corpus SHA-256
`ee256212c9a27b7e064304e8bbe4f75b08aa2c2f05f73c409c8021667f9caf74`).
Raw capture files remain local under `.tmp` and are not committed; hashes,
provenance and redaction counters are in `manifest.json`.

Gate report: `raw/detection-quality-operational-24h-20261231.json`.
- `PYTHONPATH=aegis-brain python scripts/ap127_evidence.py --corpus <dir>
  --expected-sha256 ee256212c9a27b7e064304e8bbe4f75b08aa2c2f05f73c409c8021667f9caf74
  --label-source local-windows-laptop-24h-capture-20261230T161729Z
  --label-rule "Safe simulation descendant PID chain from simulation-labels.json; all other rows benign; ETW simulation window excluded"
  --enforce` -> exit 0; the report records `production_claim=true` after
  provenance/checksum validation (this confirms corpus provenance, not general
  prevalence representativeness).
- TP 3, FN 0, FP 1,086, TN 74,216; recall 1.0, FNR 0.0, FPR 1.44%, precision
  0.0028, specificity 0.9856, F1 0.0055, MCC 0.0521; 3/3 malicious scenarios
  detected (S016, S017, S018), benign scenario 0 detections.
- Per-rule benign fired: S004 1,057, S009 675, S012 28, S007 3 (a row can
  trigger multiple rules; unique FP rows 1,086).
- Compared with the partial build after hardening (FP 105 on 19,492 benign,
  FPR 0.54%), the full 24h background adds much more benign volume and a
  higher absolute FP count; the ratio stays below the 5% gate threshold, but
  precision is very low because only 3 malicious rows are present. FPs are
  concentrated in S004 (user-writable Desktop/project, package installer and
  ProgramData paths) and S009 (project `.venv` Python); the dev-workload gate
  is not applied in offline replay.

Limits and claim:
- Single laptop, one 24h window, `PROCESS_CREATED` rows only; 3 simulated
  malicious rows and 1 benign simulation; ETW rows lack command lines.
- The local provenance/checksum gate is verified; a general production
  precision/prevalence claim remains partial and requires a multi-host/pilot
  labelled corpus. API/UI badges (`BLOCKED`/`lab-only`) were not changed in
  this pass.
