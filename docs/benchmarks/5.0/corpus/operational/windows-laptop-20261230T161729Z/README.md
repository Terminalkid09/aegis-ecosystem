# Operational local capture corpus (Windows laptop, 24h)

Redacted split corpus built from a local 24h operational capture on a single
Windows laptop (2026-12-30T16:17Z → 2026-12-31T16:17Z Event Log; ETW window
2026-12-30T16:27Z → 2026-12-31T16:27Z). Raw records stay local under `.tmp`
and are **not** committed; only this redacted corpus and its manifest are
versioned.

- Dataset version: `operational-windows-laptop-20261230T161729Z`
- Capture IDs: `windows-laptop-20261230T161729Z` (Event Log 4688),
  `windows-etw-20261230T162707Z` (ETW v2 process capture)
- Generator: `scripts/build_operational_corpus.py` (SHA-256 recorded in manifest)
- Generated at: `2026-12-31T17:34:33Z`
- License: AGPL-3.0-only (repository LICENSE)
- Samples: **75,305** (75,302 benign, 3 malicious); `capture_complete: true`
- Layout: `benign.jsonl`, `suspicious.jsonl`, `manifest.json`
- Corpus SHA-256: `ee256212c9a27b7e064304e8bbe4f75b08aa2c2f05f73c409c8021667f9caf74`
  (see `manifest.json` for per-file and raw-capture SHA-256, file sizes and
  redaction counters)

## Labels and provenance

Labels come from the declared safe local simulation scripts
(`simulation-labels.json`, hashed in the manifest). Only descendant processes
of each simulation's PowerShell launcher, attributed through the 4688 PID
chain, are labelled from the simulation metadata; all other captured rows are
background benign. ETW rows inside the simulation window are excluded because
ETW process events have no command line to attribute safely.

Safe simulations only: no malware, no network egress, no persistent changes.
The three malicious rows are `whoami` discovery (AEGIS-S018), autorun
registration (AEGIS-S016) and scheduled-task creation (AEGIS-S017).

## Redaction

Host, username, domain\user, SID, email, Windows user profile path and IPv4
values are redacted with deterministic placeholders before writing. The
manifest records redaction rule counters and the post-build self-check; raw
capture files are not copied into this directory.

## Limits

- Single laptop, one 24h window, local operational background; not a
  multi-host or production-prevalence benchmark.
- The corpus contains `PROCESS_CREATED` rows only (Windows 4688 and ETW);
  command lines are often absent on ETW rows.
- Only three malicious simulation rows and one benign simulation row are
  labelled; recall on this corpus is a scenario check, not a general
  production precision/recall claim.
- The offline replay does not apply the dev-workload gate; false positives
  on benign rows remain an operational signal and are reported honestly.

## Verify

From the repository root:

```bash
PYTHONPATH=aegis-brain python scripts/ap127_evidence.py \
  --corpus docs/benchmarks/5.0/corpus/operational/windows-laptop-20261230T161729Z \
  --expected-sha256 ee256212c9a27b7e064304e8bbe4f75b08aa2c2f05f73c409c8021667f9caf74 \
  --label-source "local-windows-laptop-24h-capture-20261230T161729Z" \
  --label-rule "Safe simulation descendant PID chain from simulation-labels.json; all other rows benign; ETW simulation window excluded" \
  --enforce
```

Recorded report: `docs/benchmarks/5.0/raw/detection-quality-operational-24h-20261231.json`.
