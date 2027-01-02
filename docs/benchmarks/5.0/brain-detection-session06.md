# Brain Detection session 06 — backend hardening and synthetic lab-v2 (2026-12-30)

This document records work done after the previous baseline (`1374 passed,
8 skipped`, commit `74e654f`). It is evidence for the current working tree,
not a production or GA claim.

## Implemented in this pass

- **Policy / firewall / DNS validation**: refuse catch-all `block` rules
  (`/0` or wildcard match CIDR), `icmp` with ports, `scope=both` and
  `src_ports` on providers that do not support them; explicit DNS
  action conflict error. Linux `aegis_agent` rules with IPv6 CIDR are not
  reported as applicable (`expected_ruleset_hash` returns `None`, device row
  is `failed` with a clear detail). New authenticated
  `GET /api/v1/policy/providers/support` returns a static
  `supported` / `unsupported` / `not_available` support matrix.
- **SentinelX / OSINT automation**: durable Redis job queue with dedupe,
  lease, bounded attempts with backoff, dead-letter, 7-day TTL, lost-state
  accounting, `GET /api/v1/sentinelx/jobs`, and fail-soft processing of pending
  jobs from `auto_enrich_new_alerts`. DNS proposals report explicit
  conflicts; IP/domain assessments expose `assessment` and `rationale`.
  Provider calls remain one-request/no-retry and still fail closed to
  `unknown` when coverage is incomplete.
- **YARA**: manual rule validation checks balanced parentheses, rule name,
  non-empty condition, and native compilation when `yara-python` is available;
  scan requires explicit `rule_ids` when more than 50 rules are active and
  rejects missing/inactive selections. Response includes `rules_available`,
  `rule_ids`, `truncated: false` and `syntax_validated_by_compiler`.
- **Telegram**: `_send` performs at most one bounded retry (`2` attempts total)
  for retryable HTTP errors/exceptions; error text and logs are redacted; the
  existing 400 plain-text fallback is unchanged.
- **Sigma**: duplicate rule IDs are loaded once (first wins), malformed YAML
  and unsupported modifiers remain excluded and reported.
- **Synthetic corpus lab-v2**: `scripts/generate_lab_corpus_v2.py` generates
  disjoint `training` / `validation` / `regression` splits with benign,
  malicious and malformed fixtures, scenario labels, manifest, README and
  per-split reports. `scripts/detection_quality_corpus.py` adds additive
  dimensions (`os`, `sensor_family`, `sensor_quality`), `per_rule_family`
  and scenario-level detection metrics without changing the v1 schema.

## Corpus lab-v2 (synthetic, not real telemetry)

- Provenance: generated deterministically by the repository script; synthetic
  identities, timestamps, RFC 5737 documentation IPs and RFC 2606 domains.
- License: AGPL-3.0-only (repository), `production_claim: false`.
- Path: `docs/benchmarks/5.0/corpus/lab-v2/`.
- Dataset SHA-256: `d479011afbd17d4625dfb08ad315c274cf3a95c79523839a677f194bfcfe4c05`.
- Validation corpus SHA-256:
  `697569e1dd8df22530dbcd94ce6b88458e8ee10d60b71403b6da788f274eed33`.
- Validation (`--enforce`, exit 0): TP 120, FN 0, FP 8, TN 234, recall 1.0,
  FPR 0.0331, precision 0.9375.
- Known finding left unfixed: all 8 FPs are `AEGIS-S009` on
  `node.exe` under `C:\Program Files\nodejs\node.exe` in
  `benign_windows_localhost_loopback`. This is reported as a realistic
  uncovered benign case; the rule was not tuned on the validation split.
- Operational labelled production corpus with real traffic and license is
  still absent: AUD-29-13 remains **BLOCKED**.

## Verification run in this pass

| Check | Command context | Result |
|---|---|---:|
| Brain full suite on disposable PostgreSQL 15 / Redis | host Python 3.15 venv, `pytest tests -q` | **1396 passed, 9 skipped**, exit 0 |
| YARA tests with `yara-python 4.5.4` | isolated Python 3.13 venv (`test_fim_yara`, `test_yara_feed`, `test_yara_manual_validation`) | **22 passed**, 0 skipped, exit 0 |
| Real `dnsmasq 2.91` tests | disposable Linux container + dnsmasq-base (`test_policy_dnsmasq`, `test_policy_api`, `test_policy_validation`) | **19 passed**, 0 skipped, exit 0 |
| Sigma engine + quality | `test_sigma_engine`, `test_sigma_quality` | **35 passed**, exit 0 |
| lab-v2 corpus checks | `scripts/tests/test_lab_corpus_v2.py` | **3 passed**, exit 0 |

The 9 host skips were the 5 YARA tests lacking `yara-python` on Python 3.15
and 4 dnsmasq tests lacking the binary on Windows. They are not claimed as
passes from the host run; the isolated runs above cover those cases.

Raw logs: `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-30-session06.txt`,
`raw/yara-py313-2026-12-30.txt`,
`raw/dnsmasq-container-2026-12-30.txt`,
`raw/lab-corpus-v2-tests-2026-12-30.txt`,
`raw/sigma-quality-2026-12-30.txt`.

## Limits and handoffs

- No live firewall/DNS apply on real devices was performed; backend validation
  and disposable dnsmasq were exercised only.
- `aegis-agent/**` applier behavior (Windows/Linux IPv4/IPv6, rollback and
  verification) remains Agents/Network ownership. Backend support matrix is
  honest about `aegis_agent` limitations, but device-side evidence is needed.
- No real external OSINT provider credentials or live Telegram delivery were
  used or tested; tests use fakes/local services. Real provider quotas,
  outage behavior and Telegram admin commands need authorized live acceptance.
- `frontend/**` was not modified; UI for support matrix, SentinelX jobs and
  Telegram settings/commands remains Frontend ownership.
- API schema changes in `aegis-brain/app/api/schemas/**`,
  `aegis-brain/app/api/v1/telemetry.py`, `flows.py`, `app/core/health.py`,
  `docs/API_CONTRACTS_5.0.md` were not touched; `GET /api/v1/policy/providers/support`
  and `GET /api/v1/sentinelx/jobs` are additive Brain routes and need a Brain API
  contract check/registration decision if the API owner wants them in the
  shared contract document.
- No soak, remote CI/PR, production packaging, clean install or real OIDC was
  run. Brain/Aegis GA is **not** declared.
