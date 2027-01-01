# Brain Detection session 07 — resolve workflow, extended OSINT, Sigma and UI (2026-12-30)

This document records work done after session 06 (`6d93847`) on branch
`5.0/par-brain-detection`. It is evidence for the current working tree, not a
production or GA claim.

## Implemented in this pass

- **Evidence-based alert resolve (all resolve paths)**: new read-only
  diagnosis service (`app/services/alert_resolution.py`) classifies one alert
  or a pool as `close_safe`, `needs_investigation`,
  `blocked_unverified_remediation` or `manual_review`. It checks duplicate /
  canonical alert, stale alert without recurrence, false-positive disposition,
  sensor/quality defects (loopback, zero-payload, degraded sensor), recovered
  telemetry spikes (later sample below the absolute threshold), OSINT /
  threat-report signals, open incidents and unverified remediation.
  `GET /api/v1/telemetry/alerts/{id}/resolution-plan` returns the diagnosis and
  proposed actions without mutations. `POST /api/v1/telemetry/alerts/resolve-workflow`
  defaults to `dry_run=true`, supports scopes `safe|stale|duplicates|spikes`,
  closes only `close_safe` alerts without blockers, and writes full audit
  evidence (`resolution_evidence`, operator reason). The single-alert resolve
  accepts optional `reason`, `evidence` and requires `confirm_risk=true` plus a
  reason for confirmed active risk; legacy behavior and audit outcome are
  preserved. Automatic suppression, remediation or rule changes are never
  applied.
- **OSINT surface, local-first**: new `app/services/osint_extended.py` parses
  local Feodo Tracker, CIRCL, NVD and Spamhaus feeds (`OSINT_LOCAL_FEED_DIR`),
  adds keyed URLScan.io and AlienVault OTX adapters (only when keys are
  configured), optional Spamhaus DNSBL (`OSINT_SPAMHAUS_DNSBL_ENABLED`) and
  optional online NVD (`OSINT_NVD_ONLINE_ENABLED`, default off). Extended
  sources are added only when active or matched, so legacy provider contracts
  stay unchanged. `extended_sources` is additive. Authenticated
  `GET /api/v1/osint/feeds/status` (no key values) and `GET /api/v1/osint/cve/{id}`
  expose feed status and local-first CVE lookup.
- **SentinelX**: `evaluate_ip_report` / `evaluate_domain_report` incorporate
  extended feeds, URLScan/OTX and DNSBL in provenance, coverage, evidence and
  malicious/suspicious labels; verdicts remain propositional and no automatic
  firewall/DNS/alert/rule action is taken.
- **Detection FP and custom rules**: `rule_script_interpreter_abuse` (S009)
  fires only on `PROCESS_CREATED`, removing false positives on network
  telemetry. Five Sigma rules added (26 → 31): firewall denied cleartext remote
  ports, flow to cleartext remote port, certutil download/decode, security
  service/firewall tamper through sc/sc/net/netsh, and crontab modification
  through sudo, each with positive and negative tests.
- **Frontend**: alert detail shows the read-only resolution diagnosis
  (recommendation, reasons, proposed actions, confirmation requirement,
  blockers, `auto_remediation_attempted=false`). A "Resolve workflow" panel
  offers scope selection, read-only preview and explicit apply. Playwright
  covers diagnosis rendering, preview `dry_run=true` leaving the alert open,
  and unauthenticated rejection (401).
- **Policy/firewall/DNS verification**: reran real dnsmasq 2.91 tests in a
  disposable container (sinkhole apply/query/rollback, block NXDOMAIN, bad
  syntax) and the privileged nftables live check (baseline connection, apply
  block rule, connection blocked, rollback restores connectivity).

## Verification

- Brain full suite against disposable PostgreSQL 15 and Redis
  (`REQUIRE_INTEGRATION=1`, `-x`, locust stress ignored): **1414 passed,
  9 skipped** (191 skipped tests are YARA compiler tests without
  `yara-python` on Python 3.15 plus environment-gated cases). 3m14s.
- Ruff check on all changed Python files: **All checks passed**. `compileall`: exit 0.
- Targeted resolve tests: `test_alert_resolve_truth.py` + 
  `test_alert_resolution_workflow.py`: **34 passed**.
- OSINT/SentinelX tests: `test_osint.py`, `test_osint_extended.py`,
  `test_sentinelx_osint_provenance.py`, `test_sentinelx_provider_health.py`,
  `test_sentinelx_automation.py`, `tests/integration/test_osint_no_credentials.py`,
  `test_integration_settings.py`: **57 passed** (with integration env).
- Sigma/custom rules: `test_sigma_engine.py`, `test_network_coverage.py`,
  `test_sigma_quality.py`, `test_rule_catalog.py`, `test_detection_rules.py`,
  `test_heuristic_engine.py`, `test_ueba.py`: **42 + 209 passed** across runs.
- lab-v2 corpus report regenerated with `--enforce --no-results`: **TP 120,
  FN 0, FP 0, TN 242, recall 1.0, FPR 0.0, precision 1.0**; `scripts/tests/test_lab_corpus_v2.py`: 3 passed.
- Real dnsmasq container (`dnsmasq 2.91`, Debian 13 disposable container):
  `test_policy_dnsmasq.py`, `test_policy_api.py`, `test_policy_validation.py`:
  **19 passed**.
- Real nftables container (`nftables v1.1.3`, privileged disposable container):
  `infra/policy/nftables_live_check.py`: **PASS** (rule applied, connection
  blocked, rollback restored, ruleset hash `f0b1ae3536736b337e3dfdce1e9e8503`).
- Frontend `npm run build` (`tsc -b && vite build`): exit 0. Playwright against
  local Brain (current working tree, disposable Postgres/Redis) and Vite dev:
  `alert-resolution-workflow.spec.ts` with setup: **2 passed** (6.2s).

## Limits and handoffs

- No real external OSINT provider credentials: keyed URLScan/OTX adapters and
  live Spamhaus DNSBL/online NVD were tested only with local fixtures/mocks.
  Real provider quotas and outage acceptance remain open.
- No labeled real operational dataset: AUD-29-13 remains **BLOCKED**; lab-only
  corpus metrics are not production accuracy claims.
- `yara-python` is absent on Python 3.15; the isolated Python 3.13 YARA venv
  from session 06 was not recreated in this pass. YARA compiler tests remain
  skipped (9 skips) and are not claimed as rerun.
- No live firewall/DNS apply on real devices. Only disposable containers were
  used; `aegis-agent/**` remains untouched and its device applier is not
  verified here.
- No real Telegram delivery, remote CI/PR, soak, clean install or production
  packaging was run. No push, merge, tag or remote action was performed.
- `docs/PLAN_5.0/STATUS.md` was left untouched to avoid a shared-file conflict;
  append the session 07 handoff separately.
