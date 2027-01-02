# Brain Detection session 08 — verified system processes, malware containment and SentinelX rule proposals (2026-12-30)

This document records work done after session 07 on branch
`5.0/par-brain-detection`. It is evidence for the current working tree, not a
production or GA claim.

## Implemented in this pass

- **Verified OS-process baseline** (`app/services/system_processes.py`):
  protected process classification uses name, trusted path, parent process,
  user, signature and command line. Only a coherent core-OS baseline is
  protected (Windows: `svchost`, `services`, `lsass`, `wininit`, `winlogon`,
  `csrss`, `smss`, `explorer`, `dwm`, `sihost`, `fontdrvhost`, `spoolsv`,
  `wmiprvse`, `System`, `Registry`, `Memory Compression`; Linux core daemons
  with trusted paths and root user). The check is fail-open: renamed binaries,
  untrusted paths, unexpected parents, suspicious command lines, signature or
  user mismatches are NOT protected, so malware stays detectable and
  containable.
- **No system-process noise and no accidental stop**: verified system process
  events are skipped by the heuristic engine and Redis consumer, verified
  benign system-process alerts are suppressed on the HTTP path, UEBA and
  correlation suppression checks, while evidence with malware/persistence
  markers is never suppressed. Destructive actions (`kill_process`,
  `kill_process_tree`, `quarantine_binary`, `remove_persistence`,
  `eradicate`) are blocked for protected processes in playbooks, approval
  decisions and Redis auto-remediation (status `blocked` with audit). The
  host-wide anomaly alert no longer uses the misleading process name `System`.
  `resolve` closes a verified benign system-process alert as `close_safe` with
  reason `protected_system_process:...`.
- **Malware/persistence diagnosis and approval-gated containment**:
  `alert_resolution` now reports `system_process`, `malware`
  (`suspected_malware`, `has_persistence`, indicators) and `containment`
  (eligibility, actions, blocked reason). Confirmed malware/persistence alerts
  recommend `needs_investigation` with `request_containment`; the diagnosis
  never executes anything. New authenticated endpoint
  `POST /api/v1/telemetry/alerts/{alert_id}/containment-request` requires
  `confirm=true`, refuses protected processes or non-eligible alerts (409),
  creates `RemediationAction` rows in `pending_approval` and writes audit
  (`containment_request` / `containment_request_refused`). Approval supports
  multiple actions (`kill_process_tree`, `quarantine_binary`,
  `remove_persistence`, `collect_ioc`, `isolate_host`, `verify`); only an
  approval queues the matching command, and approval remains idempotent.
- **SentinelX custom rule proposals** (`app/services/sentinelx_rule_proposals.py`):
  scans recent non-false-positive alerts, groups them by
  `event_type|process|parent`, skips verified system processes and ignored
  event types, and builds a candidate only from a cluster. A candidate is
  proposed only when all gates pass: support >= 3 events; breadth >= 2 distinct
  hosts OR >= 2 distinct days; at least 2 stable conditions (`process_name`,
  `parent_process_name`, a generalized command-line token/regex or suspicious
  path marker); no exact IP, domain, URL, hash or user literal; and 0 matches
  against benign controls (built-in OS baseline plus historical
  false-positive events). Duplicate condition signatures of existing
  `CustomRule` rows are rejected. Stored proposals live in `app_settings`
  (`sentinelx.rule_proposals`) with validation counts and a rejection sample.
  Authenticated admin endpoints: `GET /api/v1/sentinelx/rule-proposals`,
  `POST /api/v1/sentinelx/rule-proposals/scan`,
  `POST /api/v1/sentinelx/rule-proposals/{id}/approve` (creates an inactive
  `CustomRule` by default, no auto-remediation, audit
  `sentinelx.rule_proposals_scan`/`sentinelx.rule_proposal_approved`).
  A fail-soft refresh hook with 300 s throttle runs after automatic alert
  enrichment.
- **Frontend**: alert resolution panel shows the protected-process and
  malware/persistence diagnosis plus a "Request containment (approval
  required)" button with an explicit browser confirmation. SentinelX page
  shows validated custom rule proposals, validation explanation, scan and
  approve-as-inactive actions for admins. TypeScript build passes; UI was not
  visually reviewed in a browser in this pass.

## Verification

- Brain full suite against disposable PostgreSQL 16 (`127.0.0.1:25437`,
  database `aegis_test`) and Redis 7 (`127.0.0.1:26384`), with
  `REQUIRE_INTEGRATION=1`, `-x`, locust stress ignored:
  **1434 passed, 9 skipped** in 155.39 s.
- New tests: `test_system_process_protection.py`,
  `test_alert_containment.py`, `test_sentinelx_rule_proposals.py`:
  **18 passed**.
- Targeted regression tests: `test_alert_resolve_truth.py`,
  `test_alert_resolution_workflow.py`, `test_approval_gate.py`,
  `test_remediation_truth.py`, `test_detection_rules.py`,
  `test_heuristic_engine.py`, `test_sentinelx_automation.py`:
  **229 passed**.
- Additional FP/telemetry/context checks: `test_system_process_protection.py`,
  `test_telemetry.py`, `test_false_positive_gates.py`,
  `test_false_positive_regressions.py`, `test_detection_context.py`,
  `test_correlation_alerts_quality.py`, `test_execution_trust.py`:
  **70 passed**.
- Ruff check on all changed Python files: **All checks passed**.
  `compileall`: exit 0.
- lab-v2 corpus report regenerated with `--enforce --no-results`: **TP 120,
  FN 0, FP 0, TN 242, recall 1.0, FPR 0.0, precision 1.0, F1 1.0,
  scenarios 65/65 detected**.
- Frontend `npm run build` (`tsc -b && vite build`): exit 0.

## Limits and handoffs

- No live process stop/quarantine was executed on a real agent or endpoint;
  command delivery is verified only at the queue boundary and approval tests.
- No real external OSINT credentials and no labeled operational dataset
  (AUD-29-13 remains blocked). Rule-proposal validation uses synthetic alerts
  and local benign controls in tests; thresholds are not calibrated on
  production telemetry.
- `yara-python` remains unavailable on host Python 3.15; 9 skipped tests are
  environment-gated or YARA compiler tests and are not claimed as rerun.
- Frontend UI changes compile but were not visually checked or run through
  Playwright in this pass.
- No push, merge, tag, live firewall/DNS apply, agent change or production
  deployment was performed.
- `docs/PLAN_5.0/STATUS.md` was left untouched to avoid a shared-file conflict;
  append the session 08 handoff separately.
