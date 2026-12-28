# Kraken UI verification — frontend lane evidence (updated 2026-12-28)

## Current wave — Kraken File Analysis contract `17223d6` (2026-12-28)

Branch `feat/frontend-ga-ui`, app commit `b58099f` (Kraken UI change
`services/kraken/app/static/js/analysis.js` + `frontend/e2e/kraken-analysis.spec.ts`).
Contract reference: Kraken File Analysis `17223d670f85cda70e070824fed6358ccd0f508e`
and `docs/KRAKEN_STATIC_TRIAGE.md`; Kraken Deception `6baf20593171348ebc7c32907f88bd7542a299c3`
is backend/docs only in this wave. Live stack `127.0.0.1:13000` untouched.

### What the File Analysis UI now renders

- `analysis_status`, `verdict`, `verdict_reason`, confidence and
  `risk.status` / `risk.score` with explicit flags `experimental`,
  `labeled_corpus`, `not_antivirus_verdict`.
- Parser, coverage (`executed`/`skipped`/checks), declared limits,
  `indicators`, `static_triage.findings`, `network_literals`, `archive`
  (nothing extracted state), `next_step`, `limitations`.
- `detonation` including `partial` and `error`, with adapter status, reason,
  run id, partial flag/lifecycle/artifacts; `aegis_summary` with
  sandbox-awareness wording that never presents a sandbox result as safe.
- Missing/`not_assessed` status, null score and missing sections stay
  unknown/absent; they never become zero, safe or clean.
  `no_indicators_in_declared_checks` is not treated as benign.
- File name, report strings, evidence, findings and messages are escaped and
  rendered as text (never executable HTML). The Playwright spec seeds an XSS
  payload in a synthetic file name and evidence and checks rendered text.

### Fresh execution (disposable stack, real backends)

Cold start: Compose project `fga2`, volumes removed, migrations from zero,
images built `--no-cache`; Brain `3505501`, Kraken app from `17223d6` UI with
the `analysis.js` above, frontend bundle `index-BhV3RHDO.js` (`/api/v1`,
matches local build). Playwright 1.63.x / Chromium 153 in `node:22.24.0`.

| Check | Result | Evidence |
|---|---|---|
| `kraken.spec.ts`: Aegis cockpit reads real Kraken ingest, SSO popup opens standalone dashboard, Events/Plugins/Reports boot with local assets, no external requests | **2 passed** | `finalA.log` (includes per-event drill-through to `/kraken/events`) |
| `kraken-analysis.spec.ts`: login, capabilities, upload synthetic C++ sample, report separates status/verdict/risk/coverage/confidence/next-step, explicit risk flags, indicators/findings/network_literals/archive/limits/parser, never says sandbox ready/clean, XSS filename+evidence escaped | **1 passed** | `finalA.log` (1.3m) |
| `missing-data-honesty.spec.ts`: cockpit unknown severity and dashes instead of INFO/zeros | **passed** | `finalA.log` |
| `kraken-resilience.spec.ts`: Kraken container stopped; `/kraken/api/v1/health` fails; cockpit shows unreachable, disables open action, Aegis pages stay usable | **2 passed** (setup + 1) | `finalResilience.log`; Kraken restarted after |
| `suite-navigation.spec.ts`: Brain recreated with `KRAKEN_SSO_ENABLED=false`; Aegis standalone state, deep links, reload and history | **3 passed** | `finalSuiteNav.log`; normal Brain restored after |
| Static checks | **PASS** | `node --check services/kraken/app/static/js/analysis.js` exit 0; frontend `tsc -b`, lint, build, contrast exit 0 |
| Visual review (real stack) | **inspected, 0 page errors** | screenshots in `.tmp/fga2/soc-shots/`: `10-kraken-cockpit.png`, `12-kraken-analysis-report.png`, `13-kraken-events.png`; text readable, no horizontal clipping observed at 1440×900/1000 |

### Verdict and limits

- Kraken standalone UI + Aegis cockpit read-only + SSO drill-through +
  File Analysis contract rendering: **PASS (UI)** on the disposable stack.
- Kraken Deception `6baf205`: runtime live probes (CAPE/KVM detonation, RDP
  live, deception runtime claims) are **BLOCKED**; they are not presented as
  live functions or GA. The cockpit only shows deception data already
  ingested into Brain.
- Not run: real OIDC `sso.spec.ts` (needs Keycloak IdP), CAPEv2/KVM live,
  live stack read-only specs (`live-*.spec.ts`), Kraken retention/S3/packaging/
  backup claims (Owner Kraken, unchanged). **UI PASS is not Kraken GA.**

---

### Historical evidence (2026-12-26 and earlier, not rerun on this SHA)

# Historical Kraken UI verification — frontend lane evidence (updated 2026-12-26)


Scope: Kraken UI in standalone mode and in the Aegis suite, verified from
the frontend lane (`feat/frontend`). This is a
verification annex, not a second claim matrix: the product claim matrix is
owned by the Kraken lane in `docs/KRAKEN_CLAIM_MATRIX.md` (feat/kraken,
updated 2026-12-25). States below use the plan vocabulary:
`PASS`, `FAIL`, `BLOCKED`, `NOT STARTED`.

Environment rule respected throughout: no live stack
(`127.0.0.1:13000`) was modified or used for mutation-capable tests.
Every run below used isolated disposable stacks (projects `krakenalone`
and `suiteux`) that were removed with volumes afterwards; no leftover
containers from this lane exist.

## 1. UI inventory (verified against this branch)

Kraken UI = server-rendered templates (`services/kraken/app/templates/`)
plus vanilla JS (`services/kraken/app/static/js/`, vendored assets, no
external requests):

| Page | Route | Entry points |
|---|---|---|
| Dashboard | `/` | `dashboard.html`, `dashboard.js`, `activation.js`, `lab.js` |
| File Analysis | `/analysis` | `analysis.html`, `analysis.js` |
| Attack Events | `/events` | `events.html`, `events.js` |
| Operations | `/operations` | `operations.html`, `operations.js` (tabs: campaigns, sensors, topologies, lab runs, samples) |
| Plugins | `/plugins` | `plugins.html`, `plugins.js` |
| Reports | `/reports` | `reports.html`, `reports.js` |
| Account / Login / SSO | `/account`, `/login`, `/sso` | `account.html`, `login.html`, `sso.html` + `login.js`, `sso.js` |

Aegis cockpit = `frontend/src/components/pages/Kraken.tsx` (read-only
correlation, SSO drill-through) plus E2E specs `frontend/e2e/kraken.spec.ts`
and `frontend/e2e/suite-navigation.spec.ts`.

## 2. Standalone Kraken (isolated, real backend)

Stack: postgres + redis + Kraken app + sandbox broker, host port 38310,
code from `feat/frontend` at `8613137`.

| Check | Result | Evidence |
|---|---|---|
| First-run setup with one-time token (`scripts/create_admin.py --setup-token`) | PASS | admin created, redirected to dashboard, 0 page errors |
| Dashboard render (stats, charts, activation panel, native lab panel) | PASS | screenshot `.tmp/kraken-alone-01-dashboard.png` |
| Operations tabs baseline (this branch) | FAIL (pre-fix) | `aria-selected` unset, panels lack `role="tabpanel"`/`aria-labelledby`; `loadAll` uses `Promise.all`, one failing panel blocks the rest |
| Events sensor filter baseline | FAIL (pre-fix) | only SSH/HTTP/FTP/Telnet; SMB/RDP missing |
| File Analysis, benign C++ calculator | PARTIAL | job `COMPLETED`; report shows verdict `UNKNOWN`, confidence `low`, provenance `static-only; no execution, network or sandbox detonation`, 0 IOCs, limitations listed — the verdict label itself carries no reason or next step on this branch |

Follow-up (same day, same lane, on this branch — own minimal implementation,
no merge/copy of `feat/kraken` commits): the fixes below are implemented and
verified on `feat/frontend` itself, so they no longer wait for the merge.
The Kraken lane transcripts `871acab`/`69ea460`/`0722423` remain the
product-lane implementations; a future merge reconciliation compares them.

### 2.1 What the follow-up changed (all verified in §2.2/§3.1)

| Item | Change (frontend-owned UI code) | Files |
|---|---|---|
| `unknown` verdict wording | Bare `UNKNOWN` became "Not assessed": the backend Kraken static report has **no verdict field**, so the UI now shows the reason (from `provenance`/`limitations`) plus a next step derived from live engine availability — no new backend contract was needed, and no verdict is invented | `services/kraken/app/static/js/analysis.js` (`verdictExplanation`, jobs-table hint) |
| SSO return path | `sso.js` reads `&return=<page>` from the fragment after the assertion and resolves it **relative to the Kraken mount point** (never the host root, so the suite never leaves `/kraken/`). Allowlist: dashboard + `events`, `analysis`, `operations`, `plugins`, `reports`, `account`. Absolute URLs, schemes and backslashes fall back to the dashboard (no open redirect) | `services/kraken/app/static/js/sso.js` |
| Cockpit drill-through | `Kraken.tsx`: header button returns to the dashboard (`./`), per-event button returns to `/events`; assertion stays in the fragment, never in history/logs. Expired/failed SSO keeps the existing inline error | `frontend/src/components/pages/Kraken.tsx` |
| Operations tabs + per-panel errors | `role=tablist/tab/tabpanel`, `aria-selected`, roving tabindex, Arrow/Home/End support; each panel loads independently with its own error + Retry, so one failing endpoint no longer blocks the page | `operations.html`, `operations.js` |
| Events filter + retry | SMB/RDP options and sensor tones; failures render an inline error with Retry instead of a silent empty table | `events.html`, `events.js` |
| Chart data tables | Every dashboard chart has a "View data as table" `<details>` with the same numbers (screen-reader and chart-disabled access) | `dashboard.html`, `dashboard.js` |

### 2.2 Standalone verification of the changes (isolated, real backend)

| Check | Result | Evidence |
|---|---|---|
| Tabs semantics + keyboard (ArrowRight/End/Home) | PASS | 21/21 checks in isolated-browser run, 0 console errors |
| Chart table rows populated | PASS | same run |
| SMB/RDP filter options | PASS | same run |
| Jobs table + report show "Not assessed" with reason + next step, no bare `UNKNOWN` | PASS | same run (C++ `calc.cpp` job from the repro run) |
| Evil `return=https://evil.example/phish` rejected, no redirect | PASS | same run |

## 3. Suite Aegis + Kraken (isolated, real backend)

Stack: Aegis Brain + postgres + redis, Kraken app + DB + redis + sandbox
broker + activation controller (Docker socket needs `group_add "0"` on
Windows Docker Desktop), Aegis frontend (nginx `/kraken/` proxy), host
ports 38300/38301/38343. Synthetic fixtures: HMAC-signed Kraken ingest
(`POST /api/v1/ingest/kraken`, accepted 1, alert + incident created) and
one synthetic `attack_events` row in the isolated Kraken DB for the
Events page.

| Check | Result | Command / evidence |
|---|---|---|
| `kraken.spec.ts` suite vertical (cockpit → SSO → Kraken UI, no external assets) | PASS | `E2E_KRAKEN=1 E2E_BASE_URL=http://127.0.0.1:38301 E2E_NO_SERVER=1 npx playwright test e2e/kraken.spec.ts` → 3 passed (includes the new drill-through test) |
| Per-event drill-through lands on Kraken events (real SSO) | PASS | isolated browser run: cockpit row → `/kraken/events`, events list loads; 0 console errors |
| JS syntax (changed Kraken files) | PASS | `node --check` on `analysis.js`, `sso.js`, `operations.js`, `events.js`, `dashboard.js` |
| `suite-navigation.spec.ts` (Aegis works without Kraken, deep links) | PASS | same env, Kraken SSO disabled on Brain → 3 passed |
| Standalone Aegis lint/typecheck/build | PASS | `npm run lint` 0 errors, `npx tsc -b` 0, `npm run build` 0 |

Environment notes (not product defects): the activation controller needs
Docker-socket group access on Windows; without it the UI correctly shows
"controller is unavailable" instead of failing silently.

## 4. Gate table (frontend lane verdicts)

| Gate | Verdict | Evidence / owner |
|---|---|---|
| Kraken standalone UI boot, setup, login | PASS | §2 isolated run |
| Kraken standalone UI fixes on **this** branch | PASS (own implementation, §2.1–2.2) | tabs/keyboard, per-panel errors, chart tables, events filters + retry, verdict wording. Merge reconciliation with `871acab`/`69ea460` remains a coordinator task on merge |
| Aegis cockpit read-only + SSO drill-through | PASS | §3, `kraken.spec.ts` 3 passed |
| Aegis standalone without Kraken (+ deep links) | PASS | §3, `suite-navigation.spec.ts` 3 passed (rerun pre-follow-up; unaffected path) |
| Drill-through context (cockpit event → Kraken view) | PASS (§2.1, §3) | return-path allowlist + per-event button; lands on `/kraken/events`. Per-session deep link inside Kraken (event detail URL) remains a Kraken-lane handoff |
| RBAC negative tests in browser (viewer 403s) | PASS on `feat/kraken` | `k5_browser_smoke.py` per claim matrix |
| Screen-reader technology run | BLOCKED (no assistive tech available) | claim matrix gap; needs manual AT pass |
| C++ verdict wording (next step) | PASS on this branch | "Not assessed" + reason + next step from existing fields (§2.1). Coverage/unknowns enrichment from `0722423` is backend-side and remains the Kraken lane's |
| Retention/S3 differentials | PASS on `feat/kraken` (not re-run here) | `60b0637`, MinIO real tests per claim matrix |
| Packaging/backup/restore/benchmarks | PASS on `feat/kraken` (not re-run here) | `k6_backup_restore_drill.py`, `benchmark_kraken.py`, packaging tests per claim matrix |
| K8s/HA Kraken | BLOCKED (explicit non-scope until benchmark decision) | plan §7 |
| GA claim | NOT STARTED | blocked by the items above; nothing here certifies a gate |

## 5. Handoffs (updated)

1. **Coordinator:** merge `feat/kraken` (claim matrix + static triage +
   retention) and reconcile the overlapping UI files (`analysis.js`,
   `operations.js`, `events.js`, `dashboard.js`, `sso.js`): the same
   behaviors now exist in both lanes' implementations. On merge, re-run
   §2.2/§3 on the merged tree.
2. **Kraken lane:** (a) per-session deep link inside Kraken (cockpit event
   → Kraken event detail URL) — the drill-through lands on the events
   list today; (b) static-triage coverage/unknowns enrichment (`0722423`).
3. **Frontend lane follow-up (after merge):** re-run this annex's
   verifications on the merged build; remaining Aegis-side polish tracked
   in the UI audit.

## 6. What changed in this lane

This update adds the §2.1 UI changes (Kraken client-side templates/JS and
`Kraken.tsx` drill-through) plus the `kraken.spec.ts` drill-through
regression test. No backend, API, schema, Brain or agent code changed.
The previous annex (verification only) is preserved above; its gate rows
were updated in place. Test commands above are the evidence; no mocks
were presented as live proof — every run used real isolated backends.
