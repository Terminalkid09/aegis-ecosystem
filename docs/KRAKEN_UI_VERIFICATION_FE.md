# Kraken UI verification — frontend lane evidence (2026-12-26)

Scope: Kraken UI in standalone mode and in the Aegis suite, verified from
the frontend lane (`feat/frontend`, commit base `8613137`). This is a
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

The pre-fix failures are already fixed on `feat/kraken` and were **not**
duplicated here (those files are owned/active in the Kraken lane):
`871acab` (per-panel errors + full tab keyboard semantics),
`69ea460` (accessible chart tables + dashboard error retry),
`0722423` (bounded C/C++ static triage with unknowns/coverage),
plus smb/rdp filter options. Merge of `feat/kraken` into the integration
line is the remaining gate for these items; this lane did not reimplement
them.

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
| `kraken.spec.ts` suite vertical (cockpit → SSO → Kraken UI, no external assets) | PASS | `E2E_KRAKEN=1 E2E_BASE_URL=http://127.0.0.1:38301 E2E_NO_SERVER=1 npx playwright test e2e/kraken.spec.ts` → 2 passed |
| `suite-navigation.spec.ts` (Aegis works without Kraken, deep links) | PASS | same env, Kraken SSO disabled on Brain → 3 passed |
| Standalone Aegis lint/typecheck/build | PASS | `npm run lint` 0 errors, `npx tsc -b` 0, `npm run build` 0 |

Environment notes (not product defects): the activation controller needs
Docker-socket group access on Windows; without it the UI correctly shows
"controller is unavailable" instead of failing silently.

## 4. Gate table (frontend lane verdicts)

| Gate | Verdict | Evidence / owner |
|---|---|---|
| Kraken standalone UI boot, setup, login | PASS | §2 isolated run |
| Kraken standalone UI fixes (tabs, per-panel errors, chart tables, events filters, C++ triage) | PASS on `feat/kraken`, pending merge — BLOCKED on integration from this lane | `871acab`, `69ea460`, `0722423` + `test_ui_k5.py`, `k5_browser_smoke.py`; coordinator merges |
| Aegis cockpit read-only + SSO drill-through | PASS | §3, `kraken.spec.ts` 2 passed |
| Aegis standalone without Kraken (+ deep links) | PASS | §3, `suite-navigation.spec.ts` 3 passed |
| Drill-through context (cockpit event → Kraken view) | NOT STARTED (handoff) | SSO always lands on Kraken dashboard; needs Kraken-side return-path support in `sso.js` + cockpit link |
| RBAC negative tests in browser (viewer 403s) | PASS on `feat/kraken` | `k5_browser_smoke.py` per claim matrix |
| Screen-reader technology run | BLOCKED (no assistive tech available) | claim matrix gap; needs manual AT pass |
| C++ `unknown` verdict wording (next step) | PARTIAL | provenance/limitations shown; summary still shows bare `unknown` — owner: Kraken lane |
| Retention/S3 differentials | PASS on `feat/kraken` (not re-run here) | `60b0637`, MinIO real tests per claim matrix |
| Packaging/backup/restore/benchmarks | PASS on `feat/kraken` (not re-run here) | `k6_backup_restore_drill.py`, `benchmark_kraken.py`, packaging tests per claim matrix |
| K8s/HA Kraken | BLOCKED (explicit non-scope until benchmark decision) | plan §7 |
| GA claim | NOT STARTED | blocked by the items above; nothing here certifies a gate |

## 5. Handoffs

1. **Coordinator:** merge `feat/kraken` (UI fixes + claim matrix + static
   triage + retention) into the integration line; then re-run §2/§3
   verifications on the merged tree (expected: tabs, errors, chart
   tables, filters and C++ triage all green).
2. **Kraken lane:** (a) verdict wording — when only Kraken static ran,
   say "not assessed by static triage" with reason + next step instead of
   bare `unknown` in the jobs table/summary; (b) SSO return path so a
   cockpit drill-through lands on the originating Kraken view.
3. **Frontend lane follow-up (after merge):** add per-event drill-through
   in `Kraken.tsx` once (b) exists; add browser spec for tab keyboard
   and per-panel retry on the merged build.

## 6. What changed in this lane

No product code changed: the Kraken-side UI files are owned and actively
fixed in `feat/kraken`, and the cockpit showed no reproducible
frontend-owned gap. Only this verification annex was added. Test
commands above are the evidence; no mocks were presented as live proof —
the only mocked thing was a route-level fixture in earlier Aegis specs,
not in these runs.
