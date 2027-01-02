# Frontend readiness matrix — `feat/frontend-ga-ui` (2026-12-28)

> Nota 2026-12-31 (corsia Agents/Network): questo documento fotografa la wave frontend del 2026-12-28. Dopo tale data R6 è stato ricertificato **PASS** su WSL Ubuntu nativo 2 vCPU dedicato (1x 3.30%, 2x 4.45%, 10k 4.07%; `docs/benchmarks/5.0/raw/apn-r6-2026-12-31-wsl-final/`) e la paginazione flow è stata verificata in E2E live 78/78 (`raw/flow-e2e-pagination-20261231/`). Le righe "R6 gate remains FAIL / Network R6 remains FAIL / Network/Sensors GA gate FAIL" restano il verdetto di quella wave; il soak 7g resta sospeso e GA piena non dichiarata. Dettagli in `docs/PLAN_5.0/STATUS.md` (blocco 2026-12-31).

> Nota 2027-01-02 (integrazione 5.0): aggiunta la pagina **SOC Workbench** (Correlation, Scheduled Hunts, Detection Proposals) e il pannello ingest health/SLO/history in **Log Sources**; alert list/detail mostra dedup (`seen_count`/`dedup_key`) separato dalla prevalenza; chiavi React delle righe flusso senza collisioni; Kraken UI tokenizzata e wording retired-lab. Suite Playwright reale completa **69 passed, 9 skipped, 0 failed** (1.7m), inclusi `soc-workbench.spec.ts` (3 passed), `live-kraken-pages` e `live-network-coverage`; i 9 skip sono condizioni/env esistenti e documentati in `docs/PLAN_5.0/STATUS.md` (2027-01-02), nessuno skip mascherato. Nessuna revisione visiva manuale né screen reader in questa passata.

## Current wave — fresh evidence on 2026-12-28

Scope: UI frontend Aegis/Kraken, API client, browser tests and owned UI docs.
Branch `feat/frontend-ga-ui`, base/previous upstream `76d5ccb56835c9622b1955a8e93250956b7528c2`.
App commits: `170a2d9` (detection profile, explanation, remediation
verification) and `b58099f` (Kraken static triage UI). Test-config commit
`7bd4f93` adds failure screenshots; this docs commit follows it. The final
branch SHA is reported in the handoff. Live stack `http://127.0.0.1:13000/`
was never touched.

Contract inputs checked by the fresh tests:

| Input | SHA | What was verified |
|---|---|---|
| Brain | `3505501cc17c2a00ccc469b3852172f23cfeb064` | Additive `detection_profile` from `GET /telemetry/agents` (default `standard`, `dev` only when server-authorized); admin PUT/DELETE, permissions, audit; `operator_attested` vs technical `verified` semantics, `resolution_satisfied`, `verification_basis`, 400/409 paths, idempotent replay, audit |
| Kraken File Analysis | `17223d670f85cda70e070824fed6358ccd0f508e` | `kraken.analysis_report.v1` fields rendered as untrusted text; `not_assessed`/null score never becomes zero/safe/clean; `no_indicators_in_declared_checks` is not benign |
| Kraken Deception | `6baf20593171348ebc7c32907f88bd7542a299c3` | Backend/docs only in this wave; no UI change. Runtime live deception probes remain blocked and are not presented as live/GA |
| Network / Sensors | `7c77227a2e45e3b0c021c645da1fb5d7764f06b4` | R6 gate remains FAIL (owner network). UI PASS does not turn the Network gate green |

Environment: disposable Compose project `fga2`, network `fga2_default`,
containers `fga2-{brain,frontend,kraken,kraken-control,postgres,redis,kraken-db,kraken-redis}`.
Collision check found only existing `fga2` resources; `down -v --remove-orphans`
removed all volumes; fresh cold start ran Alembic migrations from zero
(`Alembic migrations applied successfully`, `Kraken database migrations applied`).
Images were rebuilt `--no-cache`; the served frontend bundle was
`index-BhV3RHDO.js` + `api-BC7a4kg3.js` (same hashes as the local build, `/api/v1`
base URL confirmed). Runner: Playwright `1.63.x` (package `^1.63.0`), Chromium 153
headless in `node:22.24.0` on the disposable network; Docker 29.5.3, Compose
v5.1.4, host Windows 11 / Git Bash. Build note: the first cold frontend build
inherited a Git-Bash-converted `VITE_API_URL`; the frontend image was rebuilt
with `MSYS2_ENV_CONV_EXCL=VITE_API_URL` and the bundle was checked before tests.

Static checks (fresh, same source): `npx tsc -b` exit 0; `npm run lint` exit 0
(0 errors, 4 pre-existing `set-state-in-effect` warnings in `SettingsPage.tsx`);
`MSYS2_ENV_CONV_EXCL=VITE_API_URL MSYS2_ARG_CONV_EXCL='*' VITE_API_URL=/api/v1 npm run build` exit 0 (served bundle hash matched the local build); `node scripts/check-contrast.mjs`
exit 0 (34/34 pairs PASS, dark and light); `node --check services/kraken/app/static/js/analysis.js`
exit 0.

Fresh real-backend E2E on the cold stack (`retries: 0`, no mocks for product
backend claims, no `waitForTimeout` as synchronization, no new skips):

| Log | Specs | Result |
|---|---|---|
| `finalA.log` | a11y-smoke, cpu-ram-mapping, flow-filters, keyboard, kraken-analysis, kraken, missing-data-honesty, pages, session, smoke, stale-pagination, telegram-settings, time-machine, ui-states, users | **61 passed** (2.6m) |
| `finalB.log` | alert-case-remediation, detection-profile, fleet-health, visual-data | **10 passed** (39.1s) |
| `finalContracts.log` | brain-contracts | **6 passed, 1 skipped** (1.2m); existing skip: `No real SentinelX verdict in the isolated stack (requires provider data/fixture)` at `brain-contracts.spec.ts:545` |
| `finalGate.log` | brain-approval-gate | **4 passed** (56.2s) |
| `finalResilience.log` | kraken-resilience (`fga2-kraken` stopped during the run, then restarted) | **2 passed** (23.2s) |
| `finalSuiteNav.log` | suite-navigation (Brain recreated with `aegis-only.override.yml`, `KRAKEN_SSO_ENABLED=false`; restored afterwards) | **3 passed** (16.1s) |

Total fresh execution: **86 passed, 1 skipped, 0 failed**, with the existing
skip above. Pacing: enroll batches were separated by 65 s sleeps because Brain
limits `POST /enroll/enroll` to 10/minute per IP. Each batch includes the shared
setup test. Failure artifacts (`trace: retain-on-failure`, `screenshot: only-on-failure`)
are configured; the final clean runs produced no failures.

### View verdicts (current wave)

| Area | Verdict | Fresh evidence |
|---|---|---|
| Dashboard CPU/RAM charts | PASS (UI) | `cpu-ram-mapping`, `visual-data`: real telemetry samples, accessible data table capped at 50, explicit local/UTC labels, stale warning; screenshot `01-dashboard.png` (61 samples) |
| Fleet / sensor health | PASS (UI) | `fleet-health`: fallback degraded, none not collecting, etw recovery; `detection-profile`: server-read badge, dev details, admin controls, reset/reload, viewer read-only, 403 + audit, malformed DB seeds fail closed, client capability marker ignored; screenshots `04`, `02b` |
| Alerts / explanation / remediation | PASS (fresh Brain 3505501) | `alert-case-remediation`, `brain-contracts`, `brain-approval-gate`: facts/inferences/unknowns and rationale from `evidence.explanation`; severity vs confidence; provenance; `profile_adjustment`/`original_severity` from `evidence`; pending approval, rejected, failed, queued, operator-attested and resolve-blocked 409 paths; verify 400 missing/wrong-target/stale evidence, replay idempotency, failed terminal 409; `operator_attested` shown separately from technical `verified`; resolve only after `resolution_satisfied=true`. Screenshots `02b`–`02e`. Technical `verified=true` is not emitted by the public endpoint; the UI only shows fields returned by the API and does not offer an invented technical flow |
| Playbook approval gate | PASS (fresh Brain 3505501) | `brain-approval-gate`: recommended proposal, UI approve/reject, roles, idempotency, real 409/404/422, completed not verified, resolve blocked, role downgrade 403 |
| Logs / search | PASS (render/keyboard) | `pages`, `keyboard`, `ui-states` on the real stack; screenshot `06-log-search.png` shows the real ingested event. Deep filter paths in `keyboard.spec.ts` use route fixtures (existing design) and are not counted as real-backend data proof |
| SentinelX / OSINT | PARTIAL | OSINT real lookup passed in `brain-contracts` (provider_status, cache state, unavailable providers not clean); empty states passed in `ui-states`; screenshot `05`. Existing SentinelX verdict test skipped in this stack because no real verdict exists; live provider keys are not configured (BLOCKED, historical provider work not rerun) |
| Firewall / DNS / flow | PARTIAL | `flow-filters` passed with route-mocked API fixtures (existing spec, not a real-backend E2E claim); keyboard policy/DNS/flow paths passed; real screens render honest empty states (screenshots `07`, `08`). Real policy mutations need an authorized device/target and were not run; Network R6 remains FAIL (owner network) |
| Telegram | PASS (UI, no real delivery) | `telegram-settings`: admin save/reload, test-send failure visible, token never shown; viewer permission denied and mutations disabled; screenshot `09`. Real Telegram delivery success is unverified (no authorized token/chat) |
| Kraken standalone + cockpit + SSO drill-through | PASS (UI, File Analysis 17223d6) | `kraken` (SSO popup, dashboard, events, plugins, reports, per-event drill-through, no external assets), `kraken-analysis` (upload + contract fields + XSS escaping), `missing-data-honesty` (unknown cockpit severity); screenshots `10`, `12`, `13`. Deception 6baf205 runtime probes remain blocked; not live/GA |
| Suite navigation / degraded / standalone | PASS (UI) | `suite-navigation` 3 passed with SSO disabled (Aegis standalone state, deep links, reload, history); `kraken-resilience` 2 passed with Kraken stopped (unreachable status, disabled open action, Aegis remains usable); Brain/Kraken restored after each check. Existing OIDC `sso.spec.ts` needs a real Keycloak IdP and was not run (BLOCKED) |
| Error / stale / offline / empty states | PASS (covered paths) | `ui-states`, `stale-pagination`, `session`, `smoke`, `missing-data-honesty` fresh on the real stack. Historical outage drill was not rerun |
| Screen-reader AT (NVDA/JAWS) | **BLOCKED** | No AT available; not installed. Automated a11y smoke 2 passed, 22 keyboard paths passed, contrast 34/34 and 2px focus ring observed; manual NVDA/JAWS checklist remains in `docs/benchmarks/5.0/ui-audit.md` |
| Retention / S3 / packaging / backup / K8s | Owner Kraken, not re-certified here | See Kraken lane claim matrix; no claim changed by this UI wave |
| Network/Sensors GA gate | **FAIL (R6, owner network)** | Not fixed or re-certified by this frontend wave; UI PASS is not a Network/Aegis/Kraken GA verdict |

Limits: flow-filters and keyboard deep paths use existing route fixtures; real
firewall/DNS/flow data was not mutated; no live CAPE/KVM detonation, no RDP live
probe, no SSO Keycloak IdP, no screen reader. UI PASS is not Brain/Kraken/Aegis GA.

---

## Historical snapshot — integration branch (2026-12-26, not rerun on this SHA)

Scope: frontend views in the Aegis console and the Kraken UI, verified from
the frontend lane on branch `feat/integration-frontend-network-flow`.
This historical matrix records earlier evidence; it is not evidence executed
on the current SHA. States: `PASS`, `FAIL`, `BLOCKED`, `NOT STARTED`.

Environment rule: the live stack (`127.0.0.1:13000`) was never touched.
Every mutating or live test used isolated disposable stacks
(`suiteux`, `krakenalone`) or a locally built Windows agent enrolled
against the isolated Brain. All were removed afterwards.

## 1. Integration record

| Item | Value |
|---|---|
| Source branches | `feat/frontend` (HEAD `731394f`), `feat/network-flow` (HEAD `c8a1fa5`) |
| Integration branch | `feat/integration-frontend-network-flow` (from `feat/frontend` HEAD) |
| Merge | `f2e5847` `merge(feat): integrate network-flow lane into frontend integration branch` (no-ff) |
| Conflicts | None — base `8613137` shared, both lanes touch disjoint files (frontend/Kraken vs `aegis-agent` + network report) |
| Source branches | Unchanged, no rewrite |

Frontend FOLLOW-UP commit (presentation fixes + regression):

| Commit | Subject |
|---|---|
| `f2e5847` | merge(feat): integrate network-flow lane into frontend integration branch |
| (next) | fix(frontend): keep unknown flow counters out of zero traffic |

## 2. NETWORK_FLOW presentation verification

Producer contract source: `docs/benchmarks/5.0/network-flow-quality.md`
(network lane) — honest absences, `direction: unknown` for loopback or
both/neither local, no counters without `nf_conntrack_acct=1` or on
Windows, DNS only as resolver-log enrichment.

### 2.1 Five presentation areas

| Area | Verdict | Evidence |
|---|---|---|
| Counters absent/null/non-numeric not zero; zero-traffic + `zeroOnly` require both numeric zero | **FAIL → FIXED** | Was: `isZeroTraffic` coerced null to 0, so null-counter flows carried the "zero traffic" badge and matched `zeroOnly`. Fix: both counters must be finite numbers equal to 0. Regression in `flow-filters.spec.ts` (null-counter flow: exactly one "zero traffic" badge; `zeroOnly` matches only the numeric-zero flow). Verified UI + real agent data (§2.2) |
| Same-`flow_id` updates not discarded | **PASS** | UI renders every record the API returns (key includes timestamp, no `flow_id` dedup; `visible` is filter-only). Regression: two records sharing `flow_id` both render with their own byte counts (4.0 KB / 8.0 KB in UI test) |
| `direction: unknown` preserved; loopback/ambiguous never forced | **PASS** | `flowValue` renders raw direction; direction filter offers `unknown` exactly; regression selects `unknown` and matches only the Windows flow. Real data: loopback rows show `unknown`, no inbound/outbound on them |
| DNS as enrichment, sensor provenance shown | **PASS** | qname renders as data beside process; `flow_sensor` visible in every row; footer states "observation, not a verdict"; DNS empty state explains when names appear (resolver query or exporter). Coverage card shows API-reported capabilities only |
| Missing fields / Linux-Windows differences without invented values | **FAIL → FIXED** | Was: missing ports rendered as `*` (wildcard). Fix: non-numeric ports render `unknown`, consistent with bytes. Timestamps → "unknown time", endpoint → "unknown endpoint", process/state → `unknown` (unchanged). Real Windows rows show `unknown` bytes/ports and resolved owner (e.g. `node.exe`), not placeholders |

### 2.2 Test evidence (three levels, not mixed)

| Level | What ran | Result |
|---|---|---|
| UI tests (route-mocked flows + real auth session) | `flow-filters.spec.ts` (extended): filters, zero/unknown semantics, same-`flow_id` updates, `unknown` direction | PASS |
| Integration with real backend | Isolated Brain (docker) + real Aegis frontend (nginx): ingest + cockpit + flows API + UI render | PASS (§2.1, `kraken.spec.ts` 3 passed, `flow-filters` passed) |
| End-to-end agent → Brain → Frontend | Windows agent binary built from the merged tree (`go build`), enrolled with a static key against the **isolated** Brain, `proc` flow producer sent real TCP rows; UI check on the same isolated stack: rows present, owner resolved, `unknown` bytes, no "zero traffic", `unknown` direction, no console errors | PASS (7/7 checks). Closes the network lane's G11 on this host. Linux conntrack live counters stay with the network lane (needs privileged Linux netns + `nf_conntrack_acct`) |
| Producer contract | `python aegis-ebpf/check-contract.py` → ALL PASS; `go test ./internal/flow/... ./internal/agent/... ./internal/event/...` ok on the merged tree | PASS |

Limits: the end-to-end ran on Windows (`flow_sensor=proc`, no
counters by platform design). Linux live conntrack counters, AF_PACKET
and router/OpenWrt transit remain network-lane gates (G3/G9) and are not
certified here.

## 3. View readiness (frontend lane)

| View | Verdict | Evidence / owner |
|---|---|---|
| Firewall / DNS flows + guided filters | PASS | §2.1–2.2 |
| Alerts (detail, evidence, timestamps) | PASS | `alertQuality` helpers: evidence quality, event/received separation, dispositions; dedup aggregation panel and list badge separated from fleet prevalence; full Playwright 2027-01-02 includes `keyboard` alerts dedup path |
| SOC Workbench + Log Sources ingest health | PASS (UI/E2E) | `soc-workbench.spec.ts` 3 passed (correlation dry-run/toggle, scheduled hunt change note, proposal lifecycle with backtest and no live rule mutation); `SocIngestHealthPanel` loaded in Log Sources; no manual visual/screen-reader pass |
| Incidents | PASS | loading/error/empty/stale states via `PageState`, retry (earlier work; not re-run) |
| Timeline | PASS | loading/error/empty/stale + virtualised list, keyboard (earlier work; not re-run) |
| Dashboard (CPU/RAM mapping, chart honesty, missing-data honesty) | PASS | `e2e/missing-data-honesty.spec.ts`: posture `Not available` and `—` counters while alert counts are missing (isolated stack `fga`, 2026-12-27) |
| Kraken standalone UI | PASS | `docs/KRAKEN_UI_VERIFICATION_FE.md` §2.2 (21/21 checks, isolated) |
| Kraken suite + cockpit + SSO drill-through | PASS | same annex §3 (3 passed); cockpit missing-data honesty covered by `e2e/missing-data-honesty.spec.ts` (unknown severity, `—` stats, isolated stack `fga`) |
| Screen-reader technology run | BLOCKED | No assistive-technology run available; needs a manual AT pass (e.g. NVDA/JAWS + keyboard-only sweep). Not a frontend-lane breakage |
| Retention / S3 / packaging / backup | NOT STARTED (frontend) | Owned by the Kraken lane; evidence in `docs/KRAKEN_CLAIM_MATRIX.md`, not re-certified here |

## 4. Handoffs

1. **Network lane:** Linux live gates G3 (conntrack counters live),
   G9 (router/OpenWrt), G7 (Windows ETW/UDP/IPv6 parity) — producer-side,
   unchanged by this integration.
2. **Kraken lane:** claim-matrix gates (retention/S3/packaging) and the
   per-session deep link inside Kraken; UI files newly overlap on merge
   reconciliation with `feat/kraken` (see Kraken annex §5).
3. **Coordinator:** merge `feat/integration-frontend-network-flow` into the
   integration line; then re-run §2.2 on the merged tree.
