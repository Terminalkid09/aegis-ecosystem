<p align="center">
  <img src="assets/brand/aegis-mark.svg" width="56" height="56" alt="Aegis mark" />
  <img src="assets/brand/kraken-mark.svg" width="56" height="56" alt="Kraken mark" />
</p>

# Kraken UI verification — frontend lane evidence (updated 2027-01-01)

## Corsia `feat/frontend-ux-5.0` — ripresa UI Kraken/Aegis e polish (2027-01-01)

- Ripresa dei commit UI delle due corsie Kraken con merge `--no-ff`: `e21f769`
  (`5.0/par-kraken-analysis`, tip `9af7475`) e `e9f1d90`
  (`5.0/par-kraken-deception`, tip `2913afc`). Il diff non committato del
  worktree deception non è stato copiato.
- Aegis: countdown del session probe in `App.tsx` aggiornato ogni 250 ms con
  secondi reali, card "Checking session… (attempt X of 5)" durante il retry,
  pulsante disabilitato mentre la probe è in corso e `data-testid`
  `session-probe-countdown`; test e2e aggiornato. Polish mirato su tutte le
  pagine: icone dei titoli uniformate, checkbox con area cliccabile 24 px,
  label/aria-label sui campi, empty state `.empty-panel`, CTA e badge senza
  colori raw fuori palette, testi di supporto coerenti.
- Kraken: dialog Dettaglio/Timeline con classi CSS (niente inline style),
  colonna `Context / threat` con badge di contesto, Provenance timeline con
  `inferred`, overlay vuoti per i quattro grafici, etichette paese lunghe
  troncate con tooltip completo, pannello VM telemetry ristrutturato con
  classi `.k-telemetry*`/`.k-provenance`, tabella Analysis con colonna Expires
  non spezzata.
- Verifiche eseguite dopo ricostruzione dei container `aegis-w3-frontend` e
  `aegis-w3-kraken`: `npx tsc -b` exit 0; `npm run lint` 0 errori (6 warning
  preesistenti); `check-contrast.mjs` exit 0; Kraken `pytest` su 7 file UI/VM
  -> **84 passed**; `node --check app/static/js/*.js` exit 0; audit browser
  live Aegis 27 pagine e Kraken 7 pagine (1440x900) -> 0 overflow
  orizzontale, 0 errori console/page, 0 input senza label; mobile 390x844
  su dashboard/events/analysis/operations Kraken -> `scrollWidth=390`; probe
  `/api/v1/auth/me` 503 simulata in browser -> countdown da `5s` a `3s`,
  alert leggibile e retry visibile.
- Media: rigenerati screenshot 19/19b/19c, 20/20b/20c, 21/21b/21c, 22–25,
  `aegis-5.0-demo.webm` (31.4 s) e `aegis-5.0-demo.gif` (126 frame, 640x400,
  4 fps, ~5.1 MB); `capture-demo-walkthrough.mjs` exit 0 con
  `page_errors=0`.
- Limiti: nessuno screen reader reale; suite Playwright completa non
  rilanciata (credenziali `E2E_EMAIL`/`E2E_PASSWORD` non disponibili, usata
  sessione JWT admin locale); i dati live restano fixture lab; nessuna
  modifica a dati/utenti/password.

## Corsia `feat/frontend-ux-5.0` — filtri, ico Aegis, handoff GA (2027-01-01)

Modifiche UI/UX verificate sul live `aegis-w3` (frontend e Kraken ricostruiti
dai sorgenti del worktree, SSO reale, nessun mock di route):

- Aegis: Log Search riscritta con tutti i 24 campi filtrabili dal catalogo
  server (select severity/source/source_type/http_method, datalist protocol,
  input numerici porte/status, chip filtri attivi, reset, ordinamento,
  finestra temporale e page size); Packet Capture con select interfaccia
  (default `lo`, opzione custom), preset durata/bytes/packets, filtri
  stato/sorgente/endpoint/ricerca; Syslog con filtri backend severity/hostname
  e page size; Log Sources con tipo/stato ingestione/ricerca; icone/tab Aegis
  con civetta ad ali spiegate (favicon + `AegisMark` in sidebar/topbar/login).
- Kraken: Events con page size 25/50/100/200 e range/totale da
  `X-Total-Count`; Analysis jobs con filtro backend `status` e `q`
  (filename/SHA-256) e totale filtrato coerente; `analysis.js` distingue
  `dynamic_analysis` non disponibile da Deception `high_interaction` attivo e
  non cita più il native lab; `qemu_vm_runtime.preflight_report` deduplica i
  motivi ripetuti.
- Lab ritirato: rimosso `frontend/e2e/live-kraken-lab.spec.ts`; riscritto
  `frontend/scripts/capture-demo-walkthrough.mjs` senza Lab e con screenshot
  filtri + Kraken events/analysis; aggiornati `docs/DEMO.md`, `README.md`,
  `docs/assets/demo/README.md` e i diagrammi (ri-renderizzati).
- Verifiche: `npx tsc -b` exit 0; `npm run lint` 0 errori (6 warning
  preesistenti); `npm run build` exit 0; `check-contrast.mjs` exit 0;
  Kraken `test_ui_k5.py` + `test_pagination.py` + `test_vm_preflight_k3b.py`
  + `test_native_detonation.py` -> **48 passed**; `node --check` JS exit 0;
  live capture: 22-25, 19/19b/19c, 20/20b/20c, 21/21b/21c, `light_theme=ok`,
  `mobile={"scrollWidth":390,"innerWidth":390,"sidebarRight":0,"sentinelHeading":true}`,
  `page_errors=0`.
- Limiti: nessuno screen reader reale, nessuna suite Playwright completa
  rilanciata in questa tornata (credenziali E2E non disponibili; usata sessione
  JWT admin locale per la verifica live); Kraken non è GA-ready e il profilo
  `dynamic_analysis` resta non disponibile nell'ambiente live.


## Corsia `5.0/par-kraken-analysis` — console Kraken (2026-12-29, base `7383012`)

Verifica non-browser (node `--check` + pytest, nessuno stack/browser
avviato in questa corsia; il live `aegis-w3` non e' stato toccato):

- `analysis.js`: `Expires` per job (colonna allineata a 6 celle), banner
  retention da `/api/v1/ops/storage` con stato di errore esplicito,
  conferma di cancellazione verificata (`verified=true`), tipo file/SHA-256/
  size/`executed_in_web_process` e provenance nel report; badge verdi solo
  per lo stato del job, non per `analysis_status`/triage (`complete` usa
  `badge-info`, `severityBadge` mancante = `not reported`); `fmtBytes` e
  score/contatori mancanti non diventano piu' zero.
- `operations.js` + `ops.py`: telemetria mostra `Enabled: ...` (o `none`),
  motivo e `last error` insieme, placeholder `disabled` per sensori assenti
  dal payload e `—` per contatori non riportati (l'API restituisce `null`
  per i sensori mai riportati, non zeri sintetici); `aria-busy` sul pannello.
- `dashboard.js`: stats/grafici usano `—` per valori mancanti, sandbox in
  errore mostrano `—` (non `0`), retry ricarica stats e sandbox.
- `events.js`: timestamp con fuso orario, size artifact mancante =
  `size not reported`, retry della timeline, dettaglio RDP distingue
  `mode="emulated-banner"` (non una sessione RDP reale) da
  `mode="real-xrdp-container"` (high_interaction=false, vm_isolation=false).
- `reports.js`: timestamp con fuso orario, contatori mancanti `—`, retry
  lista, banner retention con stato non disponibile esplicito.
- Test: `test_ui_k5.py` 13, `test_k3_residuals.py` 10,
  `test_sensor_telemetry_k3.py` 12 (35 passed, 2026-12-29); `node --check`
  su tutti i JS Kraken exit 0. Isolamento suite: fixture autouse
  `clean_database` in `tests/conftest.py` (vedi `docs/KRAKEN_CI_RELEASE.md`).
- Non verificato in questa corsia: browser/E2E con stack disposable
  (`k5_browser_smoke.cjs` / Playwright), screen reader (nessuna AT
  disponibile), layout/contrasto visuale. Handoff: rieseguire lo smoke
  browser e la review accessibilita' su uno stack disposable prima della GA.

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


## Corsia `feat/frontend-ux-5.0` — brand completo e audit Alerts/Triage (2027-01-01)

Brand:

- Generati ICO/PNG multi-size, apple-touch e webmanifest per Aegis (`frontend/public/`) e Kraken (`services/kraken/app/static/`); `frontend/index.html` e template Kraken `base/login/sso` linkano ico/svg/png/apple-touch/manifest con `?v=2`; il marchio Kraken SVG inline sostituisce lo scudo.
- Marchi in `docs/assets/brand/{aegis-mark.svg,kraken-mark.svg}` e in testa a `README.md`, `services/kraken/README.md`, `docs/DOCS_MAP.md`, `docs/KRAKEN_UI_VERIFICATION_FE.md`.
- Live `http://127.0.0.1:13000`: `/favicon.ico` 200 `image/x-icon` 6835 B, `/favicon.svg` 200, PNG 16/32/apple-touch 200, manifest 200; `/` contiene i link `?v=2`. Kraken live `http://127.0.0.1:18001/login`: asset `static/...` 200 (ico 4610 B, png, apple-touch, manifest `application/manifest+json`) e brand SVG presente.

Alerts/Triage:

- Audit e modifiche in `docs/benchmarks/5.0/ui-audit.md` (sezione 2027-01-01): lista compatta con host/utente/firma/MITRE/prevalenza/sensore compatto, contatori server-side espliciti con fallback, modali di conferma per azioni bulk/distruttive, dettaglio Summary Header + tab Investigation/Technical, wording pulito senza `contract pending`.
- Verifica live Playwright (JWT admin locale, read-only): lista, dettaglio e tab Technical desktop 1440x900 e mobile 390x844 su `freebuff.exe` #1360; 0 overflow orizzontale, 0 errori console/page; modali Resolve All/Delete all (guardia `DELETE`) e tooltip z-score verificati; nessuna mutazione dati confermata.
- Limiti: Brain live (`aegis-w3-brain`, immagine precedente) non ha `/telemetry/alerts/page` (422) né `POST /telemetry/alerts/resolve-workflow` (405); il frontend usa il fallback `/telemetry/alerts` e mostra l'errore workflow nel banner. `/telemetry/alerts` live non invia `X-Total-Count`: il pager dice onestamente `(server does not report a total)`. E2E completo non rilanciato (credenziali assenti); `npx playwright test --list` 90 test in 29 file exit 0; Kraken `test_ui_mount.py` 5 passed; `node --check` JS exit 0; frontend tsc/lint/build/contrast exit 0.


## Verifica live isolata `feat/frontend-ux-5.0` — 2027-01-01

Stack dedicato `aegis-uxv` avviato da questo branch senza toccare `13000` né il Brain dietro `13000`:

- frontend `http://127.0.0.1:13100` (immagine ricostruita dal worktree del branch, `VITE_API_URL=/api/v1`);
- Brain `http://127.0.0.1:18100` (immagine costruita dal Brain del branch, con `/telemetry/alerts/page` e `/telemetry/alerts/resolve-workflow`);
- Postgres `127.0.0.1:15644` con clone dei dati live, Redis `127.0.0.1:16579`;
- login reale con utente E2E creato solo nel clone; nessuna modifica a utenti, dati o stack live.

Evidenze:

- `GET /api/v1/telemetry/alerts/page` 200; UI `Showing 1–50 of 985 matching alerts · Unresolved · All severities`, 50 righe; ricerca `powershell` 200 totale 92; filtro `Resolved` 200 totale 403; pagina 2 `skip=50` con `Showing 51–100 of 985 matching alerts` e Previous abilitato;
- dettaglio #1360: Summary Header completo, tab Investigation/Technical, pannello anomalia, JSON grezzo, tooltip z-score e overflow 0; desktop 1440×900 e mobile 390×844 senza overflow né errori console/pagina;
- workflow: `POST /telemetry/alerts/resolve-workflow` 200 `dry_run=true` (`200` valutati, `82` eleggibili, `0` risolti), preview e modale `Apply workflow` annullata; Resolve All e Delete all (guardia `DELETE`) verificati; rischio attivo #1360: 409 → modale con motivo obbligatorio → annullata, alert ancora aperto;
- E2E mirati: 61 passati, 4 saltati, 0 falliti dopo rilancio del test colpito dal rate limit `enroll`; `npx tsc -b`, `npm run build`, `npm run lint`, `node scripts/check-contrast.mjs` exit 0; `npx playwright test --list` 90 test in 29 file;
- limiti: suite completa 90 test non eseguita (Kraken e servizi esterni non presenti nello stack isolato); lo stack `13000` e gli altri worktree non sono stati modificati.

## Integrazione 5.0 — aggiornamento UI Kraken (2027-01-02)

- Brand e pagine auth Kraken (`base.html`, `login.html`, `sso.html`) e `AegisMark` usano token CSS semantici al posto di colori hex hard-coded; `analysis.js`/`operations.js` non citano più il native lab (wording "in-process simulation") e rimuovono il vecchio handler `lab-form`.
- `node --check app/static/js/*.js` exit 0; `ruff check app tests` pulito; suite Kraken completa **893 passed, 1 skipped** (2027-01-02, PostgreSQL/Redis disposable); `pip-audit` senza vulnerabilità; `test_sandbox_isolation.py` PASS.
- Limiti di questa passata: nessun browser/screenshot standalone Kraken né verifica VM/soak; i gate esterni restano invariati (`docs/KRAKEN_GA_REVIEW_PACK.md`). La verifica UI isolata precedente (2027-01-01) resta valida per il perimetro documentato sopra.
