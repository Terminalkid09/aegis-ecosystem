# UI audit (WS-U U1) — every screen, its decision, its friction

date: 2026-12-13
branch: 5.0/ws-s-schema
method: inventory from `frontend/src/components/pages/` (25 files,
7 132 lines) plus per-page API usage and keyboard-handler counts by
grep on this commit. No screen was judged from memory.

Global findings (measured):

- **Keyboard: effectively absent.** `onKeyDown|tabIndex` count is 0 in
  24 of 25 pages (Search has 1). Native buttons/inputs are focusable,
  but there is no row navigation, no shortcut, and no visible custom
  focus path for the triage loop. U3 acceptance (one keyboard path per
  kept screen) starts from zero, not from polish.
- **Severity colour is redefined per screen.** Timeline owns a local
  `SEVERITY` record (`Timeline.tsx:30`); other tables style severity
  inline. The same severity can render differently per screen until
  U2 defines it once.
- **Raw hex is nearly gone**: 10 hex literals, all in
  `DashboardOverview.tsx`. U2's grep gate starts close to green.
- **Data is fetched** on almost every screen (per-page API calls
  inventoried below); the gaps are presentation, not plumbing.
  `RulesManager` shows no `*API.` call in the inventory grep and
  needs a data-path check in U3.

| Screen (lines) | Primary decision | Data fetched | Top friction points | Keyboard |
|---|---|---|---|---|
| AgentsList (149) | Which hosts are connected/stale/broken, and the one action per row | `statsAPI.getAgents/getStats`, isolate/release/revoke | Sensor coverage is one muted text line (`coverage: <sensor_mode>`), easy to miss when it matters most; no fleet-health summary above the table; destructive actions sit beside benign ones | none |
| AlertsTable (380) | Resolve/assign/delete alerts now | `alertsAPI.getAlerts/resolve/resolveAll/deleteAll` | Bulk resolve-all beside single resolve (misclick cost); evidence is truncated in-row; no assign flow on the row itself | none |
| Incidents (182) | Group, assign, track an incident to closure | `incidentsAPI.list/create/update/autoGroup` | Timeline inside the incident is secondary to the list; status editing is form-shaped, not keyboard-shaped | none |
| Timeline (184) | What happened, in order, across all sources | `timelineAPI.query` (virtualised, source filters) | 500 rows of real buttons = tabbing is not navigation; severity palette local to this file; detail needs the linked page (route change) | none (rows are buttons, impractical) |
| DashboardOverview (478) | Is the fleet posture OK right now | `healthAPI.ready`, agents, recent telemetry, activity, incidents | Only file with raw hex colours (10); charts average over sparse telemetry (fixed carry-forward in W1, still dense); pipeline strip duplicates health detail | none |
| DiscoveryCenter (401) | Deploy an agent to this host or not | `discoveryAPI.getHosts/getReputation/deploymentPlan`, agents | Server-sourced rows and agent-sourced rows are two tables telling one story; OS guess confidence is easy to over-read | none |
| Search (287) | Hunt: find events by field/value | `siemAPI.search/getFields/getEventStats` | The one page with a keyboard handler; field builder still mouse-first | 1 handler |
| SyslogViewer (94) | Did the appliance hear this host | `syslogAPI.getEvents` | Thin viewer over a now-written table (WS-L/A7); no filter depth vs Search | none |
| LogSources (335) | Which sources feed detection, are they healthy | `siemAPI.getSources/getCatalog/getStats`, create source | Catalog and live stats compete for the same screen space | none |
| RulesManager (409) | Tune/disable detection rules safely | no `*API.` match in inventory grep — verify data path in U3 | Largest manager page with the least visible wiring; rule notes/exceptions must be readable before disable | none |
| YaraManager (303) | Push YARA/FIM config to capable agents | `yaraAPI.*`, `fimAPI.*`, agents | Capability filter exists (fim-only agents) — good; feed status vs local rules compete | none |
| PlaybookManager (236) | Automate response without surprises | `playbookAPI.*` incl. executions | Executions history is the trust surface and is buried under CRUD | none |
| DeployManager (354) | Roll out agent/token to a fleet safely | `deployAPI.*` jobs/artifacts/tokens | Token creation and job creation share the screen; irrevocable-feeling actions need the confirm+undo U3 promises | none |
| UsersPage (350) | Who has what role; reset access | `usersAPI.*` | Role matrix is the decision and should read as a matrix, not a form list | none |
| SettingsPage (709) | Platform/AI/device configuration | `aiAPI.get/setSettings`, `devicesAPI.*`, `healthAPI.live` | Largest page (709 lines); settings, devices and AI knobs in one scroll — grouping is the U3 work | none |
| AuditLogViewer (96) | Who did what, provably | `auditAPI.getLogs` | Read-only is correct; filtering depth is the question | none |
| AttackCoverage (100) | Which MITRE techniques will we detect | `detectionsAPI.coverage` | Reference screen; value depends entirely on WS-DT baseline honesty | none |
| Suppressions (96) | Silence a known-benign pattern safely | `suppressionsAPI.*` | Small and focused; expiry visibility is the decision-relevant field | none |
| Kraken (243) | Operate deception from the one console | `deceptionAPI.overview/ssoToken` | Wrapper screen: SSO handoff friction is the product here | none |
| SentinelX (258) | Enrich an indicator before deciding | `osintAPI.*` lookups/history | Lookup-first, decision-second; history helps, ranking low | none |
| AIChat (235) | Ask the copilot about the estate | `aiAPI.threads/messages/chat` | Thread list vs answer trust; answers must cite events or they are decoration | none |
| VaultX (190) | Keep analyst notes | `vaultAPI.*` | Personal notes inside a SOC console: weakest decision link | none |
| AegisTotal (527) | Produce the compliance report artifact | `totalAPI.*` reports/formats | Report-generation wizard bulk (527 lines) for a periodic artifact | none |
| ReleaseTour (258) | Show what shipped in this tag | `demoAPI.tour` | Tag-only surface by design (router comment); not an operator decision screen | none |
| LoginModal (278) | Authenticate (incl. OIDC, remember-me) | `authAPI.config/login/me/oidc*` | Registration-disabled state must stay obvious (E2E-covered); MFA absence is a product decision, not a UI bug | native inputs only |

## Ranked rebuild order (U3 input)

1. **AgentsList (fleet)** — sensor_mode/staleness must become the
   headline, not a muted footnote; one safe action per row.
2. **AlertsTable + Incidents (triage loop)** — keyboard path
   select→read→assign→resolve, undo for destructive bulk actions.
3. **Timeline** — consume the U2 severity tokens; in-place detail
   panel; keyboard row navigation instead of 500 tab stops.
4. **DashboardOverview** — posture-first; remove the last raw hex
   (U2 gate lives here).
5. **DiscoveryCenter** — one fleet story (hosts + agents), confidence
   made legible.
6. **Search / SyslogViewer / LogSources** — the hunt trio, shared
   table/filter vocabulary.
7. **RulesManager / YaraManager / PlaybookManager** — detection
   tuning; executions/feed status first, CRUD second.
8. **UsersPage / SettingsPage** — admin surfaces; matrix-shaped
   where the decision is a matrix.
9. **DeployManager** — confirm/undo patterns before cosmetic work.
10. **AttackCoverage / Suppressions / AuditLogViewer** — reference
    screens; token restyle only.
11. **Kraken wrapper** — SSO handoff polish.
12. **SentinelX / AIChat** — keep, ranked by enrich/answer trust.
13. **AegisTotal** — periodic artifact; keep, last.
14. **VaultX / ReleaseTour** — no daily operator decision: candidates
    for removal or demotion to a single quiet entry, decided at U3
    kickoff, not silently restyled.

## U2 enforcement (named here, as the brief requires)

- Grep gate: no raw hex (`#[0-9a-fA-F]{6}`) under
  `frontend/src/components/` — baseline today is exactly one file
  (`DashboardOverview.tsx`, 10 hits).
- Severity single-source: one token map consumed by badge, row,
  chart and timeline; per-file severity records are deleted in U3.
- Review checklist item: any new colour must be a token defined in
  the Tailwind `@theme` entry, never an inline value.

## Acceptance trace

Every screen in `frontend/src/components/pages/` appears above with
a decision attached or a removal candidacy (VaultX, ReleaseTour).
U2 starts from §U2-enforcement; U3 starts from rank 1.

## U2–U6 implementation record (2026-12-16, branch `5.0/ws-u-frontend`)

Measured on this branch; commands were run from `frontend/` unless noted.

### U2 — tokens defined once

- `src/index.css` now owns the Tailwind 4 `@theme inline` entry, the dark
  `:root` tokens and the `[data-theme="light"]` overrides: spacing, type,
  radius, elevation, focus ring, data-table density and the five severity
  colours (`critical | high | medium | low | info`) plus `ok`.
- `src/lib/design-tokens.json` (version 1) is the exported palette and
  `src/lib/design-tokens.ts` imports it; `src/lib/utils.ts` and the rebuilt
  screens consume the same map. No component declares its own severity map.
- Raw-hex gate: `grep -rn "#[0-9a-fA-F]\{6\}" src/components/ src/lib/` ->
  **0 hits** (baseline: 10 hits in `DashboardOverview.tsx`).
- Contrast gate: `node scripts/check-contrast.mjs` -> **PASS: 38 pairs meet
  WCAG AA** (dark and light, 4.5:1 minimum for normal text). The first run
  failed 6 pairs; dark `critical`/`info` and light `high`/`medium`/`ok` were
  adjusted until the gate passed.

### U3 — every screen the audit keeps (VaultX and ReleaseTour removed)

All 23 kept screens now have a keyboard path with a shared roving-tabindex
hook (`frontend/src/hooks/useRovingList.ts`: arrows/Home/End move focus,
Enter/Space activates, Escape closes the detail) and keep loading, empty and
error states. Dashboard posture cards open Alerts/Endpoints; every table or
card list keeps the focused row when the detail panel opens (stable keys for
detail/list siblings, verified by Playwright focus assertions).

- Ranked rebuilds added after the first pass: `DiscoveryCenter` (hosts list,
  confidence labels, deployment plan with Enter), `Search` (row navigation,
  Enter expands event JSON, Esc closes), `SyslogViewer` / `AuditLogViewer` /
  `Suppressions` / `AttackCoverage` (roving rows + in-place detail, Esc),
  `LogSources` (source table before forms, source detail),
  `RulesManager` (tab roving + rule detail; data path confirmed on
  `/rules/` and `/rules/static` via `useQuery`), `YaraManager` (rule list +
  detail, feed status with `bundle_version`), `PlaybookManager` (Recent
  Executions moved before Active Playbooks, detail + Esc),
  `DeployManager` (job detail, inline Confirm/Cancel for token revoke),
  `UsersPage` (role matrix table, Enter focuses the role select),
  `SettingsPage` (section nav tab roving + scroll to section),
  `Kraken` (event detail), `SentinelX` (history roving loads target),
  `AIChat` (thread roving, one message fetch per thread), `AegisTotal`
  (report roving, Enter opens report, Esc closes).
- Removed per the U1 audit: `VaultX.tsx` and `ReleaseTour.tsx` deleted, with
  their lazy imports/routes, sidebar entries, `Page` union members, API
  clients and Playwright references; no route or query remains.
- Checks (branch `5.0/ws-u-final`): `npx tsc -b` -> exit 0;
  `npx oxlint` -> 0 warnings, 0 errors (49 files); `npm run build` -> exit 0
  (largest gzip chunk `DashboardOverview` 114.56 kB, entry 82.65 kB, 0 chunks
  above 250 kB gzip); raw-hex grep under `src/components/` and `src/lib/` ->
  0 hits; `npx playwright test e2e/keyboard.spec.ts` against the local lab ->
  **24 passed** (setup + 23 keyboard paths, one per kept screen, including
  fleet, timeline, alerts, incidents, all rebuilt screens and navigation to
  every kept screen).

### U4 — bundle and first paint

Same method before and after: production build served by the same nginx
config on `127.0.0.1:3001`, Playwright Chromium 1440x900, unauthenticated
entry route, 3 runs, median reported. Baseline was built from `dev`
(`ce07cc1`) in a temporary worktree.

| Metric | Before | After |
|---|---|---|
| Largest JS chunk (raw / gzip) | `index-BD2EdX9b.js` 688.82 kB / 204.53 kB | `DashboardOverview-C5X5yyhJ.js` 398.32 kB / 114.33 kB |
| Entry chunk (raw / gzip) | `index-BD2EdX9b.js` 688.82 kB / 204.53 kB | `index-CgoMTe21.js` 269.30 kB / 85.29 kB |
| Chunks above 250 kB gzip | 0 | 0 |
| JS transfer bytes (median) | 759,199 B (2 resources) | 349,531 B (5 resources) |
| First Contentful Paint (median) | 344 ms (runs 344/344/320) | 76 ms (runs 76/76/60) |

This is a local lab measurement, not a production-network claim. Recharts is
now in the lazy `DashboardOverview` chunk, outside the initial route.

### U5 — shared tokens with Kraken

`src/lib/design-tokens.json` (version 1) stays the single source; it now also
carries the console surface/chart tokens (`colors`, `charts`) that mirror
`src/index.css`, and `services/kraken/app/main.py` loads the JSON at startup
(`DESIGN_TOKENS_PATH`, compose mount `/app/design-tokens.json`, or the repo
path for source checkouts) and renders `:root { --k-severity-*,
--k-primary, --k-card, --k-border, --k-chart-* ... }` from it. Kraken's
`base.html` / `dashboard.html` use those variables, `base.js` maps Tailwind
`brand` to `hsl(var(--k-primary))`, and `dashboard.js` resolves chart colours
from `--k-chart-*` / `--k-chart-axis` via `getComputedStyle` (no local hex
palette). `docker-compose.yml` mounts the JSON read-only into `aegis-kraken`
and sets `DESIGN_TOKENS_PATH=/app/design-tokens.json`.

Checks: grep `#[0-9a-fA-F]{3,6}|rgba?\(` over
`services/kraken/app/templates` and `services/kraken/app/static/js` -> 0 hits;
`node --check` on both changed JS files -> exit 0; Kraken unit tests
`tests/unit/test_design_tokens.py` (in `aegis-kraken:local`) -> 4 passed
(tokens match the frontend export, CSS exposes severity/surface/chart
variables, templates/JS contain no local palette, `DESIGN_TOKENS_PATH`
override is honoured).

### U6 — accessibility and keyboard

- Global `:focus-visible` ring (2 px, 2 px offset), skip-link to
  `#main-content`, `prefers-reduced-motion` override, labelled navigation and
  controls, and a `role="status" aria-live="assertive"` live region in
  `App.tsx` for newly arrived critical alerts.
- `npx playwright test e2e/keyboard.spec.ts` against the local lab (Vite dev
  server + real Brain session, API fixtures for the deep paths) -> **24 passed**:
  fleet `/` search -> Enter isolate; timeline arrows/Enter/Escape; alerts
  arrows/Enter/R/U with undo; incidents expand/assign/status/undo; one
  keyboard path per rebuilt ranked screen (dashboard, discovery, search,
  syslog, log sources, rules, yara, playbooks, deploy, users, settings,
  coverage, suppressions, audit, kraken, sentinelx, ai chat, aegis total) and
  keyboard navigation across all 23 kept screens. Focus is kept on the row
  when an inline detail opens.
- `npx oxlint` -> 0 warnings, 0 errors (49 files); `npx tsc -b` -> exit 0;
  `npm run build` -> exit 0.

### Wave 5 — Firewall & DNS policy screen (2026-12-19)

- Added the missing dedicated **Firewall & DNS** console screen (`NetworkPolicy.tsx`, route `policy`, sidebar MANAGE) for network policy rules and observed flows/DNS: rule proposal with action/selector/value/scope/provider/target/match CIDR/proto/ports/TTL/reason/incident/ticket/shared-IP override; keyboard rule table with detail, dry-run output, device status and approve/apply/rollback (admin); flows/DNS table from `GET /api/v1/flows` with filters and Dst/Src/DNS prefill. See `network-policy.md` §2.8 for the full field and permission list.
- Keyboard path follows the U6 pattern (`useRovingList`, Enter/Esc, focus kept on the row); `e2e/pages.spec.ts` and `e2e/keyboard.spec.ts` include the new screen. Focused Playwright run -> **2 passed** (setup + network policy path); full keyboard suite not re-run.
- Checks: `npm run lint` 0 warnings / 0 errors (50 files), `npx tsc -b` exit 0, `npm run build` exit 0; `NetworkPolicy` lazy chunk 26.94 kB raw / 6.73 kB gzip; no chunk above 250 kB gzip (largest `DashboardOverview` 114.56 kB gzip, entry 82.73 kB gzip).
- Live read-only check against the `aegis-w3` Brain in headless Chromium: real login, policy rules 200 `[]`, flows 200 count 100, 0 console/page errors, screenshot inspected. Live browser rule creation/apply was not exercised on the soak stack; the API/device lifecycle is covered by Brain tests and §2.6 evidence.

### 2026-12-20 — Live verification of the new pages and first-run auth

- Rebuilt current-branch images were run as a separate stack (`aegis-ui-*`, not
  `aegis-w3`) with fresh PostgreSQL/Redis. Headless Chromium 1440x1000 test:
  first-run setup token form -> admin creation -> dashboard; Honeytokens
  (defense profile generated 5 decoys for an enrolled test endpoint); Packet
  Capture (request submitted and shown in the session list); OCSF Export
  schema/preview controls; Kraken Aegis-only callout; Firewall & DNS; Settings
  Account & Password (password changed through the UI); logout -> login with
  new password and remember-me -> trusted device listed; after deleting only
  the `aegis_token` cookie and reloading, the 30-day `aegis_remember` cookie
  restored the session silently. 0 page errors; the only console errors were
  expected 401 responses on the unauthenticated `/auth/me` and `/auth/remember`
  probes before login.
- Evidence: `docs/benchmarks/5.0/raw/ui-live-check.txt` and 14 screenshots in
  `docs/assets/demo/` (index in `docs/assets/demo/README.md`).
- Limit: desktop view only; the enrolled endpoint was a dummy record, so no
  agent-side pcap upload, decoy file execution/deletion or live containment
  was exercised. Mobile/light-theme screenshots and the full demo GIF/video
  (Wave 8 X3 / Wave 9 D3) are still open.

### 2026-12-19 — Honeytokens, Packet Capture, OCSF Export and Kraken Aegis-only

- Added three screens with lazy routes, sidebar entries, API wrappers and
  `e2e/pages.spec.ts` entries:
  - **Honeytokens** (`honeytoken`, INVESTIGATE): endpoint selector, profile
    (`windows`/`linux`) generation, distribute, request inventory, decoy
    registry with roving rows and selected-decoy detail (path, kind, state,
    mechanism, SHA-256, decoy user), retire action, and access incidents with
    proposal effect/reason and “Contain host”. Reads use
    `honeytokenAPI.listFiles/listIncidents`; mutations are wrapped in
    `PermissionGate` (`triage`, i.e. analyst/admin, matching the API).
  - **Packet Capture** (`capture`, MANAGE): request form (endpoint, iface,
    reason ≥ 8 chars, duration 1–300 s, max bytes, max packets), validation,
    stop action, auto-refreshing session list (10 s) with roving rows and
    detail (reason, actor, limits, pcap SHA-256/bytes, detail). The API had no
    list endpoint, so `GET /api/v1/policy/capture/sessions` was added
    (`agent_id`, `state`, `limit` 1–500, authenticated read; newest first) and
    covered by an assertion in `test_policy_api.py` (the test file skips in
    this local env: `Database not available`). Upload stays agent-only; the
    page states that the enrolled agent uploads the pcap.
  - **OCSF Export** (`ocsf`, SIEM): schema mapping/version/product/endpoints
    from `/ocsf/schema`; filters severity, unresolved-only, limit 1–1000;
    JSON preview with roving rows and selected-event JSON; NDJSON download via
    `/ocsf/alerts?download=true` (blob + anchor, filename
    `aegis-alerts.ocsf.ndjson`). Preview shows at most 250 rows and tells the
    operator to download when more are requested.
- **Kraken** in Aegis-only mode (`sso_enabled === false`): the page now shows
  an explicit callout that Kraken is not enabled, explains the optional
  profile/SSO, and disables `Open Kraken UI` with `aria-describedby`; the
  earlier disabled button had only a tooltip.
- Checks: `cd frontend && npm run lint && npm run build` -> **0 warnings, 0
  errors (53 files)**, `tsc -b` + `vite build` exit 0; `Honeytokens` 17.70 kB
  raw / 4.44 kB gzip, `CaptureSessions` 13.09 / 3.77, `OcsfExport` 12.43 /
  3.60; largest chunk `DashboardOverview` 114.56 kB gzip; no raw hex in the
  three new pages.
- Browser review: temporary Playwright spec against local Vite dev server on
  `127.0.0.1:5179` with mocked `/api/v1/**` fixtures (no live Brain, no live
  mutations) -> **1 passed (4.9s)**; exercised Kraken callout + disabled
  button, decoy list/detail/generate/distribute/contain, capture
  create/list/detail, OCSF schema/preview/detail/NDJSON download; 0 page
  errors; 4 full-page screenshots inspected. The live `aegis-w3` stack was
  not rebuilt, so the new capture-list route and the pages against the real
  Brain/Postgres are **not** live-verified.

### Wave 8 slice — contrast, mobile shell, light theme and live demo capture (2026-12-22)

- **Contrast (WCAG AA, 4.5:1 text).** Added `frontend/scripts/check-contrast.mjs`
  (parses `src/index.css` tokens, computes HSL relative luminance) and ran it:
  **34/34 pairs PASS** (17 pairs in dark, 17 in light), raw output in
  `docs/benchmarks/5.0/raw/ui-contrast.txt`. The check first found dark
  `--destructive` at **3.45:1** (`0 84% 60%`); changed to `0 74% 42%`, now
  **5.84:1**. All severity tokens on card are 5.73–11.40:1 dark and 6.41–8.84:1
  light; light muted foreground 5.78–6.64:1; primary/accent foreground 5.01:1.
- **Mobile shell fix (390x844).** The fixed `w-56` sidebar squeezed main content
  at 390 px. `Sidebar.tsx` is now an off-canvas drawer below `md` (fixed,
  translated off-screen, backdrop, Close navigation button); `App.tsx` has a
  mobile top bar with an accessible `Open navigation` button (`aria-controls`, `aria-expanded`);
  desktop keeps the same collapsible sidebar. Main content is `min-w-0` and
  uses `px-4 py-4 md:px-6 md:py-6`.
- **Pipeline health state.** `DashboardOverview.tsx` no longer labels a slow
  pending `/health/ready` probe as unreachable: pending shows `checking`
  (muted) and `checking health endpoint…`; only a failed request shows
  `unreachable`. On the live w3 stack the probe takes about 6–7 s (Brain
  health checks Ollama before replying), then shows `database:healthy`,
  `redis:healthy`, `pipeline:healthy`, `pki:healthy`, `mtls:healthy`.
- **Live rebuild.** Tagged rollback image
  `aegis-w3-aegis-frontend:rollback-20261222-pre-w8`, rebuilt
  `aegis-frontend` and recreated only `aegis-w3-frontend`. Live assets are
  `index-Ctusuxwa`-equivalent build; `GET /` 200.
- **Capture script.** Added `frontend/scripts/capture-demo-walkthrough.mjs`
  (Playwright, real `aegis-w3` login/SSO, no mocks). The first capture
  (2026-12-22) recorded only the Aegis page because Kraken opens in a popup;
  the script was corrected to follow the SSO popup in the same recorded page
  and re-run live: WebM `docs/assets/demo/aegis-5.0-demo.webm` (2,222,005 B,
  1440x900, 19.32 s; login -> dashboard -> SentinelX -> ATT&CK Coverage ->
  Firewall -> DNS -> Kraken wrapper -> Kraken dashboard -> native lab
  `redteam-range` start/stop -> dashboard), light-theme screenshots
  `20-light-dashboard.png`, `20b-light-sentinelx.png`, mobile screenshots
  `21-mobile-dashboard.png`, `21b-mobile-nav.png`, `21c-mobile-sentinelx.png`,
  and `19-kraken-native-lab.png` (lab active). Script output:
  `light_theme=ok`, `mobile={"scrollWidth":390,"innerWidth":390,"sidebarRight":0,"sentinelHeading":true}`,
  `page_errors=0`. Screenshots inspected: light theme readable, mobile
  dashboard two-column cards and drawer navigation work, Kraken lab panel shows
  2 hosts and 4 loopback listeners with lab stopped before capture exit.
- **GIF.** `docs/assets/demo/aegis-5.0-demo.gif` generated from the WebM
  (720x450, 5 fps, 64 colours, 6,573,375 B) with Playwright Chromium frame
  capture and Pillow; raw output in
  `docs/benchmarks/5.0/raw/ui-gif-demo.txt`. Embedded in `README.md`,
  `docs/DEMO.md` and `docs/assets/demo/README.md`.
- **Checks.** `npm run lint` 0 warnings / 0 errors (62 files); `npx tsc -b`
  exit 0; `npm run build` exit 0 (entry `index-Ctusuxwa.js` 263.98 kB raw /
  **83.57 kB gzip**; largest `DashboardOverview-Dk2Vh5F0.js` 399.09 kB raw /
  **114.61 kB gzip**; no chunk above 250 kB gzip).
  `E2E_BASE_URL=http://localhost:13000 E2E_NO_SERVER=1 E2E_IGNORE_HTTPS=1
  npx playwright test e2e/keyboard.spec.ts --project=chromium` -> **26 passed
  (2.1m)**. `E2E_LIVE_KRAKEN_LAB=1 ... live-kraken-lab.spec.ts` re-run after the
  final rebuild -> **2 passed (5.0s)**.
- **Open in Wave 8:** GIF produced on 2026-12-22 (see above). Full X0/X1
  rebuild remains partial on mobile layout beyond Dashboard/SentinelX smoke;
  contrast check covers semantic token pairs, not every composed page color.

### Live Aegis triage, alert quality and network-data review (2026-12-24)

Read-only inspection of the running local UI at `http://127.0.0.1:13000/`;
no resolve, clear, proposal, approval, apply, isolation, refresh or stack change
was performed. Counts below are a point-in-time snapshot, not a durable metric.

- Triage showed **150 alerts total, 149 unresolved, 1 critical open**; the
  dashboard snapshot showed **50 open incidents, 101 degraded sensors and more
  than 6,100 lost events**. These signals make the alert backlog itself a
  usability and detection-quality risk: operators cannot assume every displayed
  detection is a confirmed incident.
- Repeated UEBA alerts for TCP rate and CPU/RAM, and port-sweep alerts involving
  `127.0.0.1`, are **strong false-positive candidates** that require benign
  reproductions and per-rule adjudication. The loopback address is not by itself
  proof of malicious scanning; nor does a repeated alert prove a new incident.
  The UI did not provide enough supporting evidence in the reviewed rows to
  validate these as real attacks. Do not claim all 149 unresolved alerts are
  false positives: no raw export or independent ground truth was collected.
- The expanded critical PowerShell alert had a concrete inconsistency: host
  `live-sentinelx-agent` alongside a Windows process/path; user was not
  collected; network evidence was not collected for the process-only event; and
  the detailed MITRE `T1204` did not reconcile the summary's
  `AEGIS-S002/S009/S012` and `T1204/T1059/T1218`. `TrustedSigned=False` was
  explained only as unknown publisher/not trusted. The reviewed detail did not
  show a verified remediation outcome. These gaps make the alert difficult to
  validate, even where the command line merits investigation.
- Firewall and DNS are under **Fleet & policies → Firewall / DNS**; SentinelX
  links to both views. The snapshot showed **7 firewall rules / 0 applied** and
  **6 DNS rules / 0 applied**; proposal rows and some DNS `ROLLED_BACK` records
  are not proof of enforcement. DNS observed queries showed **0 records and no
  names in the last 24 hours**. Flow rows were metadata-only and often showed
  TCP `closed`, `0 / 0` bytes/packets, `unknown process`, or loopback; some
  external IPs also appeared. This is insufficient context to infer malicious
  activity from a row alone.

**Required product work:** prioritize false-positive reduction before adding
detection volume. Build a redacted, labeled replay set spanning every active
rule/family and the live candidates above; include benign loopback/health-check,
closed/zero-byte flow, legitimate resource spikes, duplicate/replayed events,
sensor-degraded and missing-field cases. Record `true positive`, `false
positive`, or `inconclusive` with provenance and rationale. Measure per-rule and
per-source false positives, precision/recall and duplicate-alert rate against a
declared baseline; keep inconclusive cases out of the true-positive numerator.
Require negative regression fixtures for each active rule, visible sensor/data
quality badges, explicit dedup/correlation links, and separate severity from
confidence. Do not auto-remediate or label an alert confirmed when critical
evidence is missing or internally inconsistent. The action plan's detection
gate is authoritative for implementation and acceptance; this section records
the UI evidence and its limitations.

### UI-E1–E7 implementation and verification (2026-12-25, branch `feat/frontend`)

Scope: only `frontend/**` and this evidence note. No Brain, sensor or Kraken
implementation was read or changed. Local stack `aegisfe-e2e` was created from
the current frontend build and the existing Brain image; only that isolated
project was stopped/removed, never the active `aegis-w3` or `aegis-*` stacks.

Implemented UI changes:

- Alert triage (`AlertsTable.tsx`, `lib/alertQuality.ts`): severity is labelled
  as impact and confidence as certainty; missing confidence stays `unknown`
  instead of defaulting to `medium`. The detail shows analyst disposition,
  verified remediation outcome, correlation/dedup link and collection
  provenance as explicit `Not classified` / `Not verified` / `No link in API` /
  `quality=degraded` values when the API does not serve them. Incomplete
  evidence gets a visible warning. Timestamps show local time, UTC offset and
  ISO value. Per-alert sensor quality is visible in the row.
- Fleet (`AgentsList.tsx`): `sensor_mode` is rendered as a labelled state:
  `collecting (ebpf|etw)` is healthy; `fallback`, `none`, stale/offline and
  missing mode are degraded/unknown and counted as degraded. Last-seen is
  shown with full timestamp on hover; contract `C5` values remain visible.
- Shared states (`components/common/PageState.tsx`): loading, empty,
  error/retry and permission-denied are distinct and testable; empty states no
  longer mask an outage in Alerts, Fleet, Incidents, Search, Syslog, Log
  Sources, Timeline, Dashboard telemetry/activity and SentinelX lists.
- Dashboard/Timeline (`DashboardOverview.tsx`, `Timeline.tsx`): the telemetry
  chart has an accessible `<details>` table with time/CPU/RAM and explicit
  `not collected` values; timeline rows/detail show local time plus UTC offset
  and ISO timestamp; timeline empty/error/loading are separate.
- Telegram (`SettingsPage.tsx`): no token value is ever rendered; token status
  is read-only, admin-only actions are disabled for viewers with a visible
  permission-denied notice, settings save/reload and test-send failure are
  visible. Backend authorization remains the source of truth.
- Shell/deep links (`App.tsx`, `Topbar.tsx`, `Kraken.tsx`): Aegis identity and
  read-only Kraken link are visible; `#page` deep links, reload and browser
  back/forward work; Kraken disabled/unavailable states do not collapse the
  Aegis console. Keyboard/mobile drawer and skip-link behaviour were verified.

Verification commands and results (Windows 11, Git Bash, isolated stack):

| Command | Result |
|---|---|
| `npm run lint` (frontend) | exit 0; 0 errors, 4 pre-existing `set-state-in-effect` warnings in `SettingsPage.tsx` |
| `npx tsc -b` | exit 0 |
| `MSYS_NO_PATHCONV=1 VITE_API_URL=/api/v1 npm run build` | exit 0; entry 100.60 kB gzip, `DashboardOverview` 108.18 kB gzip, no chunk above 250 kB gzip |
| New UI-E1–E7 specs: `alert-case-remediation`, `ui-states`, `visual-data`, `fleet-health`, `telegram-settings`, `a11y-smoke`, `suite-navigation` | **16 passed** (+ setup = 17 passed, 23.9s) |
| Existing `keyboard.spec.ts` | **24 passed** in the final combined run; fleet label assertion updated to the new `sensor: collecting (ebpf)` text |
| Existing `pages.spec.ts` | **3 passed** when rerun alone after the auth rate-limit window (+ setup = 4 passed) |
| Outage drill `node scripts/e2e-outage-check.mjs` with `E2E_OUTAGE_ALLOW_STOP=1 E2E_OUTAGE_CONTAINER=aegisfe-e2e-brain` | exit 0: real 502 event showed the Alert error/Retry state; Retry recovered after Brain restart |
| Combined 44-test run (new specs + keyboard + pages) | 43 passed, 1 environment failure: `pages.spec.ts` saw `429 /api/v1/auth/me` after repeated runs; `pages.spec.ts` alone after a 65 s wait: 4 passed |

Isolated resources created during the drill: Docker project `aegisfe-e2e`;
containers `aegisfe-e2e-postgres`, `aegisfe-e2e-redis`, `aegisfe-e2e-brain`,
`aegisfe-e2e-frontend`; network `aegisfe-e2e_default`; volumes
`aegisfe-e2e_pgdata`, `aegisfe-e2e_pki`, `aegisfe-e2e_artifacts`; host port
`127.0.0.1:28100`. All were checked against the project label before removal;
no shared `aegis-w3`/`aegis-*` resource was changed.

Limits / Brain contracts still needed (not invented in the UI):

- No `disposition` / `analyst_disposition` or disposition audit endpoint for
  `true positive`, `false positive`, `inconclusive` with actor, motivation,
  timestamp and evidence. UI shows `Not classified — contract pending`.
- No correlation/dedup link field on the alert response; UI shows `No
  correlation/dedup link in API`.
- The alert response has one timestamp; event time versus received time and
  its timezone are not exposed separately in `AlertResponse`.
- `/api/v1/telemetry/remediations` exists, but no documented per-alert verified
  outcome field is wired into `AlertResponse`; UI does not guess it.
- `AlertResponse` does not include `sensor_mode`/sensor health; the row badge is
  derived from available evidence provenance/quality and says `unknown` when
  the mode is absent. `C5` closed set remains the contract for heartbeat.
- Auto-remediation lifecycle (`proposal → approval → apply/rollback → verify`)
  could not be exercised live in this frontend pass because the isolated stack
  has no enrolled real device/target; existing policy tests were not modified.

### Acceptance-criteria audit, clean isolated rerun and Brain contract requests (2026-12-25, commit `e193b56`)

This section supersedes the combined-run status in the checkpoint above and maps every
frontend acceptance criterion, not only UI-E1–E7. Status legend: **Done**,
**Partial**, **Unverified** (not exercised in this isolated stack), **Missing
contract** (UI explicitly shows `unknown/contract pending`; no backend change made).

#### WS-U U1–U6 and screen inventory

| Criterion | Status | Evidence and gap |
|---|---|---|
| U1 audit first: every screen in `frontend/src/` appears with decision/friction | Done (historical audit + addendum) | Original audit is dated 2026-12-13. Current tree check found three screens not named there: Firewall Policy (`FirewallPolicy.tsx` — decide which IP/CIDR/ASN firewall rule to propose/approve/apply/rollback across endpoint/Brain/pfSense/AWS), DNS Policy (`DnsPolicy.tsx` — decide which domain to sinkhole/NXDOMAIN-block through the same propose/approve/dry-run/apply/rollback flow), Time Machine (`TimeMachine.tsx` — replay a closed window ending at a chosen moment, excluding later records, with inline event detail). `policyShared.tsx` is a shared policy component, not a screen; `NetworkPolicy.tsx` cited in Wave 5 is no longer present (split into the two policy screens). |
| U2 tokens: no raw hex in components; contrast AA; tokens defined once | Done | `grep -rnE '#[0-9a-fA-F]{6}\b' frontend/src/components frontend/src/lib` -> 0 hits; `node scripts/check-contrast.mjs` -> exit 0 (all checked pairs PASS, including accent/destructive/severity); no new dependency. |
| U3 every kept screen; one keyboard path per screen; tsc/lint clean; no new `any` | Done (with rate-limit caveat) | `npm run lint` -> exit 0 (0 errors, 4 pre-existing `set-state-in-effect` warnings); `npx tsc -b` -> exit 0; `git diff 532eda3 -- frontend/src` -> no new code `any` after `e193b56`; `pages.spec.ts` -> 3 passed in clean combined run; `keyboard.spec.ts` -> 23 passed, 1 failed in combined (`sentinelx` hit 429 `/auth/me`), then that test passed alone after 66 s (2 passed with setup). |
| U4 bundle: no chunk >250 kB gzip; first paint before/after measured | Partial | Build exit 0: entry 100.94 kB gzip, largest `DashboardOverview` 108.17 kB gzip, `api` 29.09 kB, `SentinelX` 5.75 kB, `SettingsPage` 8.47 kB; no chunk >250 kB. First-paint/LCP was not measured before/after in this pass; no speedup claimed. |
| U5 Kraken on same tokens via versioned export | Done (static) | `frontend/src/lib/design-tokens.ts` and `design-tokens.json` exist; `services/kraken/app/main.py` resolves/mounts the JSON and `app/static/css/app.css` documents generated `--k-*` tokens; grep for raw 6-digit hex in `services/kraken/templates` -> 0 hits. Kraken templates were not runtime-rendered in this frontend pass. |
| U6 keyboard, visible focus, live regions | Partial | `a11y-smoke.spec.ts` -> 2 passed (skip link, landmarks, keyboard focus, accessible names, 390×844 drawer); keyboard-only paths cover fleet/timeline/alerts plus every kept screen; `aria-live` present on loading/status/feedback regions. No dedicated live region verified for a newly arriving alert, and no screen-reader run. |

#### AEGIS 5.0 plan criteria (Fasi 3–5, UI-E1–E7, CI frontend)

| Criterion | Status | Evidence and gap |
|---|---|---|
| Alert information quality: observations vs inferences vs unknowns; severity separate from confidence; asset/impact; normalized timeline/timezone; raw evidence/provenance; rule/indicator contributions; correlations/dedup; recommendation; verified remediation | Partial + Missing contracts | Alert detail and sheet show severity, confidence reason, evidence provenance, timestamp local+UTC+ISO, Observations/Inference/Unknown sections, contributing rule IDs, missing-evidence gaps, raw/evidence fields when present. Explicit unknown states cover disposition, correlation/dedup, dual event/received timestamp, recommendation/raw event link, per-alert sensor health and verified remediation. `alert-case-remediation.spec.ts` 2 passed. Brain contracts listed below. |
| Fase 3 SentinelX: per-provider provenance/freshness/TTL/cache/rate-limit/timeout/error/fallback/confidence/privacy; provider missing/down never reads clean; proposals not auto-applied; reproducible verdict | Partial + Missing contracts | `SentinelX.tsx` shows provider configuration note (health/freshness/TTL/error/rate-limit not in current API), missing AbuseIPDB/Shodan/VirusTotal results as amber “No data — not a clean verdict”, verdict/proposal empty states, proposal state and `last_error`; `ui-states.spec.ts` proves empty states are not loading; existing live-provider tests not run (no keys/authorization). Full source/freshness/confidence provenance and timeout/fallback contracts absent. |
| Fase 4 UI SOC: proposal → approval/deny → apply/error → rollback → verify → audit; no positive outcome after error/rollback failure; actor/permissions; resolve coordinates verified remediation | Partial + Unverified | Policy pages (`FirewallPolicy`, `DnsPolicy` via `policyShared.tsx`) show proposal/approval/dry-run/apply/rollback/device status, `approved_by`/`applied_at`/`updated_at` and audit-field note; Alerts feedback now says “Triage state only — remediation is not verified.” `keyboard.spec.ts` mocks policy rows/detail, but no authorized device/target exists in the isolated stack, so the live cycle was not exercised; `live-policy.spec.ts` not run. Alert→case→proposal linkage and verified-outcome field are missing contracts. |
| Fase 4 alert/case: event vs received timestamp/timezone, raw source links/hash, sensor state; severity ≠ confidence; correlation preserves originals; disposition true/false/inconclusive with rationale/actor/time/evidence/correction/audit; false positive must not auto-suppress; lifecycle visible | Partial + Missing contracts | UI never invents the missing fields above and warns on triage-only resolve. Current UI does not offer disposition buttons because there is no disposition API; existing resolve behavior (muting similar alerts on host / 7-day resolve-all) is pre-existing and not labelled false-positive disposition. Brain contract request below covers disposition audit and suppression separation. |
| Fase 5 UI SOC: overview, fleet/sensor, triage, incident/case, investigation/timeline, rules/detection, SentinelX/OSINT, firewall/DNS, SIEM/log/search, capture, audit, settings/roles; readable summary before evidence drill-down; charts accessible; states/timestamps/provenance/filters/pagination | Partial | Screens exist and render (`pages.spec.ts` 3 passed; `suite-navigation.spec.ts` 2 passed); summary→evidence drill-down present on alerts; dashboard chart has accessible table and explicit timezone; `visual-data.spec.ts` 3 passed. Gaps: pagination only on Search; Alerts/Timeline/Syslog/Audit use fixed limits (200/500/200/200); automatic AI summaries as auxiliary/linked sources not re-verified; offline/stale: failed refetch shows ErrorState with last known data, but `StaleBanner` is defined and unused and browser offline/online transitions were not tested live. |
| UI-E1 triage and remediation lifecycle | Partial / Unverified | Classification (`true positive`/`false positive`/`inconclusive` + rationale/actor/audit) is missing contract; full alert→case→proposal→approve/apply/error/rollback/verify→resolve cycle not run on an authorized target; undo resolve and sensor badge verified in `alert-case-remediation.spec.ts`. |
| UI-E2 SOC states: loading, empty, error/retry, 401/403, offline/stale | Partial | `ui-states.spec.ts` 4 passed: empty vs outage, sentinel empty, 401/login boundary, viewer permission-denied; failure/outage/retry verified live for Alerts, Telegram and `/auth/me` via `scripts/e2e-outage-check.mjs` (`OUTAGE_E2E_PASS`, exit 0, direct fetch 504/502 during Brain stop). Offline/stale live and stale cached-refetch UI not covered; stale/offline agents not seeded. |
| UI-E3 graphs/timeline/datasets: empty/single/sparse/paginated/large; accessible legend/table/tooltip/filters; timezone; stable focus/inline detail | Partial | `visual-data.spec.ts` 3 passed: accessible chart table + timezone, timeline inline detail with local+ISO offset, timeline empty vs error with filters. Large/paginated/sparse dataset seeding and chart focus-stability were not exercised; only seeded telemetry (3 METRICS_REPORT events) was present. |
| UI-E4 agent/sensor: online/stale/offline; every `sensor_mode` with capability/last event/last-seen; degraded/not-collected ≠ healthy; recovery updates state | Partial | `fleet-health.spec.ts` 1 passed on real stack: fallback degraded → none not collecting → etw collecting; last event shows `not reported by API` when absent; sensor_mode shown in fleet row. Live stale/offline agents and recovery from them were not tested (requires aged/historical agent state); UI fallback/unknown states exist. |
| UI-E5 Telegram: admin configure/save/reload/test-send; viewer no mutations; success/failure/outage visible; token never shown; bot notification-only limits | Partial / Unverified | `telegram-settings.spec.ts` 2 passed: admin save/reload and test-send failure with unconfigured token, token value never shown; viewer permission denied and no mutation; outage/retry script passed (real Brain stop, UI error + retry). Real Telegram delivery success and test-send success explicitly unverified (no authorized token/chat/target); bot notification-only/allowlist/rate-limit/privacy not re-tested in this pass (existing Brain tests cover backend policy; no command applies policy from UI). |
| UI-E6 accessibility: keyboard/focus/skip-link/mobile 390×844/accessible names; no new deps; semantic test not screenshots | Done | `a11y-smoke.spec.ts` 2 passed; keyboard paths pass (see U3); contrast script exit 0; no new dependency; screenshots were not used as substitute for semantic assertions. |
| UI-E7 standalone/suite: Aegis standalone without Kraken; suite SSO/roles; Aegis↔Kraken context; Kraken down/403 doesn't hide Aegis and vice versa; deep links/reload/history | Partial / Unverified | `suite-navigation.spec.ts` 2 passed: standalone Aegis without Kraken, deep links/reload/browser history. Suite mode with SSO/roles, Kraken up/down/403 drill-through and identity/context preservation not exercised in the isolated stack (Kraken not started there); existing Kraken/SSO specs not run. |
| Frontend CI: explicit lint → typecheck → build/chunk-budget → E2E; E2E declares commit/build and real services | Partial / Unverified | Managed manually on commit `e193b56`: lint exit 0, `tsc -b` exit 0, build exit 0 with gzip sizes; E2E against built `dist` mounted in isolated nginx stack. `.github/workflows/ci.yml` inspected has Lint Frontend (line 43), Build Frontend (`npm run build`, line 200) and Playwright with Compose stack + Kraken profile (line 830), but no CI run was executed here and no explicit separate chunk-budget gate was found. |

#### Clean isolated rerun and the `/api/v1/auth/me` 429 investigation

- **Stack:** fresh disposable Docker project `aegisfe-e2e` on `127.0.0.1:28100` (postgres, redis, Brain image `aegis-w3-aegis-brain:latest`, frontend nginx serving built `frontend/dist`), new credentials generated, admin + viewer bootstrap and real seed (`e2e-host` fallback, 3 `METRICS_REPORT` events, one `PROCESS_CREATED` degraded alert). Shared `aegis-w3-*`/`aegis-*` untouched.
- **First clean combined run (commit `676b2dd`, before session-probe fix):** 44 tests, **43 passed, 1 failed** — `pages.spec.ts` saw `429 /api/v1/auth/me` followed by `401 /api/v1/auth/remember` (frontend dropped to logout on the 429 and `/auth/remember` was rejected).
- **Fix tested (`cb00fb3` → `e193b56`):** `/auth/me` 429/5xx/network shows a retryable `session-probe-error` and does not call `/auth/remember`; `scripts/e2e-outage-check.mjs` extended to assert Alerts, Telegram and `/auth/me` retry recovery during a real Brain outage.
- **Second clean combined run (commit `cb00fb3`, 9 specs, 44 tests):** **43 passed, 1 failed** — all 16 new UI-E1–E7 tests passed, `pages.spec.ts` 3 passed, `keyboard.spec.ts` 23/24 passed; failure was `keyboard.spec.ts` sentinelx at 10:07:55 when Brain returned `429 Too Many Requests` for `GET /api/v1/auth/me`; the UI correctly showed “Session check failed — rate-limited (HTTP 429)” (`role=alert`, Retry / Sign in instead), which the test's login helper does not handle. After 66 s the failed test alone passed (2 passed with setup).
- **Root cause proven:** Brain limiter is `30/1/minute` per client IP on `/api/v1/auth/me` (Redis key `LIMITS:LIMITER/172.19.0.1//api/v1/auth/me/30/1/minute`, TTL 60 s). Brain logs show 200 × 30 then 429; body `{"error":"Rate limit exceeded: 30 per 1 minute"}` with no `Retry-After` header. The combined suite opens 44 new browser contexts/pages in about 1.8 minutes through one nginx/Brain source IP (`172.19.0.1`), so the 31st `/auth/me` inside a 60 s window is rejected; the failing spec moves with timing (pages first run, keyboard sentinelx second run). This is a test/rate-limit interaction, not a product regression; the suite is **not** declared fully green as a single combined run, while every spec passes when not crossing the limiter budget.
- **Additional verification after `e193b56` type cleanup:** lint exit 0, `tsc -b` exit 0, build exit 0; alert-case + fleet-health targeted 4 passed; live outage/retry on the fresh stack exit 0 (`OUTAGE_E2E_PASS: Alerts, Telegram and /auth/me session check show retryable errors during a real 502 outage and recover after Brain restart`; direct fetch during outage 504).

#### Synthetic Brain contract proposal (for the Brain worker; no backend files changed)

Additive, versioned C1 fields/endpoints; UI keeps honest `unknown/contract pending` until these exist:

1. **Alert disposition + audit:** `POST /api/v1/alerts/{id}/disposition` with `{verdict: "true_positive"|"false_positive"|"inconclusive", rationale, evidence_refs[]}`; response includes `disposition: {verdict, rationale, actor, decided_at, evidence_refs[], corrected_from?, audit_id}` and a history/audit read endpoint. Correction appends an audit row; false-positive classification must **not** auto-disable/suppress a rule and must be separate from the existing resolve/mute behavior.
2. **Alert timestamps/timezone:** `AlertResponse` exposes both `event_timestamp` and `received_timestamp` (RFC 3339 with offset) and optionally `event_timezone`; the existing single timestamp stays for compatibility.
3. **Alert provenance/raw links:** `raw_event_id`, `raw_event_url` (or stable event reference route), `evidence_hash` + algorithm, normalized source/sensor identity, contributing `rules[]`/indicators with rule id/version/reason, `recommendation: {action, rationale, confidence?, source?}`.
4. **Correlation/dedup:** `correlation_id`, `dedup_key`, `duplicate_of`, `related_event_ids[]`/`related_alert_ids[]`, group counts and preserved original event references.
5. **Per-alert sensor health:** `sensor_mode` (`ebpf|fallback|etw|none|unknown` per C5) and `sensor_health` (`collecting|degraded|not_collecting|unknown`, reason, last_seen) at event/alert time; missing/unknown must not serialize as healthy.
6. **Verified remediation outcome:** `remediation: {proposal_id, state, outcome: "verified_success"|"verified_failure"|"pending"|"not_applicable", outcome_evidence_ref, actor, updated_at, audit_id}`; `resolve` returns only triage state until independent verification; errors/timeouts/replays/failed rollbacks never emit positive outcome.
7. **Agent last event:** `GET /api/v1/agents` (or detail) exposes `last_event_at`, `last_event_type`, `last_seen`, and full `capabilities` summary so the fleet row and API agree.
8. **SentinelX provider health/provenance:** per-provider `{provider, configured, status: "ok"|"degraded"|"unavailable"|"rate_limited", last_success_at, last_error, timeout_s, freshness_ttl_s, cache_age_s, rate_limit}`; verdicts include `sources[]` with query time/cache age/confidence/status/error/provenance; manual lookup returns explicit per-provider unavailable/degraded rather than empty/clean. Proposals expose approval/apply/audit and never auto-apply without configured authorized autonomy.
9. **Policy audit/device fields:** stable `approved_by`, `approved_at`, `applied_at`, `rolled_back_at`, `last_error`, `device_verification`/target outcome and `audit_id` on policy rule responses so the UI does not infer lifecycle from timestamps.
10. **Telegram and session errors:** `POST /api/v1/telegram/test` returns structured `{delivered, provider_message_id?, error_code?, error_message?, retryable?}` and writes audit; settings never return the token; keep bot notification-only/allowlist rules documented. For `/api/v1/auth/me` (and login/limiter responses) return `Retry-After` plus `X-RateLimit-Limit/Remaining/Reset`; review the 30/min/IP budget under reverse proxy/SSO so the documented E2E suite does not exhaust it.

### Follow-up frontend pass (2026-12-25, branch `feat/frontend`): 429 stability, stale/offline, pagination, live region and first paint

Scope: only `frontend/**` and this evidence note. No Brain, sensor or Kraken
behaviour was changed. The isolated stack `aegisfe-e2e` (Postgres, Redis, existing
`aegis-w3-aegis-brain:latest` image, nginx serving the current `frontend/dist` on
`127.0.0.1:28100`) was rebuilt from fresh volumes for this pass and removed at
the end; shared `aegis-w3`/`aegis-*` stacks were checked intact.

The 429 on `/api/v1/auth/me` is still the real Brain limit (30/min/IP). The UI
now keeps it visible and recovers instead of hiding it or dropping to logout:

- `App.tsx` session probe shows `session-probe-error` for 429/5xx/network, does
  not call `/auth/remember`, and retries automatically with backoff 5s, 10s, 15s,
  20s, 25s (up to 5 attempts; uses `Retry-After` when the backend sends it).
  Manual **Retry session check** resets the attempts; **Sign in instead** is still
  explicit. Verified with a real 429: the page showed
  `Session check is rate-limited (HTTP 429) ... Retrying automatically in 10s
  (attempt 1)` and then reached the authenticated shell without a second login.
- E2E helper `waitForAuthRecovery` in `e2e/nav.ts` waits through the visible
  429 state (or the login form) and the Playwright timeout is 120s so a test can
  outlive the 60s Brain window. The helper does not bypass or mock the limit.

Evidence from the final isolated runs:

| Check | Result |
|---|---|
| `npm run lint` | exit 0, 0 errors, 4 pre-existing `set-state-in-effect` warnings (`SettingsPage.tsx`) |
| `npx tsc -b` | exit 0 |
| `MSYS_NO_PATHCONV=1 VITE_API_URL=/api/v1 npm run build` | exit 0; entry `index-*.js` 321.17 kB raw / 101.29 kB gzip, `DashboardOverview` 374.57 kB raw / 108.16 kB gzip, `api` 82.13 kB raw / 29.09 kB gzip, 0 chunks above 250 kB gzip |
| New spec `e2e/stale-pagination.spec.ts` | 5 passed (+ setup = 6) |
| Combined 10-spec run (new specs + `keyboard` + `pages`) | **49 passed, exit 0** in one run; repeated in another run where Brain logs recorded 3 new `429` on `/api/v1/auth/me` during the run and it still passed 49/49 |
| Outage drill `node scripts/e2e-outage-check.mjs` (`E2E_OUTAGE_ALLOW_STOP=1 E2E_OUTAGE_CONTAINER=aegisfe-e2e-brain-1`) | exit 0: real Brain stop -> direct fetch 502; Alerts showed the stale/last-known banner with Retry while alert rows stayed visible; Telegram showed load error + Retry; fresh page showed retryable `/auth/me` state and recovered (manual or automatic retry) after Brain restart |
| First paint `node frontend/scripts/measure-fcp.mjs http://127.0.0.1:28100` | median FCP 72 ms (runs 92/72/72), DOMContentLoaded 48 ms, load 48 ms, JS transfer 424,466 B over 7 JS resources (local lab, same method as U4; baseline `dev` `ce07cc1` was 344 ms and 759,199 B in the U4 record) |

Frontend changes in this pass:

- **Stale/offline (UI-E2):** `useOnlineStatus` drives a shell banner
  (`state-offline`) when the browser is offline; `StaleBanner` (`state-stale`,
  e.g. "Showing last known data from ... — refresh failed. This is not fresh
  data." plus Retry) is now used on Alerts, Fleet, Syslog, Audit and Timeline
  when a refetch fails while data is on screen; a cold failure keeps the full
  `ErrorState`. New `stale-pagination.spec.ts` covers the browser offline banner
  on Alerts with real data still visible.
- **Pagination supported by the endpoints:** Alerts uses `skip`/`limit` 50,
  Syslog and Audit use `skip`/`limit` 100 against the existing Brain parameters
  (`skip`/`limit` on `/telemetry/alerts`, `/syslog/events`, `/audit/logs`). The
  shared `Pager` shows `Page N · records on this page` and explicitly states
  `API has no total — contract pending`; Previous is disabled on page 1, Next is
  disabled on a short page. Search already had offset pagination. Timeline shows
  its fixed `limit 500, no offset — contract pending` note instead of inventing
  pages. Real stack data reached only 3 alerts (duplicate suppression) and no
  syslog rows, so page 1 plus the `skip=0` request are verified; moving past page
  1 and large/sparse/paginated datasets remain unverified (UI-E3 still Partial).
- **Live region (U6):** `alert-live-region` (`role=status`, `aria-live=assertive`)
  is exercised in `stale-pagination.spec.ts` through Playwright `routeWebSocket`
  on the real `/api/v1/ws/overview` route connected to the Brain plus one
  injected `overview` frame raising `current_critical_alerts` to 2; the region
  reads "2 critical alerts open." This is a deterministic frame, not a
  Brain-originated new critical and not a screen-reader run (still not done).
- **429 recovery and tests:** all E2E specs that wait for the shell now use
  `waitForAuthRecovery`; screenshots were not used as assertions and no API
  mocks were added to the new spec.

Updated criterion status (supersedes the corresponding rows above):

- U4 — Done for a local lab measurement with the recorded method/baseline; it is
  not a production-network claim.
- U6 — Done on semantic tests (keyboard paths, live-region announcement, no new
  dependency); a real screen-reader pass was not run.
- UI-E2 — Done: loading, empty, error/retry, 401/403, browser offline banner and
  stale last-known-data banner were exercised against the real stack, including a
  real Brain outage. Agent-level stale/offline derivation remains under UI-E4.
- UI-E3 — Partial: pagination is implemented and page 1/`skip=0` verified;
  multi-page navigation on real data, large/sparse datasets and chart focus
  stability were not exercised.
- UI-E4 — Partial: live seeded `fallback`/`none`/`etw`/`ebpf` transitions pass;
  an aged stale/offline agent and its recovery were not seeded (requires historical
  agent state; no test-only backend seed was added).
- UI-E5, UI-E7, UI-E1 remediation cycle, live SentinelX providers and device
  remediation — still unverified/contract-bound as stated in the matrix above.

Brain contract items added or clarified by this pass (still no backend change):

11. **Pagination metadata:** return `total`/`has_more` (or a page envelope) on
    `/telemetry/alerts`, `/syslog/events` and `/audit/logs`, and `offset` support
    on `/timeline`, so the UI does not infer the end of a list from a short page.
12. **Session limiter headers:** send `Retry-After` and
    `X-RateLimit-Limit/Remaining/Reset` on 429 for `/api/v1/auth/me` (and login),
    and review the 30/min/IP budget behind the reverse proxy so a documented
    44+ test suite cannot exhaust it. The frontend now shows the limit and
    retries, but only the Brain can remove the limit interaction.
13. **Agent historical state for verification:** an authorized way to seed an
    aged stale/offline agent (or a documented fixture endpoint) so UI-E4 can be
    verified without writing to the database by hand.

### Final frontend lane check (2026-12-25, branch `feat/frontend`) — PASS / PARTIAL / BLOCKED / UNVERIFIED

Scope: only `frontend/**` and this note. No Brain, sensor, Kraken or shared-stack
change. This section is the authoritative final matrix; where it differs from
earlier status columns in this file, this section wins.

Status key:

- **PASS** — verified by a command or Playwright test against the real isolated
  stack (or a named static gate), with evidence in this file.
- **PARTIAL** — some sub-criteria pass; the remaining gap is stated in the row.
- **BLOCKED** — needs a Brain/API contract or an authorized seed/environment.
  The UI keeps `unknown/contract pending` and does not invent data.
- **UNVERIFIED** — cannot be executed in this environment (no push/CI, no screen
  reader, no Kraken/IdP, no device, token or provider keys).

Commit and worktree audit:

- Our commits on `feat/frontend`: `676b2dd`, `cb00fb3`, `e193b56`, `51a2b2c`,
  `25817ec`, `b6ea5d3`, `04628ea`, `0ec7c97` plus this final docs commit.
  `git show --stat` on each touched only `frontend/**` and the two assigned docs
  files (`docs/benchmarks/5.0/ui-audit.md`, `docs/PLAN_5.0/STATUS.md`). No
  `aegis-brain/**`, `services/kraken/**`, sensor, or shared-stack file is in any
  commit.
- The worktree after the commits keeps only pre-existing changes from others:
  modified `docs/DOCS_MAP.md`, `docs/PLAN_5.0.md`, `docs/PLAN_5.0/STATUS.md`,
  `docs/RELEASE_CHECKLIST_5.0.md`, `docs/benchmarks/5.0/ui-audit.md` (their
  uncommitted hunks) and untracked `.manus/`, `docs/AEGIS_5.0_ACTION_PLAN.md`,
  `docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md`, `docs/KRAKEN_5.0_ACTION_PLAN.md`. In
  the two shared docs only our appended sections were staged through index blobs,
  so the other hunks remain uncommitted.
- Isolated stack `aegisfe-e2e` was created for this pass and removed at the end
  (no container, volume or network left). Shared `aegis-w3-*` and `aegis-*`
  stacks were checked intact.

#### Final UI acceptance matrix

| Area / criterion | Status | Evidence and gap |
|---|---|---|
| U1 audit: every screen has a decision or removal | PASS | Original audit plus addendum covering Firewall Policy, DNS Policy, Time Machine; every file in `frontend/src/components/pages/` mapped. |
| U2 tokens, no raw hex, WCAG AA contrast | PASS | Raw-hex grep -> 0 hits; `node scripts/check-contrast.mjs` -> exit 0; no new dependency. |
| U3 kept screens, keyboard paths, lint/tsc, no new `any` | PASS | Lint 0 errors / 4 pre-existing warnings; `tsc -b` exit 0; keyboard and page suites pass in the 49/49 combined runs; no new `any` in `frontend/src`. |
| U4 bundle and first paint | PASS (local lab) | Build exit 0; entry 101.29 kB gzip, largest `DashboardOverview` 108.16 kB gzip, no chunk >250 kB gzip. Median FCP 72 ms vs baseline `dev` `ce07cc1` 344 ms with the same local method; not a production-network claim. |
| U5 Kraken shares versioned tokens | PASS (static) | `design-tokens.json` exported and consumed by Kraken (no raw palette in templates/JS; prior Kraken unit check 4 passed). Kraken was not rendered at runtime in this pass. |
| U6 keyboard, focus, live region (semantic) | PASS | `a11y-smoke.spec.ts` 2 passed; keyboard paths cover fleet/timeline/alerts and kept screens; live region reads "2 critical alerts open." after an injected `/ws/overview` frame; skip link, focus ring, 390×844 drawer. |
| Alert information quality — present fields (observations vs inference, severity vs confidence, provenance, timestamp local+UTC+ISO, evidence quality) | PASS | `alert-case-remediation.spec.ts` 2 passed; incomplete evidence warning visible. |
| Alert disposition (`true positive`/`false positive`/`inconclusive`) with rationale, actor, time, evidence, correction, audit | BLOCKED | Brain contract #1. UI shows `Not classified — contract pending`. |
| Alert dual event/received timestamp and timezone | BLOCKED | Brain contract #2. UI shows `Not separated in API (one timestamp only) — contract pending`. |
| Raw event link/hash, recommendation, detailed indicator contributions | BLOCKED | Brain contract #3. UI shows `Not linked — contract pending` / `Not provided — contract pending`. |
| Correlation/dedup links and preserved originals | BLOCKED | Brain contract #4. UI shows `No correlation/dedup link in API`. |
| Per-alert sensor health and `sensor_mode` | BLOCKED | Brain contract #5. Row badge is derived and says `unknown` when absent. |
| Verified remediation outcome and alert→case→proposal link | BLOCKED | Brain contract #6. UI shows `Not verified — no remediation outcome in API`; resolve says `Triage state only`. |
| False-positive disposition must not auto-suppress | BLOCKED | Needs contract #1 plus separation from existing resolve/mute; no disposition buttons are offered without the API. |
| SentinelX UI empty/missing states never read clean; proposal state and error visible | PASS | `ui-states.spec.ts` sentinel test passed; amber `No data — not a clean verdict`; no auto-apply control. |
| SentinelX provider health/provenance/freshness/TTL/cache/rate-limit/timeout/fallback/confidence | BLOCKED | Brain contract #8. `sentinelx-provider-note` states the gap. |
| SentinelX live provider lookups | UNVERIFIED | No authorized provider keys/live providers in this stack. |
| Policy lifecycle UI states (proposal, approval/deny, dry-run, apply, rollback, device status, audit fields shown or marked pending) | PASS (UI/mock keyboard path) | Policy screens render the lifecycle states; live device cycle is separate below. |
| Policy live proposal→approve/apply/error/rollback→verify→audit on a device | UNVERIFIED | No authorized enrolled target/device; `live-policy.spec.ts` not run. |
| Fase 5 SOC screens present and readable (overview, fleet, triage, incident, timeline, rules, SentinelX, firewall/DNS, SIEM/search, capture, audit, settings/roles) | PASS | `pages.spec.ts` and `suite-navigation.spec.ts` pass; 49/49 combined run. |
| UI-E2 loading, empty, error/retry, 401/403, permission-denied, offline, stale last-known data, real outage | PASS | `ui-states.spec.ts` 4 passed; `stale-pagination.spec.ts` offline banner passed; outage drill exit 0 with stale banner + Retry and recovery. |
| UI-E3 timeline inline detail/timezone, empty vs error, accessible chart table, large telemetry dataset, table capped at 50, filter focus | PASS | `visual-data.spec.ts` 4 passed (new test: 60 real telemetry samples, 50-row table, "Showing the last 50 of N samples", time-range/host filter focus stays). |
| UI-E3 pagination beyond page 1 (all lists) | PARTIAL | Audit page 2 verified on real API data (`skip=100` after 105 real rules, `audit pager reaches page 2` passed). Alerts/Syslog page 2 not exercised on real data; dashboard empty state not seeded (only sparse and large). |
| UI-E4 sensor_mode transitions (`fallback`, `none`, `etw`, `ebpf`) | PASS | `fleet-health.spec.ts` 1 passed on the real stack. |
| UI-E4 stale/offline agent rendering and recovery | PASS (manual isolated seed) | Isolated stack, SQL-aged `last_seen` only in the disposable DB: ONLINE → STALE (2 h) → OFFLINE (25 h) → ONLINE after heartbeat; row showed status and `sensor: collecting (ebpf)`; script printed `STALE_OFFLINE_RECOVERY_PASS` (script not committed). |
| UI-E4 repeatable automated stale/offline seed | BLOCKED | Owner Brain/QA; prerequisite documented fixture or authorized seed (#13). |
| UI-E5 Telegram admin save/reload, test-send failure, viewer denied, token never shown, outage retry | PASS | `telegram-settings.spec.ts` 2 passed; outage drill passed. |
| UI-E5 real Telegram delivery/test-send success and structured test response | UNVERIFIED / BLOCKED | No authorized bot token/chat target; structured `{delivered, error_code, retryable}` needs Brain contract #10. |
| UI-E6 mobile 390×844 drawer, accessible names, skip link, landmarks (semantic) | PASS | `a11y-smoke.spec.ts` 2 passed; no new dependency; screenshots not used as assertions. |
| Real screen-reader announcement run | UNVERIFIED | Owner QA/accessibility; prerequisite NVDA/VoiceOver session on the built UI. |
| UI-E7 Aegis standalone without Kraken, deep links, reload, browser history | PASS | `suite-navigation.spec.ts` 2 passed. |
| UI-E7 suite SSO/roles and Kraken up/down/403 drill-through | UNVERIFIED | Owner integration; prerequisite isolated Kraken + IdP environment. Kraken was not touched here. |
| Session 429 stability | PASS | 49/49 combined run twice; second measured run had 3 new real `429` on `/auth/me` and still passed; manual observation showed the retry state and recovery; outage drill exit 0. |
| Session limiter headers and budget | BLOCKED | Brain contract #12 (`Retry-After`, `X-RateLimit-*`, budget review behind proxy). UI already shows the limit and retries. |
| Pagination totals/offset contract | BLOCKED | Brain contract #11: `total`/`has_more` on alerts/syslog/audit, `offset` on timeline. UI labels say `API has no total — contract pending`. |
| Frontend CI lint→typecheck→build/chunk-budget→E2E | PARTIAL | All gates run manually with exit 0; no CI run was executed (no push allowed). Workflow lacks an explicit chunk-budget step; owner CI/repo. |

This pass added no frontend source change after `25817ec`; only the two tests in
`0ec7c97`: `stale-pagination.spec.ts` audit page 2 (6 tests total) and
`visual-data.spec.ts` large telemetry dataset (4 tests total). Targeted run:
`npx playwright test e2e/stale-pagination.spec.ts e2e/visual-data.spec.ts`
-> **11 passed** (setup + 10 tests), exit 0; lint 4 pre-existing warnings, 0
errors; `tsc -b` exit 0.

#### Open criteria — owner and precise prerequisite

| Open criterion | Owner | Precise prerequisite before it can pass |
|---|---|---|
| Disposition/classification + audit history | Brain worker | Additive disposition endpoint and fields (contract #1): verdict, rationale, evidence refs, actor, decided_at, correction history, audit id; false-positive must not auto-suppress. |
| Raw evidence links/hash, recommendation, indicator contributions | Brain worker | Contract #3 fields on `AlertResponse` (event id/url, hash + algorithm, rules[], recommendation). |
| Dual event/received timestamps and timezone | Brain worker | Contract #2 RFC 3339 fields with offset on `AlertResponse`. |
| Correlation/dedup links with preserved originals | Brain worker | Contract #4 (`correlation_id`, `dedup_key`, `duplicate_of`, related ids/groups). |
| Verified remediation outcome + alert→case→proposal link | Brain worker + integration | Contract #6 lifecycle fields and independent verification evidence; no positive outcome after error/rollback failure. |
| Per-alert sensor health/mode | Brain worker | Contract #5 fields at event/alert time (`sensor_mode`, health, reason, last_seen), missing never serialized as healthy. |
| SentinelX provider health/provenance/freshness/rate-limit/timeout/fallback | Brain/SentinelX owner | Contract #8 per-provider payload and verdict `sources[]` with status/error/cache/TTL/confidence. |
| SentinelX live lookups | Operator + Brain/SentinelX | Authorized provider keys/configured providers in an isolated environment. |
| Rate-limit headers and budget | Brain/infra owner | Contract #12: `Retry-After` and `X-RateLimit-*` on 429 `/auth/me` (and login); review 30/min/IP budget behind the reverse proxy. |
| Pagination totals/offset | Brain worker | Contract #11: `total`/`has_more` on alerts/syslog/audit and `offset` on timeline. |
| Authorized stale/offline agent seed | Brain/QA owner | Contract #13: fixture endpoint or documented authorized seed for aged `last_seen`; manual isolated SQL check done, no automated/portable seed. |
| Alerts/Syslog page >1 and dashboard empty state | QA/frontend env | Real seed of >50 distinct alerts or >100 syslog events (syslog UDP not reachable from a browser test; current alert dedupe keeps 3) and a stack without telemetry for the empty chart. |
| Large dataset coverage beyond current seed | QA | Larger retained dataset (hundreds/thousands of events) if the gate is to be claimed at scale; 60 telemetry samples are covered. |
| Real screen reader | QA/accessibility owner | NVDA/VoiceOver manual run on the built UI; semantic DOM/keyboard tests are done. |
| Frontend CI run and chunk-budget gate | CI/repo owner | Workflow step that fails on any chunk >250 kB gzip and an executed CI run (requires push, not allowed in this lane). |
| Kraken suite SSO/roles and up/down/403 drill-through | Integration owner | Isolated Kraken + IdP environment; Kraken untouched in this lane. |
| Telegram real send/test-send success | Operator + Brain | Authorized bot token and chat target; contract #10 for structured response/audit. |
| Device remediation live cycle | Integration/operator | Authorized enrollable device/target for proposal→approve→dry-run→apply/error/rollback→verify; `live-policy.spec.ts` run. |

### Brain contract 5.0 mismatch report and precise requests (2026-12-25, branch `feat/frontend`)

Source contract: `docs/API_CONTRACTS_5.0.md` on branch `feat/brain`
(worktree `.tmp/brain-wt`, HEAD `2ed66ba`), compared with a real isolated
Brain (`aegisfe-contract`, image built from that worktree, host
`127.0.0.1:28101`, nginx `127.0.0.1:28100`). No backend file was changed.

#### Confirmed mismatches / ambiguities (reported before UI adaptation)

1. **`PATCH /api/v1/telemetry/alerts/{id}/resolve` response loses fields.**
   Contract §2.3 says the response is the updated alert
   (`ResolveAlertResponse`, which extends `AlertResponse`). Real response for
   alert 1 (which had `agent_hostname="contract-host-1798210062"` and a
   disposition record revision 2) returned `"agent_hostname": null` and
   `"disposition": null` (also after a successful resolve; `is_resolved: true`,
   `triage_muted_seconds: 0`, `process_killed: false`). The list and detail
   endpoints returned both fields populated immediately afterwards.
   **UI choice:** do not read hostname or disposition from the resolve
   response; refetch list/detail after resolve.
   **Request to Brain:** populate `agent_hostname` and the latest `disposition`
   in the resolve response (or document explicitly that consumers must refetch
   those two fields). Expected: resolve response equals `GET /alerts/{id}` for
   those fields.

2. **SentinelX verdict evidence nesting is ambiguous.**
   Contract §5.1 says `GET /api/v1/sentinelx/verdicts` items have `evidence`
   that "include provenance/freshness/coverage/conflicts/degraded del
   verdetto". Real response for verdict 2
   (`sentinelx_ip_verdict`, indicator `1.2.3.4`) nests those fields under
   `evidence.verdict`: `{"verdict": {"label": "malicious", "confidence": 92,
   "coverage": {...}, "provenance": {"providers": {...}, ...}, "freshness":
   {...}, "degraded": false, "conflicts": []}, "indicator": "1.2.3.4",
   "proposed_rule_id": ...}`; they are not top-level fields of `evidence`.
   Contract §5.2 defines the verdict object itself with top-level fields, but
   does not say the alert evidence wraps it in `verdict`.
   **UI choice:** read `evidence.verdict` first, with a safe fallback to
   top-level `evidence`; render only fields actually returned.
   **Request to Brain:** confirm `evidence.verdict` is the stable shape (and
   document the wrapper in §5.1), or return top-level fields too as additive
   aliases.

3. **Recommendation has two possible locations, neither in `AlertResponse`.**
   Real `GET /alerts/{id}` returns `threat_reports[]` with
   `recommended_actions`, `summary`, `confidence`, but the contract §2.2 does
   not define a recommendation field on the alert. In the isolated stack the
   list was empty (`threat_reports: []`), so no recommendation was served.
   **UI choice:** show `recommended_actions` only when a real threat report is
   returned; otherwise keep `Not provided — contract pending`.
   **Request to Brain:** define whether `threat_reports[].recommended_actions`
   is the canonical alert recommendation or add an additive `recommendation`
   field (or both), with source label and timestamp.

4. **Pagination metadata absent from the live responses.**
   Confirmed real shapes: `/telemetry/alerts`, `/audit/logs`, `/syslog/events`
   and `/telemetry/remediations` return plain arrays; `/timeline` returns
   `{counts, generated_at, items, selected_sources, sources, window_end,
   window_hours, window_start}`; `/soc/incidents` returns `{items}`. None
   exposes `total`, `has_more` or `offset`. Contract §2/§4 does not define
   pagination metadata.
   **UI choice:** keep the pager labels as `API has no total — contract
   pending`; never invent a total or a next page beyond returned rows.
   **Request to Brain:** add additive pagination metadata (`total`, `has_more`,
   `skip`, `limit` on list endpoints, and `offset` on `/timeline`) or document
   that clients must page until an empty/short page and cannot know totals.

5. **Alert evidence/timestamp/correlation/sensor gaps confirmed absent.**
   Real `AlertResponse` keys: `id, agent_id, agent_hostname, timestamp,
   severity, pid, parent_pid, parent_process_name, process_name, process_path,
   event_type, description, evidence, disposition, is_resolved,
   mitre_tactic_id, mitre_tactic_name, mitre_technique_id,
   mitre_technique_name`. Detail adds `rule_id, confidence, telemetry,
   threat_reports, remediations`. There is no separate event vs received
   timestamp, no raw event link/hash, no correlation/dedup id, no per-alert
   `sensor_mode`/sensor health, and no recommendation field (see item 3).
   **UI choice:** keep explicit `contract pending` / `unknown` labels; do not
   derive these fields from other values.
   **Request to Brain (additive fields, exact names):**
   `event_timestamp`, `received_at`, `raw_event_url` or `raw_event_id`,
   `raw_event_sha256`, `correlation_id`, `dedup_key`, `duplicate_of`,
   `recommendation`, `sensor_mode`, `sensor_health` on `AlertResponse` and
   `GET /alerts/{id}`; include nullability and timestamp format (RFC 3339 with
   offset).

6. **SentinelX provider health is not in `/sentinelx/rules`.**
   Contract §5.1 and the real response expose only
   `providers: {name: boolean}` (configured yes/no). Per-provider error/status
   was returned in the real OSINT lookup response
   (`provider_status: {"virustotal":"api_key_not_configured", ...}` inside
   `data`) and in verdict provenance (`provenance.providers`). No live
   provider call was made (no authorized keys); UI must not render configured
   as healthy or "clean".
   **UI choice:** show configured yes/no from `/sentinelx/rules`, show
   `provider_status` and verdict provenance only when returned by a lookup or
   verdict; show unavailable/error states as not clean.
   **Request to Brain:** confirm `provider_status` in OSINT lookups and
   `provenance.providers` in verdicts are the canonical per-provider health
   source; if `/sentinelx/rules` should also return live health, add an
   additive `provider_health` object (not a boolean change).

7. **Alert disposition contract matches live behaviour.**
   Verified against the isolated Brain: `GET` empty returns the documented
   object; `PATCH` returns revision 1, identical replay is idempotent
   (`changed=false, idempotent=true`), correction returns `correction=true` and
   `previous_disposition`; stale `expected_revision` returns `409 {"detail":
   {"message": ..., "current_revision": N}}`; invalid disposition returns
   `422`; audit rows `action=alert_disposition` contain
   `effect=none, suppression_created=false, rule_changed=false,
   resolved_changed=false`. Real `PATCH resolve` with a `queued`
   `RemediationAction` returns `409 {"detail":"Cannot resolve alert with
   unverified remediation: ..."}`, and `resolve` succeeds after the row
   becomes `ok`. No mismatch here.

8. **`/auth/me` rate-limit contract matches live behaviour.**
   Real 200 has `X-RateLimit-Limit: 300`, `X-RateLimit-Remaining: 299`,
   `X-RateLimit-Reset` epoch; after 300 requests from one test IP the 301st
   returns `429`, `Retry-After: 58`, `X-RateLimit-Remaining: 0`,
   `X-RateLimit-Reset`, body `{"error": "Rate limit exceeded: 300 per 1
   minute", "detail": "Rate limit exceeded: 300 per 1 minute"}`; another
   authenticated endpoint (`/auth/config`) stayed `200`; an invalid token
   returned `401 {"detail": "Invalid token"}`. No mismatch; UI will honour
   `Retry-After` first, then `X-RateLimit-Reset`, and keep the session.

### Brain 5.0 contract integration: implementation, isolated verification and updated matrix (2026-12-25, branch `feat/frontend`)

Scope: only frontend files and the two assigned docs changed (`cab46c3`,
`346c371`, `bc26dcc` plus this docs commit). No change to Brain,
`aegis-agent`, sensors, Kraken or the stack on `127.0.0.1:13000`. Real checks
used isolated project `aegisfe-contract`: Brain built from `.tmp/brain-wt`
(`feat/brain`, `2ed66ba`) on `127.0.0.1:28101`, nginx serving the frontend on
`127.0.0.1:28100`. All probes used real Brain HTTP responses; temporary probe
scripts/files were removed with the isolated stack. Shared stacks were not
touched.

#### What changed in the frontend
- **`/auth/me` 429 is transient:** only `401` clears the cookie session. On
  `429` the probe reads `Retry-After` first, then `X-RateLimit-Reset`, shows the
  real limit/remaining/reset values, hides `Sign in instead`, waits the header
  delay (clamped to 120 s) and retries automatically; success resets the probe
  status. `403` and `5xx` also do not clear the session.
- **Disposition is triage only:** alert detail shows the analyst disposition,
  reason, evidence, actor, revision and correction; the form sends
  `expected_revision`, shows real `409` conflict details
  (`message + current_revision`) and `422`/validation errors, and states that
  saving does not resolve the alert, suppress detections or change rules. The
  audit viewer labels `alert_disposition` entries as triage, not remediation or
  resolve.
- **Remediation outcome is verified only when Brain says so:** alert detail is
  refetched for `remediations` and `threat_reports`; only
  `status` in `ok|success|verified` is shown as `Verified`; `queued`/
  `failed`/other stay `Not verified`. A blocked resolve shows the real `409`
  detail and keeps the alert unresolved. Resolve no longer reads hostname or
  disposition from the resolve response (it refetches list/detail) and no
  longer claims an implicit kill or mute.
- **Recommendation:** read only from `threat_reports[].recommended_actions`
  when a real report is returned; otherwise the field stays
  `Not provided — no threat report recommendation in API (contract pending)`.
- **SentinelX/OSINT:** verdicts read `evidence.verdict` first with a safe
  fallback to top-level evidence, and show only returned `coverage`,
  `provenance`, `freshness`, `degraded` and `conflicts`. OSINT lookups show
  real `provider_status`, `cached` (`Fresh lookup`/`Cached response`) and
  `fetched_at`; source `{error}` objects are shown as unavailable data and
  `not a clean verdict`, never as 0%/clean. `/sentinelx/rules` stays
  configured yes/no only; the provider note says configured is not proof of
  health.
- **Alert evidence and sensor honesty:** SentinelX alert evidence reads real
  `evidence.verdict` and `evidence.context` network values/proposed rule; sensor
  badges use only returned collection quality/provenance or agent capability
  `sensor_mode`, otherwise unknown. Dual timestamps, raw reference/hash and
  correlation/dedup stay contract pending.
- **Pagination:** real list responses expose no `total`, `has_more` or
  `offset`; the pager keeps `API has no total — contract pending` and no total
  is invented.

#### Verification evidence (isolated `aegisfe-contract`, real Brain)
- `cd frontend && npm run lint` -> exit 0 (0 errors, 4 pre-existing warnings);
  `npx tsc -b` -> exit 0; `MSYS_NO_PATHCONV=1 VITE_API_URL=/api/v1 npm run build`
  -> exit 0 (dist baseURL `/api/v1` verified in bundle).
- `npx playwright test e2e/brain-contracts.spec.ts` targeted on
  `E2E_BASE_URL=http://127.0.0.1:28100` with `E2E_NO_SERVER=1`:
  - disposition test (latest run, 9.1 s, 2 passed with setup): save false
    positive with reason/evidence revision 1, correction to true positive
    revision 2, stale tab real `409` detail with `current_revision: 2`, API
    detail still `is_resolved: false`, audit rows `alert_disposition` with
    `effect: none` / `resolved_changed: false`, and Audit UI note
    `Triage classification only — not remediation and not alert resolution.`
  - remediation tests + OSINT test (targeted run, 11.3 s, 5 passed with setup):
    webhook playbook -> `verified` -> UI `Verified` + resolve `200`; kill_process
    playbook -> `queued` -> UI `Not verified` + resolve `409` with real detail
    `Cannot resolve alert with unverified remediation: alert=... action=kill_process id=... status=queued`; alert stayed unresolved; real `GET /osint/ip/8.8.8.8?force=true`
    showed `provider_status` (`api_key_not_configured` for shodan/abuseipdb/
    virustotal), `Fresh lookup`, unavailable messages and degraded warning.
  - SentinelX verdict test and `/auth/me` 429 test passed in the initial full
    spec run (3 passed with setup): real Brain verdict 2 (`1.2.3.4`, evidence
    fixture from isolated DB `osint_reports` + `NETWORK_FLOW`) rendered
    `Indicator/Verdict/Coverage/Providers/Provenance/Freshness/Degraded` and
    SentinelX alert context `1.2.3.4`; real 429 test exhausted the 300/min
    bucket on a dedicated IP, saw `Retry-After`, hid `Sign in instead`, kept
    `aegis_token`, had no login form, then recovered to the shell automatically
    and `/auth/me` returned 200 admin.
- `npx playwright test e2e/alert-case-remediation.spec.ts e2e/ui-states.spec.ts`
  -> 7 passed (10.3 s): fresh alert detail, real generated threat-report
  recommendation (`Investigate process powershell.exe on host`), reversible
  resolve, empty/real SentinelX states, unauth 401 boundary and viewer
  permission-denied state.
- Probe results (real HTTP): `/auth/me` 200 headers
  `x-ratelimit-limit: 300`, `remaining: 299`, `reset`; 301st request `429` with
  `Retry-After: 58`, `remaining: 0`, body `{error, detail}`; `/auth/config` 200;
  invalid token 401. Disposition GET/PATCH/replay/correction/409/422 and
  `alert_disposition` audit conformed. Resolve with DB fixture remediation
  `queued` returned `409`; with `ok` returned `200` but `agent_hostname: null`,
  `disposition: null` (mismatch 1). Pagination shapes: alerts/audit/syslog/
  remediations plain arrays, timeline dict without total/has_more/offset,
  incidents `{items}`. SentinelX verdicts nested provenance/coverage/freshness/
  degraded/conflicts under `evidence.verdict` (mismatch 2); OSINT lookup
  returned `cached:false`, real `provider_status`, source errors.
- Mismatches/ambiguities were reported above before adapting the UI; precise
  requests to Brain remain open for items 1–8.

#### Updated matrix (Brain 5.0 contract integration)

| Contract area | Result | Evidence / limit |
|---|---|---|
| `/auth/me` 429 transient, headers, no logout, auto recovery | **PASS** | Real 200/401/429 probes; E2E 429 test saw real `Retry-After`, kept cookie, recovered automatically; only 401 logs out. |
| Disposition GET/PATCH/audit, replay, correction, 409/422 | **PASS** | Real API probes; E2E save, correction, stale `409` UI detail, audit UI note; no resolve/suppression/rule change. |
| Disposition shown as triage, audit as triage (not remediation/resolve) | **PASS** | Panel/notice + AuditLogViewer note verified in E2E; audit details `effect: none`, `resolved_changed: false`. |
| Verified remediation displayed only when verified | **PASS** | E2E webhook `verified` -> `Verified` + resolve 200; `queued` -> `Not verified`; only `ok|success|verified` accepted. |
| Resolve blocked on unverified remediation with real detail | **PASS** | E2E real `409` detail shown in UI; alert stayed unresolved and reopen button present. |
| Resolve response field loss (`agent_hostname`, `disposition` null) | **PARTIAL** | UI ignores those fields and refetches list/detail; Brain mismatch open (request 1). |
| Recommendation from `threat_reports[].recommended_actions` | **PASS** | Real generated recommendation displayed in E2E; absent report keeps contract pending; canonical location ambiguity reported (request 3). |
| SentinelX verdict rendering from real nested `evidence.verdict` | **PASS (fixture)** | Real Brain verdict generated in isolated stack from DB `osint_reports` + `NETWORK_FLOW` fixture; nested wrapper mismatch open (request 2); test skips on a fresh stack without verdicts. |
| OSINT `provider_status`, cache state, source errors not clean | **PASS** | Real `8.8.8.8?force=true` showed `api_key_not_configured` for all three providers, unavailable cards and degraded warning. |
| SentinelX/provider live healthy path (keys, timeout, rate limit, fallback) | **UNVERIFIED** | No provider keys configured in the isolated stack; only configured booleans + error/`api_key_not_configured` paths exercised; request 6 open. |
| Dual event/received timestamp, raw reference/hash, correlation/dedup | **BLOCKED** | Absent from real `AlertResponse`; UI shows `contract pending`/unknown; request 5 open. |
| Per-alert sensor health/mode | **BLOCKED** | No per-alert health field in real API; UI uses only real collection quality/provenance and agent `sensor_mode`, otherwise unknown; request 5 open. |
| `total`, `has_more`, `offset` on lists/timeline | **BLOCKED** | Real endpoints expose none (arrays, timeline dict, incidents `{items}`); pager stays `API has no total — contract pending`; request 4 open. |
| Viewer read-only disposition panel | **UNVERIFIED** | Viewer mutation-denied state and read data passed in `ui-states`; viewer did not open an alert detail in E2E. |
| Device remediation live ACK cycle | **UNVERIFIED** | No enrolled device/agent ACK in isolated stack; verified webhook outcome and queued kill blocker were exercised. |
| Existing lane matrix (U1–U6, UI-E2, sensor transitions, Telegram UI, audit page 2, 429 stability) | **PASS (unchanged)** | Prior WS-U evidence remains valid; no regression in targeted `alert-case-remediation`/`ui-states` runs. |

### Brain autonomy approval gate — playbooks and auto-remediation UI (2026-12-25, branch `feat/frontend`)

Scope: only `frontend/**` and this note plus `docs/PLAN_5.0/STATUS.md`; commits `e830c19`, `dbf1e7e`, `befa3c0` plus the docs commit. No Brain, agent, sensor or Kraken source change in this lane. Isolated checks used project `aegisfe-gate` (postgres/redis/Brain/frontend) with Brain built from `.tmp/brain-wt` `feat/brain` `7040f51` (includes `663d48c`, `505ecad`, `971a5a7`) on `127.0.0.1:28201` and nginx serving the frontend build on `127.0.0.1:28200`; the isolated project, its volumes and temporary probe files were removed after the checks. Shared `127.0.0.1:13000` was not touched during those isolated checks (it was rebuilt afterwards, see below).

#### What changed in the frontend
- **Typed approval clients and real errors:** `services/api.ts` adds `PlaybookRecord`/execution/approval/result types, `alertsAPI.getRemediations/decideRemediation`, `playbookAPI.getPlaybooks/decideExecution`; `lib/apiError.ts` formats `HTTP <status>: <detail>` for string, FastAPI validation arrays and structured details; no generic `Request failed` replacement.
- **Honest state labels and roles:** `lib/alertQuality.ts` labels `recommended` as a proposal note and maps `pending_approval`, `rejected`, `queued`, `completed`, `failed` and verified only for `ok|success|verified`. `completed` renders as execution only / not a verified outcome; `queued`, `pending_approval` and `rejected` never render as success. `canDecideApproval` mirrors Brain's admin/analyst rule; `remediationRequiredApprover` derives the role from the canonical action classification because remediation responses do not expose `required_approver`.
- **PlaybookManager:** create form adds per-action autonomy (`recommended` default; `auto` opt-in) with visible hint and real `422` on forbidden auto; playbook list shows action gate metadata (`autonomy/risk/reversible/approver/auto_eligible`); execution rows and detail separate proposal, approval decision/actor/reason/required role, execution/action results and a separate verified outcome queried from linked alert remediations. Approve/reject require analyst/admin (admin for admin-only), include reason (max 500), disable with a visible reason when the role is insufficient, and show real API error text; stale/opposite decisions show Brain `409`, idempotent same decision is accepted.
- **AlertsTable:** `RemediationPanel` shows each remediation status honestly (`Verified` only for `ok|success|verified`; `Not verified` otherwise), action/target, required role derived from canonical classification with an explicit note, approve/reject gated by role, reason max 500, real errors/notices. Approval queues a command and does not resolve the alert; the panel states that only a verified agent ACK clears it.
- **RulesManager / AuditLogViewer:** RulesManager explains that auto-remediation is opt-in, not a bypass (high-risk/non-reversible -> `pending_approval`, no command sent, verified ACK required); AuditLogViewer labels `playbook_approval`, `playbook_action_result` and `auto_remediation_approval` with the same distinction.

#### Real Brain probe evidence (isolated `aegisfe-gate`, Brain `7040f51`)
- Real HTTP probes with admin/analyst/viewer/user/auditor/responder users: playbook `kill_process` recommended -> `pending_approval` with `required_approver=analyst`; analyst approve -> execution `completed`, action result `status=queued` with `delivery_id`/command; reject -> `rejected`; viewer/user/auditor/responder -> `403 Playbook changes require analyst or admin role`; analyst on admin-only execution -> `403 approval requires role admin or admin`; unknown id -> `404 playbook execution not found`; opposite/stale decision -> `409 execution is completed; no pending approval` / `409 execution is rejected; no pending approval`; invalid decision -> `422 decision must be approved or rejected`; same decision repeated -> `200` idempotent, no new audit row. Audit rows: 2 `playbook_approval` per execution (requested + decided), 1 `playbook_action_result`; decision `reason` persisted.
- Auto-remediation rule event via real Redis `LPUSH aegis:events`: custom rule action `kill_process` -> remediation `pending_approval` with reason `... action_not_auto_eligible; no command sent`; analyst approve -> `queued` with `[approval=approved ...] | Command queued: KILL_PROCESS (delivery_id=...)`; reject -> `rejected`; viewer etc. -> `403 Remediation approval requires analyst or admin role`; unknown id -> `404 remediation not found`; opposite decision on queued/rejected -> `409 remediation is queued; no pending approval` / `409 remediation is rejected; no pending approval`; same decision -> `200` idempotent; audit `auto_remediation_approval` has one row with `required_approver`.
- Resolve stayed blocked with real `409` while remediation was `pending_approval`, `queued` or `rejected`; after a real agent command ACK (`POST /telemetry/commands/ack` with `X-Agent-Id` + agent Bearer; command `KILL_PROCESS`, status `ok`, `delivery_id`) remediation became `ok` and resolve unlocked. ACK without `X-Agent-Id` returned `422 X-Agent-Id Field required` (the earlier probe failure was header-only).

#### Real E2E on the isolated stack
- New `frontend/e2e/brain-approval-gate.spec.ts`: 3 tests (playbook flow; auto-remediation flow; roles) using real Brain HTTP/cookies and real Redis events, no mocked Brain responses.
  1. Playbook: recommended proposal, UI approve -> queued not verified, resolve 409, UI reject/pending, idempotency, real 403/404/409/422 details in UI, stale opposite decision 409, execution completed labeled not verified.
  2. Auto-remediation: Redis rule event -> pending_approval, UI approve/reject, roles, idempotency, resolve blocked, real ACK with delivery id unlocks; alert stays open until verified.
  3. Roles: admin-only execution disabled for analyst/viewer, real 403 responses and real 403 shown in UI after analyst role downgrade while the tab is stale.
- Command (isolated stack active): `cd frontend && E2E_NO_SERVER=1 E2E_BASE_URL=http://127.0.0.1:28200 E2E_EMAIL=... E2E_PASSWORD=... E2E_ENROLL_KEY=... E2E_GATE_REDIS_CONTAINER=aegis-gate-redis E2E_GATE_REDIS_PASSWORD=... npx playwright test e2e/brain-approval-gate.spec.ts --reporter=line` -> **4 passed** (setup + 3 tests, 50.3 s), exit 0.
- Frontend checks: `npm run lint` -> exit 0 (0 errors, 4 pre-existing warnings in `SettingsPage.tsx`); `npx tsc -b` -> exit 0; `MSYS_NO_PATHCONV=1 VITE_API_URL=/api/v1 npm run build` -> exit 0.

#### Updated matrix
| Gate criterion | Result | Evidence / limit |
|---|---|---|
| Playbook proposal/approval endpoint and states `recommended`, `pending_approval`, `rejected`, `queued`, `completed`, `failed` | **PASS** | Real probes + E2E playbook; pending/queued/completed are not success; failed stays not verified. |
| Auto-remediation approval endpoint through the real Redis consumer | **PASS** | Real Redis `LPUSH aegis:events` probe + E2E remediation approve/reject. |
| UI separates proposal, approval, execution and verified outcome | **PASS** | Playbook detail sections, Alerts remediation panel, RulesManager/AuditLogViewer notes; E2E assertions. |
| Required role visible and enforced; analyst/admin and admin-only rules | **PASS** | Required role shown; disabled controls with reason; real 403 for other roles and after live downgrade. |
| Real `403`/`404`/`409`/`422` details shown in UI | **PASS** | UI shows `HTTP <status>: <detail>` from real Brain responses; probes + E2E. |
| Idempotency and opposite/stale decision conflict | **PASS** | Same decision returns `200` with no new audit row; opposite decision returns real `409` detail. |
| Resolve blocked before verified ACK; unlock after ACK | **PASS** | Real `409` on pending/queued/rejected; real ACK endpoint with `delivery_id` -> `ok` -> resolve `200`. |
| Alert stays open until verified ACK | **PASS** | UI text + E2E: alert unresolved after approval/rejection, resolve blocked until ACK. |
| Audit trail for approval/rejection | **PASS** | Probe counts: `playbook_approval` 2 per execution, `playbook_action_result` 1, `auto_remediation_approval` 1 with `required_approver`. |
| Remediation `required_approver` field | **PARTIAL (contract request)** | Remediation read response lacks `required_approver`; UI derives it from canonical action classification (known -> analyst, unknown -> admin) with an explicit note; audit entry records the actual value; Brain request to add the field remains open. |
| Real host-side execution (process actually killed) | **UNVERIFIED** | E2E uses the real command queue and ACK HTTP endpoint (`status=ok`) but no live host process was terminated. |
| Full regression suite beyond the gate spec | **UNVERIFIED in this pass** | Only the gate spec plus lint/tsc/build were run; the existing lane matrix is unchanged, no older spec was rerun here. |
| Live `aegis-w3` rebuild on `127.0.0.1:13000` | **PASS (rendering + health)** | See live rebuild subsection below; no new live approval transaction was created on w3 because its DB has 0 playbooks and no pending remediation. |

#### Live `aegis-w3` rebuild on `127.0.0.1:13000` (user-requested)
- Rollback tags saved before rebuild: `aegis-w3-aegis-brain:rollback-20261225-pre-gate`, `aegis-w3-aegis-frontend:rollback-20261225-pre-gate`, `aegis-kraken:rollback-20261225-pre-gate`. Only `aegis-w3-brain`, `aegis-w3-frontend` and `aegis-w3-kraken` were recreated; other stacks/containers were untouched.
- Brain rebuilt from the isolated Brain worktree (`feat/brain` `7040f51`, includes the approval gate) and recreated; startup applied Alembic `0034` (`playbook_actions.autonomy`, server default `recommended`); `alembic current` = `0034 (head)`; `/health/ready` 200 with database/redis/pipeline/pki/mtls healthy (ollama unhealthy as before), `/api/v1/health` 200; both approval endpoints respond `401` without auth (present).
- Frontend rebuilt from `feat/frontend` with `VITE_API_URL=/api/v1`; a first Docker build under Git Bash passed the build arg as `C:/Program Files/Git/api/v1` and the live check caught the broken session probe; rebuilt with `MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'`; served assets `assets/index--la7fHra.js` and `assets/index-ft04HzT5.css`, `/` 200.
- Kraken built from the current tree (build layers cached, no content change) and `aegis-w3-kraken` recreated; health 200; SSO popup from the Aegis wrapper reached `/kraken/` titled `Kraken`.
- Live headless Chromium at 1440x900 against the real rebuilt stack (existing w3 admin session): Dashboard, Playbooks (create form open showing `recommended`/`auto` hint), Alerts list + detail (real alert 468 with triage disposition and "No remediation actions recorded — outcome not verified" panel), Rules, Audit Log, Kraken wrapper and Kraken dashboard all rendered; `pageErrors=[]`, `consoleErrors=[]`; temporary screenshots reviewed during the check. The w3 DB has 0 playbooks and no pending remediation at check time, so the live screen check verified rendering and health only, not a new live approval transaction; the real gate transactions were exercised on the isolated stack above.

### Frontend GA UI closure — 2026-12-28 (branch `feat/frontend-ga-ui`)

Scope: UI, API client, browser tests and owned UI docs only; no Brain,
Kraken backend, API schema, DB, agent, Compose or workflow changes. Commits
`170a2d9`, `b58099f`, `7bd4f93` and the docs commit. Contract inputs:
Brain `3505501`, Kraken File Analysis `17223d6`, Kraken Deception `6baf205`
(backend/docs only; runtime probes blocked), Network/Sensors `7c77227`
(R6 FAIL remains, owner network).

What changed:
- `AgentsList.tsx` + `lib/detectionProfile.ts` + `services/api.ts`: show the
  server-reported `detection_profile` (default `standard`, dev only when
  authorized server-side); admin PUT/reset controls with reason, viewer
  read-only, 403/audit surfaced; client capability markers ignored; malformed
  payloads fail closed and optional fields sanitized.
- `AlertsTable.tsx`, `PlaybookManager.tsx`, `lib/alertQuality.ts`: explanation
  facts/inferences/unknowns and severity/confidence rationales from
  `evidence.explanation`; evidence `profile_adjustment` plus
  `original_severity`; separate `verified` vs `attested` badges/fields
  (`verified=false · attested=true · resolution_satisfied=true ·
  verification_basis=operator_attestation` for human attestation), never
  “verified on device”; pending approval/rejected/failed/queued/attested
  states; target-bound fresh evidence form; failed is terminal; resolve
  criterion uses real `resolution_satisfied=true`; long detail values now use
  `min-w-0` + `break-words` instead of breaking words mid-token.
- `services/kraken/app/static/js/analysis.js`: File Analysis `17223d6` report
  sections and escaped untrusted strings (see `docs/KRAKEN_UI_VERIFICATION_FE.md`).
- `frontend/playwright.config.ts`: `screenshot: only-on-failure` alongside
  `trace: retain-on-failure`.

Fresh verification on the cold disposable stack `fga2` (volumes removed,
migrations from zero, images `--no-cache`, Playwright 1.63.x / Chromium 153,
frontend `index-BhV3RHDO.js` matching local build): **86 passed, 1 skipped,
0 failed, retries 0**; static checks (`tsc -b`, lint 0 errors / 4 pre-existing
warnings, build, contrast 34/34, Kraken JS syntax) exit 0. Details and log
names are in `docs/FRONTEND_READINESS_MATRIX.md`. The single skip is the
existing SentinelX verdict test (no real verdict in the isolated stack).

Visual review (real stack, admin, 1440×900/1000, 0 page errors, screenshots
in `.tmp/fga2/soc-shots/`): Dashboard (CPU/RAM chart with 61 samples,
accessible table, stale warning), Alerts list and detail (explanation,
facts/inferences/unknowns, dev profile adjustment with original severity,
operator-attested, failed, pending-approval panels), Fleet (detection profile
badges), Playbooks, SentinelX/OSINT, Log Search, Firewall, DNS, Settings →
Telegram, Kraken cockpit, Kraken File Analysis report and Kraken events.
Observed: readable dark-theme typography, honest empty/unknown states, no
clipped action controls; long-value wrapping defect in the alert detail grid
was fixed and re-inspected. The screenshots are disposable local evidence and
are not committed.

Accessibility: `a11y-smoke.spec.ts` 2 passed (skip link, landmarks, accessible
names, 390×844 mobile drawer), 22 keyboard paths passed across kept screens,
focus ring measured as 2 px solid, contrast 34/34 PASS. **Screen-reader gate
BLOCKED**: NVDA/JAWS are not available and were not installed; no automated
scan substitutes for the manual pass. Manual checklist for the handoff:
1. NVDA or JAWS with Chromium: verify page title/landmarks/skip link, alert
   row `aria-expanded` and detail region announcement.
2. Alert detail: verify facts/inferences/unknowns and the separate
   “Operator-attested” vs “Technically verified” badge/fields are read fully.
3. Remediation forms: verify labels, target readout, outcome/select, error and
   status live regions announce save/verify/approve results.
4. Keyboard-only sweep at 390×844 and 1440×900 with the screen reader running;
   check focus is not stolen and dialogs/tables expose names and states.
5. Confirm no reliance on colour alone for severity/status badges.

Limits: `flow-filters.spec.ts` and keyboard deep paths use existing route
fixtures (not real-backend E2E claims); real firewall/DNS policy mutation was
not exercised (no authorized device/target); Telegram real delivery success
is unverified (no token/chat); Keycloak OIDC `sso.spec.ts` not run (no IdP);
live stack specs (`live-*.spec.ts`) not run against the read-only stack;
historical outage drill not rerun; Kraken Deception runtime probes and
CAPE/KVM remain blocked; Network R6 remains FAIL. **UI PASS is not
Brain/Kraken/Aegis GA.**



## Audit Triage/Alerts 2027-01-01 — lista compatta, dettaglio a 3 livelli, conferme

Problemi osservati nella UI precedente (audit Gemini + verifica live):

- badge sensore testuali (`UNKNOWN — NO MODE IN API`, `UNKNOWN (DEGRADED:...)`) invasivi e con note di contratto nella vista analista;
- riga lista senza host, utente, firma digitale, MITRE/prevalenza e conteggio coerente; contatori sidebar/header/sotto-header non spiegati;
- azioni bulk distruttive (`Resolve All`, `Clear/Delete all`) senza modale di conferma;
- dettaglio piatto con rationale duplicato, meta-testo API/governance mescolato ai dati evento, `FACTS/INFERENCES/UNKNOWNS` e JSON grezzo sempre aperti;
- testo statistico ambiguo (z-score robusto MAD vs mean/std), nessuna distinzione tra `N/A`, `Not collected`, `Not reported`;
- stringhe `contract pending`/`NO MODE IN API` visibili all'analista, valori lunghi senza copy/wrap.

Modifiche implementate:

- Lista compatta: severità, processo, descrizione pulita (marker legacy rimossi), host/utente con icona e tooltip, firma compatta, MITRE, prevalenza `×N` (tooltip: prevalence, not a deduplication count), sensore come icona compatta con `sr-only` + tooltip, tempo relativo.
- Contatori espliciti: `Showing X–Y of N matching alerts` da `/telemetry/alerts/page` e `Queue totals (all filters)` con spiegazione badge sidebar/pagina; fallback `/telemetry/alerts` con `X-Total-Count`; se assenti il pager dice `server does not report a total`.
- Conferme Radix Dialog per Resolve All (numero esatto unresolved), Delete all (digitare `DELETE`), Apply workflow (eligible/scope + preview), containment (alert id, approvazione).
- Dettaglio a 3 livelli: Summary Header sempre visibile (severità, confidenza, regola, host, agent ID, utente, processo/path/PID/parent, firma, MITRE, timestamp, triage, disposition, recommendation, remediation outcome, profilo detection; copy su rule/agent/path/command/hash); tab `Investigation` default (anomalia statistica con z-score robusto, median/MAD/scale/source, mean/std di riferimento, persistence/threshold/contributors/inferences; lineage parent→child; command line; correlation; collection quality; disposition; remediation; resolution diagnosis; evidence observations; rule inference); tab `Technical / raw evidence` (rationale, facts/inferences/unknowns, metadati tecnici, raw JSON + copy).
- Stati puliti: `N/A`, `Not applicable for statistical anomaly`, `Not collected by sensor`, `Not reported`; rimossi `contract pending` e note di contratto dalla vista analista; tooltip CSS con named group, nessun overflow.
- Test aggiornati: `alert-case-remediation.spec.ts` (tab Technical), `stale-pagination.spec.ts` (nuove diciture), `keyboard.spec.ts` (mock `/telemetry/alerts/page`).

Verifiche: `npx tsc -b` exit 0; `npm run lint` 0 errori (7 warning preesistenti); `npm run build` exit 0; `node scripts/check-contrast.mjs` exit 0; `tests/integration/test_ui_mount.py` 5 passed; `node --check` JS Kraken exit 0; `npx playwright test --list` 90 test in 29 file exit 0. Verifica live Playwright su `http://127.0.0.1:13000` (sessione JWT admin locale, read-only) desktop 1440x900 e mobile 390x844 su `freebuff.exe` #1360: overflow 0, errori console/page 0, nessun `contract pending`/`[object Object]`/`undefined`; modali Resolve All/Delete all (guardia `DELETE`) e tooltip z-score verificati senza confermare azioni distruttive. Limiti: suite Playwright completa non eseguita (credenziali `E2E_EMAIL`/`E2E_PASSWORD` assenti); Brain live vecchio senza `/alerts/page` (422) e `resolve-workflow` (405), il workflow mostra l'errore nel banner; l'integrazione della corsia Brain detection resta esterna a questo branch.


### Verifica live isolata su porta 13100 — 2027-01-01

Lo stack live `13000` non è stato modificato: la verifica ha usato uno stack separato (`aegis-uxv`, frontend `13100`, Brain del branch `18100`, Postgres `15644` clonato dai dati live, Redis `16579`) per esercitare anche `/telemetry/alerts/page` e `POST /telemetry/alerts/resolve-workflow`, assenti nel Brain vecchio dietro `13000`.

Problemi reali trovati e corretti durante la verifica:

- collisione di nome accessibile tra il filtro `Unresolved` e il pulsante bulk `Resolve all unresolved alerts` (strict mode E2E): il pulsante bulk ora si chiama `Resolve all open alerts`;
- il Brain rifiuta il resolve di un alert con rischio attivo con `409` e chiede `confirm_risk=true` più una motivazione, ma la UI non permetteva di fornirli: aggiunta la modale di conferma con motivo obbligatorio (minimo 3 caratteri), invio di `confirm_risk=true` e `reason`, feedback in audit; nessun banner d'errore generico fuorviante quando la modale è aperta;
- snapshot E2E del threat report preso prima del loop di auto-arricchimento: il test ora attende il report reale prima di aprire il dettaglio.

Evidenze live (script Playwright di audit con login reale su dati clonati; nessuna azione distruttiva confermata dallo script, solo il PATCH 409 atteso per il rischio attivo):

- `GET /telemetry/alerts/page` 200; contatore `Showing 1–50 of 985 matching alerts · Unresolved · All severities`, 50 elementi; `Queue totals (all filters)` 985 aperti / 74 critici; filtro `Resolved` 200 con totale 403; ricerca server-side `powershell` 200 con totale 92; pagina 2 (`skip=50`) `Showing 51–100 of 985 matching alerts`;
- alert #1360 `freebuff.exe`: 19/19 campi Summary Header, pannello anomalia, tab `Investigation`/`Technical / raw evidence`, JSON grezzo presente, tooltip z-score visibile e 0 overflow dopo hover;
- workflow reale: `POST /alerts/resolve-workflow` 200 `dry_run=true`, scope `safe`, `evaluated=200`, `eligible=82`, `resolved=0`, testo `Preview only: no state changed.`; modale `Apply workflow` aperta e annullata;
- modali: Resolve All con conteggio open; Delete all con conferma bloccata finché non si digita esattamente `DELETE`; rischio attivo su #1360: primo PATCH 409, modale con motivo obbligatorio, annullata senza cambiare stato;
- desktop 1440×900 e mobile 390×844: 0 overflow orizzontale, 0 errori console/pagina (1 log 409 atteso per la prova di rischio attivo), nessun `contract pending`/`[object Object]`/`undefined`.

Test E2E eseguiti sullo stack isolato: 13 spec (Alert, Brain contract/approval, detection profile, keyboard, missing data honesty, smoke, a11y, pages, session, ui-states) → 61 passati, 4 saltati, 0 falliti; il test `roles: admin-required` ha richiesto un rilancio dopo il rate limit `enroll` (10/minuto) e è passato. Non eseguita la suite completa dei 90 test (inclusi spec Kraken/servizi esterni non presenti nello stack isolato).

## Integrazione 5.0 — verifica 2027-01-02

- **Nuove superfici**: pagina SOC Workbench (tab Correlation con regole/matches, dry-run/run e toggle; Scheduled Hunts con run manuale e run-due; Detection Proposals con transizioni lifecycle e backtest obbligatorio, nessuna attivazione `CustomRule`); pannello ingest health/SLO/history in Log Sources; dettaglio e badge dedup alert (`seen_count`, `dedup_key`) distinti dalla prevalenza di flotta.
- **Fix UI**: chiave React delle righe flussi resa univoca con `flow.id`/agent/flow/timestamp/indice (nessun DOM residuo dopo i filtri); navigazione/shortcut `g i` per Workbench; brand `AegisMark` e template Kraken con token semantici, wording retired-lab sostituito con in-process simulation.
- **E2E reale**: suite Playwright completa `69 passed, 9 skipped, 0 failed` (1.7m), inclusi `soc-workbench` (3), `flow-filters` (2), `keyboard`/`brain-contracts`/`brain-approval-gate` mirati (16 passed, 1 skipped). I 9 skip sono condizioni/env esistenti (`E2E_KRAKEN_DOWN`, `E2E_LIVE_POLICY`, `E2E_LIVE_SENTINELX`, `E2E_SSO`, standalone navigation con `E2E_KRAKEN=1`, SentinelX verdict vuoto), senza mock prodotto né `waitForTimeout` di sincronizzazione.
- **Limiti**: nessuna revisione visiva manuale né screen reader reale in questa passata; stack standalone Aegis/Kraken non eseguiti; packaging locale non eseguito (toolchain non completa nel PATH host). I gate GA esterni restano aperti.
