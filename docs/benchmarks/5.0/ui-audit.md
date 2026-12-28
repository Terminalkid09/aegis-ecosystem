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
