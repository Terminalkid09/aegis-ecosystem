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
