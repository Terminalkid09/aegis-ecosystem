# Demo screenshots

Captured on 2026-12-20 from the rebuilt current-branch stack
(`aegis-helm-brain:5.0.0-local` + `aegis-helm-frontend:5.0.0-local`) with
headless Chromium 1440x1000. The stack was a fresh PostgreSQL/Redis instance
separate from `aegis-w3`. The screenshots contain no passwords or setup tokens.

| File | Screen / state |
|---|---|
| `01-setup-token.png` | First-run setup form (one-time token, no default password) |
| `10-login.png` | Normal login form with "Mantieni l'accesso su questo dispositivo (30 giorni)" |
| `02-dashboard.png` | Security Dashboard after setup/login |
| `03-honeytokens.png` | Honeytokens page, empty endpoint state before agent enrollment |
| `03b-honeytokens-generated.png` | Honeytokens defense profile generated (5 decoys) for an enrolled test endpoint |
| `04-capture-sessions.png` | Packet Capture page before an endpoint is enrolled |
| `04b-capture-requested.png` | Packet Capture request created through the UI and listed |
| `05-ocsf-export.png` | OCSF Export page with schema mapping and preview controls |
| `06-kraken-standalone.png` | Kraken wrapper in Aegis-only mode (explicit not-enabled callout) |
| `07-firewall-dns.png` | Firewall & DNS policy page with rule form, rules and flows |
| `08-settings-account.png` | Settings: Account & Password section |
| `09-settings-password-changed.png` | Password changed via the UI; other sessions/trusted devices revoked |
| `11-login-remembered.png` | Logged in with the remember-me checkbox enabled |
| `12-remember-restored.png` | Session restored silently after deleting the JWT cookie and keeping the 30-day remember cookie |

## Kraken screenshots (live stack)

Captured on 2026-12-21 from the running `aegis-w3` Kraken service through the
Caddy origin (`https://aegis.local:18443/kraken/`) with headless Chromium at
1440x1000. The browser session used the direct Kraken login; no settings or
rules were changed. The running stack embeds an older Kraken build than the
working tree (its login page does not yet show the first-run setup box), and
the data is lab/red-team fixture data: source addresses appear as
`::ffff:127.0.0.1` because of Docker Desktop, and report titles include
`<script>alert(1)</script>` test strings shown escaped. No credentials appear.

| File | Screen / state |
|---|---|
| `13-kraken-login.png` | Kraken standalone login page |
| `14-kraken-dashboard.png` | Dashboard: activation state, attack totals, timeline and sensor distribution |
| `15-kraken-events.png` | Attack Events table with sensor filter and JSON detail links |
| `16-kraken-operations.png` | Operations: campaigns, sensors, lab runs, analysis jobs and samples tabs |
| `17-kraken-plugins.png` | Plugin Manager with Slack Notifier and Threat Enricher |
| `18-kraken-reports.png` | Professional Reports list and HTML/PDF actions |

Recapture against a running stack with
`frontend/scripts/capture-kraken-screenshots.mjs`; the exact environment
variables are documented in [frontend/README.md](../../../frontend/README.md).

Raw check output: `docs/benchmarks/5.0/raw/ui-live-check.txt`.

Limits: desktop 1440x1000 only; no mobile/tablet capture; the empty state
screenshots with no agents are intentional. The test used a dummy enrolled
endpoint and did not upload a real pcap or execute decoy files on an endpoint.
The full walkthrough video/GIF, light theme and mobile assets were added on
2026-12-22 (below); the earlier screenshots remain desktop 1440x1000.

## Walkthrough video, filters, light theme and mobile (2027-01-01, live w3)

Captured against the running `aegis-w3` stack with rebuilt worktree frontend and
Kraken images, real SSO and live data; no route mocks and no synthetic numbers.
Recaptured on 2027-01-01 after merging the Kraken analysis/deception backend
commits and applying the Aegis/Kraken UX polish (live session check countdown,
context badges, chart empty states, accessible labels, consistent accents);
the files below replace the earlier set.
The retired native multi-host lab is not shown and its old screenshot was
removed. The local browser session used a short-lived admin JWT cookie
(`E2E_TOKEN_FILE`) instead of storing credentials.

| File | Screen / state |
|---|---|
| `aegis-5.0-demo.gif` | Inline preview of the new walkthrough: 31.4 s, 640x400, 4 fps, 48 colours, 126 frames (~5.1 MB) |
| `aegis-5.0-demo.webm` | Live walkthrough source, 1440x900, 31.4 s: dashboard, SentinelX, ATT&CK Coverage, Firewall, DNS, Log Search filters, Packet Capture/Syslog/Log Sources filters, Kraken dashboard/events/analysis through SSO, back to dashboard |
| `19-kraken-dashboard.png` | Kraken dashboard after real Aegis SSO |
| `19b-kraken-events.png` | Attack Events with page size 100 and total/range from `X-Total-Count` |
| `19c-kraken-analysis.png` | File Analysis jobs with status/search filter row and separate `dynamic_analysis`/`high_interaction` profile wording |
| `20-light-dashboard.png` | Light theme dashboard with live pipeline health strip (`database:healthy`, `redis:healthy`, `pipeline:healthy`, `pki:healthy`, `mtls:healthy`) |
| `20b-light-sentinelx.png` | Light theme SentinelX page with automatic verdicts and draft proposals |
| `20c-light-log-search.png` | Light theme Log Search with filters |
| `21-mobile-dashboard.png` | Mobile 390x844 dashboard with the new top bar and two-column cards |
| `21b-mobile-nav.png` | Mobile off-canvas navigation drawer open |
| `21c-mobile-sentinelx.png` | Mobile SentinelX page after selecting it from the drawer (drawer closed) |
| `22-log-search-filters.png` | Log Search with all 24 server-side filterable fields, 30-day window, ordering and page size |
| `23-packet-capture-filters.png` | Packet Capture with interface select, duration/bytes/packets presets, endpoint/source select and session filters (no capture requested) |
| `24-syslog-filters.png` | Syslog Events filtered by severity with hostname filter and page size |
| `25-log-sources-filters.png` | Log Sources filtered by type with ingestion-state and text filters |

Inline preview:

![Aegis 5.0 live walkthrough](aegis-5.0-demo.gif)

| Light theme | Mobile 390x844 | Kraken events |
|---|---|---|
| ![Light theme dashboard](20-light-dashboard.png) | ![Mobile dashboard](21-mobile-dashboard.png) | ![Kraken events with totals](19b-kraken-events.png) |

| Log Search filters | Packet Capture filters | Syslog filters |
|---|---|---|
| ![Log Search filters](22-log-search-filters.png) | ![Packet Capture filters](23-packet-capture-filters.png) | ![Syslog filters](24-syslog-filters.png) |

Recapture from `frontend/` without printing secrets:

```bash
E2E_BASE_URL=http://localhost:13000 E2E_EMAIL=... E2E_PASSWORD=...   node scripts/capture-demo-walkthrough.mjs
```

For a local session, set `E2E_TOKEN_FILE` to a file containing a short-lived
JWT cookie value instead of credentials. The script records the two-level Aegis
navigation, selects real filters with no mutation, follows the Kraken SSO
popup, and saves the files above. Output: `light_theme=ok`,
`mobile={"scrollWidth":390,"innerWidth":390,"sidebarRight":0,"sentinelHeading":true}`,
`page_errors=0`. The GIF was built from the WebM with Chromium frame capture
and Pillow (Playwright's bundled ffmpeg has no VP8 decoder or GIF muxer); no
new dependency was added. Raw check: `docs/benchmarks/5.0/raw/ui-contrast.txt`,
`docs/benchmarks/5.0/ui-audit.md`, `docs/KRAKEN_UI_VERIFICATION_FE.md`.

## Historical live screenshots (2026-12-20/21)

The original `01`–`18` screenshots above were captured on the 2026-12-20/21
stack and remain as historical UI references; the current operator flow is
covered by the 2027-01-01 set in this section. The old native-lab screenshot
`19-kraken-native-lab.png` was removed when the lab was retired.
