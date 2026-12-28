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

## Walkthrough video, GIF, light theme and mobile (2026-12-22, live w3)

Captured against the running `aegis-w3` stack with headless Chromium and real
login/SSO; no route mocks and no synthetic numbers. Data includes the live lab
verification session (alerts, SentinelX draft proposals, UEBA alerts and
enrolled agents).

| File | Screen / state |
|---|---|
| `aegis-5.0-demo.gif` | Inline GIF preview of the walkthrough: 19.3 s, 720x450, 5 fps, 64 colours (6.3 MB) |
| `aegis-5.0-demo.webm` | Live walkthrough source, 1440x900 (19.3 s, 2.2 MB): login, dashboard, SentinelX, ATT&CK Coverage, Firewall, DNS, Kraken wrapper, Kraken dashboard, native multi-host lab `redteam-range` start/stop, back to dashboard |
| `19-kraken-native-lab.png` | Kraken dashboard: Native Multi-Host Lab active with `redteam-range` (2 hosts, 4 loopback listeners); stopped after the screenshot |
| `20-light-dashboard.png` | Light theme dashboard with live pipeline health strip (`database:healthy`, `redis:healthy`, `pipeline:healthy`, `pki:healthy`, `mtls:healthy`) |
| `20b-light-sentinelx.png` | Light theme SentinelX page with automatic verdicts and draft proposals |
| `21-mobile-dashboard.png` | Mobile 390x844 dashboard with the new top bar and two-column cards |
| `21b-mobile-nav.png` | Mobile off-canvas navigation drawer open |
| `21c-mobile-sentinelx.png` | Mobile SentinelX page after selecting it from the drawer (drawer closed) |

Inline preview:

![Aegis 5.0 live walkthrough](aegis-5.0-demo.gif)

| Light theme | Mobile 390x844 | Kraken native lab |
|---|---|---|
| ![Light theme dashboard](20-light-dashboard.png) | ![Mobile dashboard](21-mobile-dashboard.png) | ![Kraken native multi-host lab](19-kraken-native-lab.png) |

Recapture from `frontend/` without printing secrets:

```bash
E2E_BASE_URL=http://localhost:13000 E2E_EMAIL=... E2E_PASSWORD=... \
  node scripts/capture-demo-walkthrough.mjs
```

The capture script follows the Kraken SSO popup in the same recorded page, so
the WebM includes the native lab start/stop, and saves
`19-kraken-native-lab.png`. Output: `light_theme=ok`,
`mobile={"scrollWidth":390,"innerWidth":390,"sidebarRight":0,"sentinelHeading":true}`,
`page_errors=0`. The GIF was built from the WebM with Chromium frame capture
and Pillow (Playwright's bundled ffmpeg has no VP8 decoder or GIF muxer); no
new dependency was added. Raw check: `docs/benchmarks/5.0/raw/ui-contrast.txt`,
`docs/benchmarks/5.0/raw/ui-gif-demo.txt`, `docs/benchmarks/5.0/ui-audit.md`.
