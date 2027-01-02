# Aegis console (frontend)

The React 19 + TypeScript operator console for Aegis. It is built with Vite,
Tailwind CSS v4 and Radix UI primitives; Playwright is used for browser tests.
It talks to the Brain API and never holds provider API keys or database
credentials in the browser.

## What the console covers

The shell is organized in five areas; each area shows its pages as tabs in a
single context bar under the top bar:

| Area | Tabs |
|---|---|
| Dashboard | Dashboard |
| Triage | Alerts, Incidents, Kraken, Honeytokens |
| Investigate | SentinelX, Log Search, Timeline, Time Machine, AI Chat, Discovery, ATT&CK Coverage |
| Fleet & policies | Endpoints, Deploy, Playbooks, Rules, Suppressions, Firewall, DNS, Packet Capture, YARA & FIM |
| System | Log Sources, Syslog, Audit Log, OCSF Export, Settings, Users & Roles (admin only) |

The visual system is **Graphite & ice** (`src/lib/design-tokens.json`, version 3),
shared with Kraken: dark-first, flat surfaces, one ice accent, curated light
palette. `Cmd/Ctrl+K` opens the command palette; `?` shows the SOC keyboard map.
Every navigation and console shortcut can be remapped under **Settings → Keyboard
Shortcuts**; conflicts are rejected, and changes are stored in the browser.
**Settings** opens a section rail with the panel on the right that changes in
place, without page scroll. **Users & Roles**, **Firewall**, **DNS**, **Packet
Capture** and the **Time Machine** replay (with the AI Chat time-context chip)
are regular tabs in those areas.

The Kraken page is a **read-only** correlation view. It opens the separate
Kraken UI through a short-lived SSO assertion; Kraken keeps its own login and
operational pages. File analysis moved out of the Aegis console: Kraken's
**File Analysis** page selects the scan engines (Kraken static required, Aegis
deep static optional, CAPEv2/HTTP sandbox optional when configured) and shows
the structured report. Brain still serves `/api/v1/total` for the internal
Aegis deep-static engine; it is not a separate Aegis UI page. AI Chat reads Brain
data and Kraken events already ingested into Brain; see
[docs/AI.md](../docs/AI.md).

## API, origins and session

`VITE_API_URL` sets the API base (default `http://localhost:8000/api/v1`).
The browser uses the HttpOnly session cookie (`withCredentials: true`); login,
first-run setup and OIDC are handled by Brain. The API enforces CSRF by
`ALLOWED_ORIGINS` and treats `localhost`, `127.0.0.1` and `[::1]` as equivalent
only for the same scheme and port. For the development stack, use the origin
listed in `ALLOWED_ORIGINS` (for example `http://localhost:13000`).

The frontend nginx proxies `/kraken/` to the Kraken service alias on the same
origin as the console, and Brain returns `sso_url` on the allowed calling
origin (for example `http://localhost:13000/kraken/sso`). This avoids a browser
warning when the console is opened on the local HTTP port and the configured
`PUBLIC_BASE_URL` uses Caddy's internal CA (`https://aegis.local:18443`).

If the console is opened directly on the Caddy origin, or an older Brain build
still returns an absolute `PUBLIC_BASE_URL` link, the SSO URL uses that Caddy
origin. For a lab, map the host from `custom_hosts.txt` and trust the Caddy
internal CA on the workstation; do not bypass the warning in production. See
[services/kraken/README.md](../services/kraken/README.md) and the
[`aegisctl` troubleshooting section](../docs/AEGISCTL_CLI.md).

## Development

Requirements: Node.js compatible with the lockfile and npm (CI uses the
repository's Node setup). From `frontend/`:

```bash
npm ci
npm run dev       # Vite dev server; add its origin to ALLOWED_ORIGINS
npm run build     # tsc -b && vite build
npm run lint      # oxlint
```

Playwright browser tests run against a live stack, with admin credentials from
the environment and without starting a second web server:

```bash
E2E_NO_SERVER=1 E2E_BASE_URL=http://localhost:3000 \
E2E_EMAIL=... E2E_PASSWORD=... npx playwright test
```

The SOC clarity/state suite is `alert-case-remediation.spec.ts`, `ui-states.spec.ts`,
`visual-data.spec.ts`, `fleet-health.spec.ts`, `telegram-settings.spec.ts`,
`a11y-smoke.spec.ts` and `suite-navigation.spec.ts`; run it only against an
isolated stack with real Brain data and credentials, never the shared stack.
For a real outage/recovery drill, `scripts/e2e-outage-check.mjs` stops and
restarts only the explicitly named isolated Brain container.
Page deep links use `#dashboard`, `#alerts`, `#agents`, `#timeline` and so on;
Back/Forward and reload preserve the current Aegis page. Missing API fields
(analyst disposition, correlation/dedup links, verified remediation outcome,
per-alert sensor mode) are shown as `unknown`/`contract pending`; the UI never
invents those values.

The opt-in Kraken vertical is `E2E_KRAKEN=1 npx playwright test e2e/kraken.spec.ts`
(use `E2E_BASE_URL=https://aegis.local` and the TLS/hosts options documented in
the spec). To recapture the operator screenshots in `docs/assets/demo/` against
a running stack:

```bash
cd ..
KRAKEN_URL=https://aegis.local:18443/kraken KRAKEN_IGNORE_HTTPS=1 \
KRAKEN_HOST_RESOLVER='MAP aegis.local 127.0.0.1' \
KRAKEN_USER=... KRAKEN_PASSWORD=... \
node frontend/scripts/capture-kraken-screenshots.mjs
```

Live walkthrough video, filter screenshots, light-theme and mobile screenshots
(run from `frontend/`; the retired native lab is not used; `E2E_TOKEN_FILE`
can point to a local JWT cookie instead of credentials):

```bash
E2E_BASE_URL=http://localhost:13000 E2E_EMAIL=... E2E_PASSWORD=... \
  node scripts/capture-demo-walkthrough.mjs
```

## Source layout

| Path | Contents |
|---|---|
| `src/components/pages/` | Page components (Dashboard, Alerts, AI Chat, Kraken wrapper, Firewall, DNS, Packet Capture, Time Machine, Settings, etc.) |
| `src/components/layout/` | Sidebar, top bar, context bar, command palette, shortcuts dialog and shared layout |
| `src/services/api.ts` | Typed Brain API client and auth/session handling |
| `src/store/` | Zustand application state |
| `src/lib/` | Shared utilities and versioned `design-tokens.json` used by Kraken too |
| `e2e/` | Playwright specs (smoke, pages, session, SSO, Kraken vertical, users) |
| `scripts/` | Repository-local UI helpers, including screenshot capture and contrast checks |

## Documentation

- [Architecture](../docs/ARCHITECTURE.md) and [diagrams](../docs/diagrams/README.md)
- [AI Chat](../docs/AI.md), [operations](../docs/OPERATIONS.md), [network policy evidence](../docs/benchmarks/5.0/network-policy.md)
- [Demo screenshots index](../docs/assets/demo/README.md)
- [Root README](../README.md) for the full quick start

## License

The console is part of the Aegis ecosystem, licensed under **AGPL-3.0-only**
(see [LICENSE](../LICENSE) and [NOTICE](../NOTICE)).
