# Aegis console (frontend)

The React 19 + TypeScript operator console for Aegis. It is built with Vite,
Tailwind CSS v4 and Radix UI primitives; Playwright is used for browser tests.
It talks to the Brain API and never holds provider API keys or database
credentials in the browser.

## What the console covers

| Section | Pages |
|---|---|
| Monitor | Dashboard, Alerts, Endpoints, Incidents |
| Investigate | Discovery, SentinelX, Aegis Total, AI Chat, Honeytokens, Kraken |
| SIEM | Log Search, Timeline, ATT&CK Coverage, Suppressions, OCSF Export, Kraken, Log Sources, YARA & FIM |
| Manage | Deploy, Playbooks, Rules, Firewall, DNS, Packet Capture |
| Logs / System | Audit Log, Syslog, Settings, Users & Roles (admin only) |

The Kraken page is a **read-only** correlation view. It opens the separate
Kraken UI through a short-lived SSO assertion; Kraken keeps its own login and
operational pages. AI Chat reads Brain data and Kraken events already ingested
into Brain; see [docs/AI.md](../docs/AI.md).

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

Live walkthrough video, light-theme and mobile screenshots (includes the Kraken
native lab start/stop; run from `frontend/`):

```bash
E2E_BASE_URL=http://localhost:13000 E2E_EMAIL=... E2E_PASSWORD=... \
  node scripts/capture-demo-walkthrough.mjs
```

## Source layout

| Path | Contents |
|---|---|
| `src/components/pages/` | Page components (Dashboard, Alerts, AI Chat, Kraken wrapper, Firewall, DNS, Packet Capture, Aegis Total, etc.) |
| `src/components/layout/` | Sidebar, shell and shared layout |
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
