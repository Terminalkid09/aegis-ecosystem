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

Raw check output: `docs/benchmarks/5.0/raw/ui-live-check.txt`.

Limits: desktop 1440x1000 only; no mobile/tablet capture; the empty state
screenshots with no agents are intentional. The test used a dummy enrolled
endpoint and did not upload a real pcap or execute decoy files on an endpoint.
The full demo video/GIF and the rest of the Wave 8/9 demo assets remain open.
