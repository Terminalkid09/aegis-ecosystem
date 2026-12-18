# Security review 5.0 — Kraken

Status: **complete for the 5.0.0 Wave 3 gate (2026-12-18, branch
`5.0/w3-closure`) and delta-reviewed for Wave 4 (branch `5.0/w4-efficiency`)**.
Reviewed against `dev` at `b04d798` plus the Wave 3/4 changes in PR #50. No
frozen contract was changed.

## 1. Scope

In scope: `services/kraken/app/`, `honeypot/`, `broker/` Python source,
templates (11 files), non-vendor JS (8 files), Dockerfiles (5 files, including
`Dockerfile.sandbox` and `rdp/Dockerfile`), and Kraken compose/profile
configuration. The adversary is assumed to already talk to the decoy: every
protocol engine (`asyncssh`, `pyftpdlib`, `impacket`, `xrdp`, sandbox-backed
shells) is an attack surface, and a compromised decoy is a foothold on the
same host as the SOC.

Out of scope: attacking systems not owned by the operator; real malware
handling; redesigning the honeypot architecture; Aegis Brain surface
(`docs/SECURITY_REVIEW_5.0.md`).

## 2. Method and rubric

Same severity rubric as the Aegis review. Targeted reads of every checklist
area, searches for HTML sinks (`innerHTML`, `|safe`), command execution,
upload paths and compose exposure, plus the Kraken unit/integration suites.

## 3. Checklist and dispositions

| Area | Disposition |
|---|---|
| Escape from decoy to host: path traversal in decoy filesystem, command injection in fallback shell, deserialisation, shell reaching mounted volumes or Docker socket (`asyncssh`, `pyftpdlib`, `impacket`, `xrdp`, sandbox shells) | **No new Critical/High finding in the reviewed surface.** Fallback shell commands are fixed literals; sandbox shell work runs through the broker with an allowed-prefix check; no `pickle.loads`/`yaml.load`/shell command construction from request input was found. Residual risk: protocol CVE response is dependency-driven (`pip-audit` runs in CI). |
| Sandbox boundary: broker reachability from decoy, what a decoy process can do to it, decoy reachability to internal network or Brain | **No new finding.** Broker and decoy share only the internal network; the broker's Docker socket is isolated from Brain; the sandbox container is `network_mode: none` in compose. |
| Default exposure: base compose keeps listeners internal, overlay publishes explicitly; no default publicly reachable decoy; no profile accidentally publishes a management port | **SK-01 fixed.** The standalone dev compose published all six decoy ports on `0.0.0.0`. They now bind loopback by default through `KRAKEN_SENSOR_PUBLISH_IP=127.0.0.1`; public lab exposure is explicit. The packaged compose already kept sensors internal. |
| Captured credentials: NetNTLMv2 hashes, SSH passwords, FTP uploads — storage, location, retention, read access, unauthenticated export | **No finding.** Captured credentials are pseudonymised with keyed HMAC; event export requires an authenticated user (admin/analyst as designed) and is rate-limited; no unauthenticated export route was found. |
| Uploads: file drops/uploads size limits, storage location, content-type trust, never executed/rendered | **No finding.** Uploads are bounded by `FILE_ANALYSIS_MAX_BYTES`, stored under generated job ids through the object-store abstraction, and static analysis never executes or renders the sample. ZIP entries are path-normalised and bounded. |
| Kraken auth/API: token handling, object-level authorization, stored XSS through captured user-agent/path in UI | **SK-02 fixed; SK-03 fixed.** Report HTML rendered attacker-influenced fields without escaping. All dynamic fields are now HTML-escaped and branding colours are restricted to hex; report HTML now loads only same-origin `report.css`/`js/report.js` (no external CDN, no inline scripts or event handlers), compatible with Caddy CSP and offline use; events/operations JS already escaped display fields. Auth uses HttpOnly/SameSite cookies, allowlisted JWT algorithms, single-use refresh/SSO JTIs and Redis fail-closed checks. |
| Retention versus evidence: deletion not triggerable by unauthenticated caller; assertions do not depend on deleted data | **No finding.** Delete/retention routes require admin or an authenticated internal caller; deletion verifies object removal. |
| Supply chain: pinned protocol libraries and documented CVE response for `impacket`/`asyncssh` | **No finding.** Dependencies are pinned in requirements; CI runs `pip-audit`; base images are digest-pinned in the packaged compose. |

## 4. Findings

| ID | Severity | Location | Exploitation path / preconditions | Fix | Verification |
|---|---|---|---|---|---|
| **SK-02** | High | `services/kraken/app/services/report_pro.py:254-468` | Stored XSS: a report title, branding fields, findings and captured event fields were concatenated into report HTML without escaping. An admin-created report with an attacker-influenced event/city or title could execute script in a viewer's browser; standalone nginx had no CSP. Precondition: authenticated admin generates a report, another authenticated user opens it. | All dynamic values now go through `html.escape`; branding colours are validated against `^#[0-9A-Fa-f]{3,8}$`; safe defaults apply. Regression test covers script/img/svg/iframe payloads. | `test_report_pro_escaping.py` passes in the Kraken test container (2 passed). Live stack report with `<script>`/`<img onerror>` in title, country and city: raw payloads absent, escaped markers present, Chromium `dialogs=0 inlineHandlers=0`, unauthenticated report GET 401 (`raw/w3-live-redteam-2026-12-18.txt`). |
| **SK-01** | Medium | `services/kraken/docker-compose.yml:158-164` | Default dev compose published SSH/HTTP/FTP/Telnet/SMB/RDP decoys on every host interface. Precondition: operator runs standalone compose on an untrusted network. | Decoy ports now bind `${KRAKEN_SENSOR_PUBLISH_IP:-127.0.0.1}` loopback by default; `.env.example` documents explicit lab opt-in. Regression test checks all six mappings. | `test_compose_exposure.py` passes (1 passed). Live stack ports bind `127.0.0.1` only. |
| **SK-03** | Low | `services/kraken/app/services/report_pro.py:426-438` | Report HTML loaded Tailwind from `cdn.tailwindcss.com` and relied on inline `<script>`/`onclick`, so viewers contacted a third-party CDN and Caddy CSP blocked the script/handler (broken styling/print and supply-chain exposure). Precondition: authenticated user opens a generated report. | Replaced the external CDN and inline JS with vendored same-origin `app/static/report.css` and `app/static/js/report.js`; print button uses an added event listener, no inline handlers. Regression test forbids external URLs and inline scripts/handlers. | `test_report_pro_escaping.py` 2 passed; live static assets HTTP 200 via Caddy and direct; Chromium `bodyBg=rgb(249,250,251) cardRadius=12px grid=grid printButton=true external=0 failed=0 pageErrors=0` (`raw/w3-live-report-browser-2026-12-18.txt`). |

No Critical finding remains open. SK-02 is High and fixed with a regression
test; SK-03 is Low and fixed with a live Chromium check.

## 5. Safe to expose publicly: **no by default; explicit lab profile only**

Do not expose the standalone Kraken stack or its decoy ports to the public
internet without an explicit, isolated lab network and operator review. The
default dev compose now binds decoy ports to loopback; the UI/TLS surface still
needs real certificates and network ACLs. Public exposure is an explicit lab
decision (`KRAKEN_SENSOR_PUBLISH_IP=0.0.0.0` in an isolated network), never a
silent default.

## 6. Executive summary

The review found and fixed a High stored-XSS flaw in Kraken report HTML, a
Medium default-exposure flaw in the standalone dev compose, and a Low
self-contained-report/CSP flaw (external CDN and inline scripts removed). With
those fixes, the reviewed Kraken surface has no open Critical or High finding.
Remaining risk is the inherent risk of running a decoy: keep decoys on an
isolated network, never publish them by default, and keep protocol libraries
patched.

## 7. Wave 4 delta — activation controller (2026-12-18)

Wave 4 adds `services/kraken/activation/main.py` (`aegis-kraken-control`), a
sixth Kraken Dockerfile (`Dockerfile.control`), the Kraken API endpoints
`GET/POST /api/v1/activation`, the `activation.js` dashboard panel, and
Compose/packaging wiring that starts Kraken core + controller while optional
sensors/RDP/broker containers stay stopped until activated.

| ID | Severity | Surface | Risk and precondition | Fix / controls | Verification |
|---|---|---|---|---|---|
| **SK-04** | Info (accepted residual) | `services/kraken/activation/main.py`, `docker-compose.yml`, `packaging/server/kraken/docker-compose.yml` | The controller mounts `/var/run/docker.sock` as a second socket holder (the broker already has it) and is reachable by other containers on `kraken_internal`; compromise of the controller or shared `KRAKEN_INTERNAL_API_KEY` is Docker-socket-equivalent on the host. Precondition: attacker already has code execution in a Kraken/controller container or the internal key. | Internal network only (`kraken_internal`, no `default`), non-root, `cap_drop: ALL`, `no-new-privileges`, caps 128m/0.15 CPU/64 PIDs; `X-Internal-API-Key` HMAC compare on `/status` and `/activate`; fixed allowlist of the three container names (no arbitrary image/container API); activation lock prevents overlapping transitions; Kraken API requires an authenticated user for GET and admin for POST; missing containers return 409. Residual socket risk is documented in `docs/THREAT_MODEL.md`. | Unit tests: 8 activation tests (401 wrong/missing key, RBAC through live API, modes, missing container 409, invalid mode 422). Live: direct controller no/wrong key → 401/401; Kraken unauth GET/POST → 401/401; viewer GET 200/POST 403; admin off/sensors/lab transitions verified with real containers; `raw/w4-consumption-live.txt` and `raw/w4-ui-live.txt`. |

No new Critical or High finding was introduced in Wave 4. The controller does
not widen the public network surface: it is not published on any host port,
and optional decoy/worker containers remain off by default.

## 8. Executive summary after Wave 4

The Wave 3 findings remain fixed (SK-01, SK-02, SK-03). The Wave 4 controller
adds one accepted Info residual (SK-04: Docker socket inside the private
Kraken network) with a fixed allowlist and internal-only exposure. No open
Critical or High finding remains in the reviewed scope.
