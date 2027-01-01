# Wave 7 — Kraken native multi-host lab (schema v2, runtime, API, UI)

> **Storico / superato 2026-12-30.** Il backend e la UI native Lab sono stati
> rimossi (K4b fuori GA). Le misure e i test di questo file descrivono codice
> non più presente e non vanno citati come capacità corrente. Per il runtime
> Deception high-interaction VM vedere `docs/KRAKEN_VM_RUNTIME.md`.

Date: 2026-12-22
Branch: `5.0/integration-w3-w4` (local, no push/merge/tag)
ADR: `docs/adr/0001-kraken-lab-backend.md`
Scope of this slice: K0 decision record, K1 closed topology schema v2 +
templates, K2 native multi-host runtime with isolation/caps/cleanup, K3 custom
ports/banners/credentials policy/attacker-action capture/evidence/assertions,
K4 admin API + Kraken dashboard panel, K5 tests + live verification.

## Implementation

- `services/kraken/app/services/lab_topology.py`: closed schema
  `topology_version: 2` with networks/subnets, virtual hosts, services
  (`ssh`, `http`, `telnet`, `ftp`) on custom ports (example SSH 2017), banners,
  `credentials_policy` (`accept_any`/`deny`) and assertions. Rejects unknown
  keys, public/loopback/link-local subnets, overlapping RFC1918 networks, IPs
  outside their network/duplicates, duplicate services/ports, ports outside
  1024–65535, control characters in banners, and caps (4 networks, 8 hosts,
  4 services/host, 16 listeners, 16 assertions).
- `services/kraken/lab_topologies/{enterprise-dmz,redteam-range}.yaml`: built-in
  templates (3 hosts/5 listeners and 2 hosts/4 listeners, SSH 2017 on two hosts
  in `redteam-range`).
- `services/kraken/app/services/lab_runtime.py`: native asyncio listeners bound
  only to loopback aliases `127.77.0.x` on the declared custom ports. Same port
  on different hosts works because aliases differ. No routing/forwarding/outbound
  connections. Atomic bind with full cleanup on failure; one run at a time;
  shutdown hook stops the lab; bounded 500 events; passwords are never stored;
  assertions evaluated on stop; evidence export.
- `services/kraken/app/api/v1/endpoints/lab.py`: `/api/v1/lab/templates`,
  `/templates/{name}`, `/validate`, `/status`, `/start`, `/stop`, `/events`,
  `/evidence`, `/history`. Start/stop admin only; `LabRun` row stored with
  `mode="native"`.
- `services/kraken/app/templates/dashboard.html` +
  `services/kraken/app/static/js/lab.js`: **Native Multi-Host Lab** panel
  (template picker, start/stop, running state, loopback warning, listeners
  table, usage counters, assertions, recent attacker actions).

## K0 measurement (native backend spike)

Command (from `services/kraken`):
`../../.venv315/Scripts/python.exe scripts/measure_native_lab.py`

Host: Windows 11 dev laptop, Python 3.15, template `enterprise-dmz`
(3 hosts, 2 networks, 5 listeners).

Raw output:

```json
{
  "host": "windows-dev",
  "template": "enterprise-dmz",
  "hosts": 3,
  "listeners": 5,
  "start_ms": 2.0,
  "stop_ms": 0.8,
  "rss_before_bytes": 33140736,
  "rss_running_bytes": 33280000,
  "rss_idle_200ms_bytes": 33280000,
  "rss_after_stop_bytes": 33284096,
  "rss_delta_running_bytes": 139264,
  "bind_hosts": ["127.77.0.1", "127.77.0.2", "127.77.0.3"],
  "status": "completed"
}
```

Existing Docker sensor reference from Wave 4 (`consumption.md`): Kraken off
317.66 MiB, sensors 397.99 MiB, lab 443.57 MiB. A Docker-network-per-host
backend was not built, so no comparative Docker-lab startup/RAM claim is made.

## Automated checks (2026-12-22)

- `cd services/kraken && ../../.venv315/Scripts/python.exe -m pytest
  tests/unit/test_lab_wave7.py -q --no-cov` -> **9 passed**. Covers schema
  negatives, templates, multi-host same-port start, SSH/HTTP custom banners,
  Telnet accept + command capture, FTP deny, no password in events/evidence,
  bind-failure cleanup and retry, API auth/admin/start/stop/history/native
  `LabRun`.
- Regression subset: `test_profiles_and_scenarios.py`, `test_ops_fleet.py`,
  `test_pagination.py`, `test_runner_health.py` -> **23 passed**.

## Live verification on rebuilt w3 stack

- Built `aegis-kraken:local` after tagging rollback image
  `aegis-kraken:rollback-20261222-pre-lab`; recreated only `aegis-w3-kraken`
  (plus Compose reported `aegis-kraken-control:local` build). Container healthy,
  startup log `All systems ready`, `/api/v1/health` 200 via Caddy, anonymous
  `/kraken/api/v1/lab/status` 401.
- Live API + TCP probe through Brain SSO (admin cookie -> `/api/v1/deception/token`
  -> Kraken `/api/v1/auth/sso`):
  - `POST /api/v1/lab/start {"template":"redteam-range"}` -> 200 running=true,
    run `lab-native-fb78d58376`, listeners `target-a ssh 127.77.0.1:2017`,
    `target-a http 127.77.0.1:8081`, `target-b ssh 127.77.0.2:2017`,
    `target-b telnet 127.77.0.2:2019`.
  - Inside the Kraken container, real TCP connections from Python returned:
    `127.77.0.1:2017` -> `SSH-2.0-OpenSSH_for_Windows_8.6`;
    `127.77.0.2:2017` -> `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`;
    `127.77.0.1:8081` -> `HTTP/1.1 200 OK`, `Server: Microsoft-IIS/10.0`.
  - `GET /api/v1/lab/events` -> 4 captured events (`service_connect` on both
    SSH targets and HTTP, `http_request GET / HTTP/1.1 host=target-a`).
    `GET /api/v1/lab/evidence` -> topology `redteam-range`, 4 listeners,
    4 events, warning starts `Native simulation`.
  - `POST /api/v1/lab/stop` -> 200 `completed`, assertions target-a/target-b
    ssh observed 1 >= 0 passed; `/api/v1/lab/history` shows completed native
    runs (`lab-native-fb78d58376`, `lab-native-83925866af`,
    `lab-native-eec8af2f9f`).
- Live Playwright (no route mocks, Aegis -> Kraken SSO):
  `E2E_LIVE_KRAKEN_LAB=1 E2E_BASE_URL=http://localhost:13000 E2E_NO_SERVER=1
  npx playwright test e2e/live-kraken-lab.spec.ts --project=chromium
  --reporter=line` -> **2 passed** (setup + admin starts `redteam-range` from
  the dashboard, sees two hosts and `127.77.0.1:2017` +
  `127.77.0.2:2017`, stops it; status returns to Lab off and no active
  listeners).

## Red-team refinement (2026-12-23)

Added on `5.0/integration-w3-w4` without a schema migration:

- Assertions can require specific actions (`actions`: `service_connect`,
  `tcp_probe`, `http_request`, `ssh_client_banner`, `login_attempt`,
  `telnet_command`, `ftp_command`); a bare TCP connect no longer satisfies an
  `http_request` checkpoint. Assertion results include the required actions.
- Each captured event carries the per-connection `session_id` (`lab-…`) and
  real `peer_port`; `/lab/templates` exposes `assertion_actions`.
- New template `redteam-assault`: 2 networks, 4 hosts, 11 listeners and five
  action-level checkpoints (DMZ web/SSH, jump host SSH, legacy Telnet login,
  internal FTP login).
- On admin stop, captured sessions are persisted as Kraken `AttackEvent` rows
  with `threat_tags=lab` (LAB badge in Events) and `context=lab`; with
  `AEGIS_INGEST_ENABLED=true` the transactional outbox queues `raw.context=lab`
  events with `run_id`/`scenario_id`, so Aegis creates shadow deception
  sessions instead of production incidents. `POST /lab/stop` returns
  `ingested_sessions`; the `LabRun` evidence stores the ingest counters.
- UI: assert labels show required actions; Events show a LAB badge; stop
  message names Events/Aegis ingestion.

Automated checks (2026-12-23, `aegis-kraken:local` container, `tests/unit`
plus `tests/integration`):

- `python -m pytest tests/unit/test_lab_wave7.py -q --no-cov` -> **13 passed**
  (includes bad/duplicate action validation, action-filtered runtime
  checkpoint with session/peer metadata, LAB-tag event listing and
  `context=lab` outbox assertions).
- Full Kraken suite: `tests/unit` -> **186 passed**; `tests/integration` ->
  **50 passed**; `node --check app/static/js/{lab,events}.js` -> exit 0.
- Not live on w3 in this pass: the live stack runs the previous Kraken image;
  no browser/live Aegis outbox check was executed for these changes. The
  outbox payload path is covered by the API+DB test (`Outbox` rows inspected).

## Honest limits

- Native v1 simulates SSH banner exchange, HTTP request/response, Telnet
  login/commands and FTP login commands; it is not a full stateful SSH/SMB/RDP
  server. SMB/RDP remain on the optional container sensor profiles.
- Native attacker events are bounded in-memory per run and exported through
  `/api/v1/lab/evidence` (and summarized in `lab_runs`); on admin stop they are
  persisted to Kraken `AttackEvent` (LAB tag) and, when Aegis ingest is enabled,
  queued in the transactional outbox as `context=lab`. Abrupt process exit or
  app shutdown without an admin stop does not persist that run's events.
- One active native lab run per Kraken process; no per-host Docker network
  backend; no production detection-rate claim.
