# Consumption baseline and optimization (Wave 4 E0/E5)

date: 2026-12-18
branch: `5.0/w4-efficiency` (PR #50 remains open)
host: Windows 11, Docker Desktop, dev laptop (~430 host processes); the local
`aegis-agent.exe` service and the pre-existing `aegis` stack are active. This is
**not a quiet host** and not a production measurement.

## E0 — baseline and targets

### Pre-Wave-4 baseline (same host, contaminated)

Raw samples from earlier local runs (`.tmp/consumption-baseline-1.txt` and
`.tmp/consumption-baseline-2.txt`, ignored paths) and the Wave 3 report:

- `aegis-brain` 341 MiB / 25–27% CPU; `aegis-postgres` 267 MiB / 1–2.4%;
  `aegis-redis` 14 MiB / 2–5%; `aegis-caddy` 16 MiB / 1.4%;
  `aegis-frontend` 7.3 MiB / 0%; `aegis-dnsmasq` 0.8 MiB / 0.4%.
- Sum of those resident samples ≈ 646 MiB without Kraken. The CPU sample is
  load-contaminated by the active host agent and is not an idle baseline.

### Targets and current status

| Target | Status on 2026-12-18 | Evidence or missing input |
|---|---|---|
| Aegis stack (Kraken lab off) ≤ 800 MB RAM | **not proven** | Old Aegis-only sample ≈646 MiB plus the Kraken-off sample 317.66 MiB in this file would be 963.66 MiB if the two separate samples were added; they are not a same-run pair and the host is not quiet. A quiet-host combined rerun is required and the target may be missed. |
| Aegis stack ≤ 3% CPU idle | **not measured** | Host agent/stack load; single `docker stats` CPU samples are noisy and not an idle proof. |
| Agent ≤ 1% CPU idle | measured earlier on one host, not rerun | `docs/benchmarks/5.0/agent-idle-cpu.md`: 60 s steady state, mean 0.07%, max 3.1%, 0 windows > 5% (Windows only; raw not committed). |
| Agent ≤ 60 MB RSS idle | **not demonstrated** | Current active-service sample: WorkingSet 192.9 MiB, Private 230.0 MiB (`raw/w4-agent-process-sample.txt`). This is not an idle measurement; the target is above the sample and needs a quiet-host idle run. |
| Battery drain (1 hour, Windows and Linux) | **not measured** | No 1-hour laptop run; see `scripts/live_battery.py`/`hard_battery.py` as tooling only. |
| No service exceeds its Compose memory limit | **passed in the samples below** | Every displayed container stayed below its configured cap in off/sensors/lab states. |

## E1 — Kraken activation model implemented

Packaged Kraken now starts **core + a small internal controller** only. The
heavy optional containers (`aegis-kraken-sensors`, `aegis-kraken-rdp`,
`aegis-kraken-broker`) are created stopped, and an admin activates them from the
Kraken dashboard. The controller is the only component that starts/stops these
three fixed containers; sandbox creation stays in the broker.

- Compose: `aegis-kraken-control` (FastAPI + Docker SDK, `8200`, internal
  `kraken_internal` network only, non-root, `cap_drop: ALL`,
  `no-new-privileges`, limits `${AEGIS_KRAKEN_CONTROL_MEM_LIMIT:-128m}`,
  `${AEGIS_KRAKEN_CONTROL_CPUS:-0.15}`, `${AEGIS_KRAKEN_CONTROL_PIDS:-64}`).
  `aegis-kraken` no longer depends on the broker; it depends on the controller
  healthy.
- Packaging: `kraken-up.sh` runs `docker compose create` (creates all
  containers) and then starts only `aegis-kraken aegis-kraken-control`;
  `ak.ps1` on Windows creates all and starts the core services only.
- API: `GET /api/v1/activation` (authenticated user) returns mode, container
  states and declared resource cost; `POST /api/v1/activation` (admin only,
  `{"mode":"off"|"sensors"|"lab"}`) transitions containers. Unauthenticated
  requests are 401, non-admin POST is 403, invalid mode is 422.
- UI: dashboard card shows status, declared caps, one Start sensors/Stop
  toggle and a Start lab button that opens a cost dialog before starting.
- Auth: Kraken relays with `X-Internal-API-Key` (the shared internal key) only
  on the private network; direct `/status` and `/activate` calls without or
  with a wrong key return 401.

### Live findings and fix (E1)

The first live run found a real defect: stopping sensors took longer than the
5 s Kraken-to-controller client timeout (each container stop allowed 10 s), so
Kraken returned 503 while the controller kept stopping containers, and the next
request raced it. Fixed by:

- parallel start/stop of the three independent containers (`ThreadPoolExecutor`);
- a non-blocking activation lock returning 409 for a concurrent change;
- increasing `KRAKEN_ACTIVATION_TIMEOUT_S` default from 5 s to 25 s.

The live rerun passed 11/11 API checks and 14/14 browser checks (below).

## Live container measurement (Kraken containers only, E0/E5)

Command: `python .tmp/w4_activation_live.py` (test harness is ignored; raw
output is committed at `docs/benchmarks/5.0/raw/w4-consumption-live.txt`).
Method: login as admin/viewer on the ephemeral `aegis-w3` stack, call the API
to set each mode, verify container states and core health, wait 2 s (off), 3 s
(sensors) or 5 s (lab), then run one `docker stats --no-stream` over running
Kraken containers. `docker stats` memory values are single samples of container
resident memory, not host power and not a quiet-host baseline.

| Container | Compose cap | off | sensors | lab |
|---|---|---|---|---|
| `aegis-kraken` (core) | 1024 MiB / 1.0 CPU | 212.8 MiB | 213.1 MiB | 213.2 MiB |
| `aegis-kraken-db` | 512 MiB / 0.5 CPU | 59.87 MiB | 60.52 MiB | 60.64 MiB |
| `aegis-kraken-redis` | 256 MiB / 0.25 CPU | 3.531 MiB | 3.531 MiB | 3.531 MiB |
| `aegis-kraken-control` | 128 MiB / 0.15 CPU | 41.46 MiB | 41.5 MiB | 41.51 MiB |
| `aegis-kraken-sensors` | 512 MiB / 0.5 CPU | stopped | 66.23 MiB | 66.23 MiB |
| `aegis-kraken-rdp` | 1024 MiB / 1.0 CPU | stopped | 13.11 MiB | 13.11 MiB |
| `aegis-kraken-broker` | 512 MiB / 0.5 CPU | stopped | stopped | 45.35 MiB |
| **Sum of displayed samples** | core+control caps 1920 MiB; optional caps +2048 MiB | **317.66 MiB** | **397.99 MiB** | **443.57 MiB** |

Observations:

- Off keeps Kraken core healthy (`GET /api/v1/health` 200) while all three
  optional containers are stopped; the controller costs 41.46–41.51 MiB in
  these samples.
- The optional components account for 66.23 + 13.11 + 45.35 = 124.69 MiB of
  the displayed lab sample; the lab-vs-off sum delta is 125.91 MiB (the small
  difference is core container sample variation, not a claim about exact
  allocation).
- Declared activation cost (from the API, not a measurement): sensors + RDP up
  to 1536 MB / 1.5 CPU; lab adds broker (512 MB / 0.5 CPU) for a total of
  2048 MB / 2.0 CPU; each sandbox adds up to 128 MB / 0.25 CPU, max 20
  sandboxes (up to +2560 MB / +5 CPU). Containers remain capped even if a
  sandbox count is reached.
- CPU percentages in `docker stats` were 0–2.6% per sample and are noisy; this
  is not an idle CPU claim and the ≤3% target stays unproven.
- No container exceeded its Compose memory limit in these samples.
- Live checks (`raw/w4-consumption-live.txt`): 11/11 PASS — unauth 401/401,
  viewer GET 200 / POST 403, admin GET 200 with cost, internal direct calls
  without/wrong key 401/401, off stops all optional + core health 200, sensors
  starts sensors+RDP only, lab starts broker, invalid mode 422.
- Browser live checks (`raw/w4-ui-live.txt`): 14/14 PASS in Chromium through
  Caddy at `https://aegis.local:18443/kraken/` — panel visible and styled,
  status/cost loaded, cost dialog opens/cancels, Start sensors, Start lab
  confirm, Start lab hidden in lab mode, no external requests, no page errors,
  no CSP errors.

## E2 — Compose and runtime tuning

- Applied: new activation controller with configurable caps (128m / 0.15 CPU /
  64 PIDs) and core-only startup. `scripts/check_compose_limits.py` PASS
  (verifies Brain, sensors, RDP and control env overrides plus RDP overlay
  port). Packaging tests: 10 passed, including YAML checks that Kraken does
  not depend on the broker and starts through `kraken-up.sh`/`ak.ps1` with
  core + controller.
- Reviewed but not changed without a quiet-host before/after pair:
  `BRAIN_WORKERS` (default 2, overridable), Redis (no maxmemory policy set),
  PostgreSQL defaults (no shared_buffers/work_mem overrides in compose),
  healthchecks/log volume, image layers and caches. No runtime tuning claim is
  made; only the activation change and caps above are applied.

## E3 — Agent efficiency

- Existing measurement in `agent-idle-cpu.md`: Windows 60 s steady state,
  mean 0.07% CPU, max 3.1%, 0 windows > 5% after single-snapshot parent
  lookup. Raw not committed; one host only.
- `cd aegis-agent && go test -count=1 ./...` -> exit 0, all packages ok
  (`raw/w4-agent-go-test.txt`).
- Current host active process sample (not idle): WorkingSet 192.9 MiB, Private
  230.0 MiB (`raw/w4-agent-process-sample.txt`); no quiet-host idle RSS was
  measured, so the ≤60 MB RSS idle target is not demonstrated. Battery drain
  over 1 hour and Linux live CPU remain unmeasured. No agent code change was
  made in Wave 4; no battery/RSS improvement is claimed.

## E4 — Frontend efficiency

Command: `cd frontend && npm run lint && npx tsc -b && npm run build`
(raw: `raw/w4-frontend-build.txt`).

- oxlint: 0 warnings, 0 errors on 49 files; `tsc -b` and `vite build` exit 0.
- Largest JS chunk: `DashboardOverview-I_O7AAhg.js` 398.81 kB raw / **114.56 kB
  gzip**; entry `index-DID4mtVM.js` 260.71 kB / **82.64 kB gzip**; 0 chunks
  above 250 kB gzip.
- No frontend application code changed in Wave 4, so no new before/after
  first-paint delta is claimed. The prior W3 `ui-audit.md` pair remains the
  reference (before FCP median 344 ms → after 76 ms, same local host, 3 runs),
  not a Wave 4 change.

## E5 — Verification and limits

Commands run on 2026-12-18 from the repository root unless noted:

| Command | Result | Raw |
|---|---|---|
| `python .tmp/w4_activation_live.py` | 11 checks, 0 failed | `raw/w4-consumption-live.txt` |
| `node .tmp/check_activation_browser.cjs` | 14 checks, 0 failed | `raw/w4-ui-live.txt` |
| `REQUIRE_INTEGRATION=1 env -u AEGIS_ENROLL_TOKEN_FILE .venv315/Scripts/python.exe scripts/run_integration_tests.py tests -q` | 1003 passed, 7 skipped | `raw/w4-brain-tests.txt` |
| `MSYS2_ARG_CONV_EXCL='*' docker run --rm -v "$PWD:/repo" -v "$PWD/frontend/src/lib/design-tokens.json:/app/design-tokens.json:ro" -w /repo/services/kraken -e PYTHONPATH=/repo/services/kraken aegis-kraken:local python -m pytest tests/unit -q --no-cov` | 165 passed | `raw/w4-kraken-unit.txt` |
| `.venv315/Scripts/python.exe -m pytest scripts/tests/test_server_packaging.py -q` | 10 passed | command output |
| `PYTHONUTF8=1 .venv315/Scripts/python.exe scripts/check_compose_limits.py` | PASS | command output |
| `cd aegis-agent && go test -count=1 ./...` | exit 0, all packages ok | `raw/w4-agent-go-test.txt` |
| `bash scripts/ws_check.sh d p q c` | 9 ok, 0 failed, 1 skipped (`evidence`, host-only) | `raw/w4-ws-check-dpqc.txt` |
| `bash scripts/ws_check.sh u p` | 8 ok, 0 failed | `raw/w4-ws-check-up.txt` |
| `cd frontend && npm run lint && npx tsc -b && npm run build` | exit 0; 0 lint warnings/errors | `raw/w4-frontend-build.txt` |
| `cd frontend && set -a && . ../.tmp/w3_e2e.env && set +a && npx playwright test e2e/kraken.spec.ts` | 2 passed (including activation panel/cost assertions) | `raw/w4-playwright-kraken.txt` |
| `.venv315/Scripts/python.exe -m ruff check services/kraken/activation services/kraken/app/services/activation.py services/kraken/app/api/v1/endpoints/activation.py services/kraken/tests/unit/test_activation.py` | All checks passed | command output |

What this does **not** prove:

- no quiet-host combined Aegis + Kraken-off ≤800 MB RAM or ≤3% CPU idle claim;
  the available samples are not a same-run pair and the host agent is active;
- no battery-drain or Linux CPU measurement and no agent ≤60 MB RSS idle
  measurement; the current active Windows agent sample is above 60 MB;
- no first-paint change in Wave 4 (no frontend code changed);
- no full packaged install/upgrade or Windows `ak.ps1` execution on a clean
  host in this wave (only unit/YAML tests and the ephemeral live stack);
- live activation measurements are container `docker stats` samples on a dev
  laptop, not production capacity or power measurements.
