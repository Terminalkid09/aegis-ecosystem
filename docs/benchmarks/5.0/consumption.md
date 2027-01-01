# Consumption baseline and optimization (Wave 4 E0/E5)

> **Nota storica 2026-12-30.** Le etichette UI/controller `lab` citate per
> l'attivazione (mode `lab`, "Start lab") sono state rinominate lato UI come
> sandbox/componenti opzionali; il literal `mode=lab` resta solo nel contratto
> API congelato del controller. Le misure RAM/CPU restano storiche del host
> Windows 11 dev e non includono il runtime VM Deception (opt-in, non misurato
> con benchmark formale).

date: 2026-12-18 (limit-closure rerun on `aegis-w3`)
branch: `5.0/integration-w3-w4` (local integration branch; PR #50 remains the
Wave 3 base)
host: Windows 11, Docker Desktop, dev laptop (~430 host processes); the old
installed `AegisAgent` service and the pre-existing `aegis` stack are active.
The host is **not a dedicated quiet host** and this is not a production
measurement; stack numbers below use per-container cgroup CPU, so host load is
not added to the measured stack, but it can still affect scheduling/sampling.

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

| Target | Status on 2026-12-18 (limit closure) | Evidence or missing input |
|---|---|---|
| Aegis stack (Kraken lab off) ≤ 800 MB RAM | **met on this run** | Same-run 10-container pair, 60 s window (`docker stats` MemUsage sum): **757.53 MiB (794.32 MB) before → 516.85 MiB (541.96 MB) max after**, -31.8%. Raw `raw/w4-limits-stack-before.txt`, `raw/w4-limits-stack-after.txt`. Host is still a dev laptop, not a dedicated quiet host. |
| Aegis stack ≤ 3% CPU idle | **met on this run (both metrics)** | cgroup `cpu.stat` `usage_usec` delta: **6.524% → 2.695%** of one core; **0.815% → 0.337%** host-relative (Docker `NCPU=8`). Raw before/after files above. |
| Agent ≤ 1% CPU idle | **met for fresh sensor and Linux unified; Windows unified polling residual** | Fresh 5.0.0 sensor (Windows, 30 s window): **0.469% one-core / 0.029% host** (16 vCPU); Linux unified/full: **0.197% one-core**. Windows unified/full polling fallback: **4.479% one-core / 0.280% host** (ETW disabled in standalone run; earlier `AEGIS_SCAN_INTERVAL_MS=5000` sample 1.683% one-core). Raw `raw/w4-limits-agent-sensor.txt`, `raw/w4-limits-agent-linux.txt`, `raw/w4-limits-agent-unified.txt`. ETW path not measured. |
| Agent ≤ 60 MB RSS idle | **met for fresh 5.0.0 idle samples** | Sensor: WorkingSet **21.15 MiB**, private **54.50 MiB (57.15 MB)**; Windows unified: WS **22.68 MiB**, private **55.57 MiB (58.27 MB)**; Linux unified: VmRSS **14.75 MiB**. The 192.9 MiB sample is the old active 4.3.0 installed service, not a fresh idle run. |
| Battery drain (1 hour, Windows and Linux) | **not measured (blocked); estimate recorded 2026-12-19** | Windows battery present (96%, AC connected; design 37,802 mWh, full charge 33,470 mWh); an order-of-magnitude estimate is in "Battery estimate" below, not a measurement. No 1 h unplug run and no Linux laptop. `scripts/live_battery.py`/`hard_battery.py` are detection tests only. |
| No service exceeds its Compose memory limit | **passed in both stack samples** | Every displayed container stayed below its configured cap; the highest after sample is Brain 289.40 MiB. |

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

## Limit closure — same-run pair and applied tuning (2026-12-18)

### Method

Ephemeral `aegis-w3` stack, 10 running core containers (Brain, Caddy, dnsmasq,
frontend, Kraken core, Kraken control, Kraken DB, Kraken Redis, PostgreSQL,
Redis); optional Kraken sensors/RDP/broker stopped by `POST /api/v1/activation
{"mode":"off"}`. A 60 s window compares cgroup `cpu.stat` `usage_usec` at start
and end; memory is the `docker stats --no-stream` MemUsage sum at the same
start/end points. Docker reports `NCPU=8`, so one-core % is the cgroup value and
host-relative % divides it by 8. Before sample: stack up ~2 h (pre-tuning images
and compose). After sample: stack recreated from the tuned compose and images,
settled 12 s after activation off; host laptop is not dedicated/quiet, but the
containers' cgroups isolate the stack from the other local stack and host
agent. Both runs returned health 200. Raw:
`raw/w4-limits-stack-before.txt` and `raw/w4-limits-stack-after.txt`.

| Container | Before MiB (end) | After MiB (end) | Before CPU one-core % | After CPU one-core % |
|---|---|---|---|---|
| `aegis-w3-brain` | 314.10 | 289.40 | 0.843 | 0.675 |
| `aegis-w3-caddy` | 13.43 | 10.55 | 0.183 | 0.065 |
| `aegis-w3-dnsmasq` | 0.76 | 0.73 | 0.408 | 0.118 |
| `aegis-w3-frontend` | 10.60 | 6.82 | 0.025 | 0.020 |
| `aegis-w3-kraken` | 217.90 | 94.87 | 1.303 | 0.643 |
| `aegis-w3-kraken-control` | 41.61 | 41.59 | 1.120 | 0.405 |
| `aegis-w3-kraken-db` | 64.44 | 29.15 | 0.629 | 0.268 |
| `aegis-w3-kraken-redis` | 3.53 | 3.38 | 0.753 | 0.143 |
| `aegis-w3-postgres` | 85.96 | 36.52 | 0.496 | 0.181 |
| `aegis-w3-redis` | 3.70 | 3.84 | 0.765 | 0.178 |
| **Sum / aggregate** | **757.53 max** | **516.85 max** | **6.524** | **2.695** |

- Memory: -31.8% (`757.53 → 516.85 MiB`, decimal `794.32 → 541.96 MB`), below
  the 800 MB target with ~258 MiB margin in the displayed unit.
- CPU: -58.7% one-core (`6.524% → 2.695%`) and host-relative (`0.815% →
  0.337%`), below the 3% target on both metrics.
- Representative intermediate points measured with the same 60 s method:
  after healthchecks/MALLOC/Kraken workers only: 517.53 MiB and 4.115%
  one-core; after dnsmasq/control-probe/Redis `hz 5`: 505.24 MiB and 3.198%;
  final after Redis `hz 2`: the row above (516.85 MiB, 2.695%).

### Applied changes (each measured)

- **Healthchecks**: postgres / kraken-db 5 s → 15 s; Redis / Kraken Redis
  5 s → 30 s; Brain 10 s → 30 s; Caddy 10 s → 30 s; Kraken 15 s → 30 s;
  control 15 s → 30 s with a lighter Python socket HTTP probe (50 ms CPU per
  run instead of the urllib import path). Root and packaging Kraken compose
  updated; dev Kraken Redis healthcheck 5 s → 30 s.
- **Redis `--hz 2`** (serverCron 500 ms) in root, packaging and dev Kraken
  compose. Per-instance `INFO CPU` delta at idle: `hz 10` 0.434/0.433%,
  `hz 5` 0.236/0.223%, `hz 2` 0.109/0.091%, `hz 1` 0.069/0.041%
  (Redis / Kraken Redis). Chosen `hz 2`: halves idle Redis CPU versus `hz 5`
  while keeping 500 ms cron/expiry precision.
- **`MALLOC_ARENA_MAX=2`** for Brain, Kraken core and Kraken control in compose
  (override `AEGIS_MALLOC_ARENA_MAX`), also `ENV` in Kraken image; Brain
  ~314 → 289 MiB, Kraken 218 → 95 MiB (combined with worker count; PostgreSQL/
  Kraken DB lower after fresh recreate, so not attributed to MALLOC alone).
- **Kraken workers**: `KRAKEN_WORKERS` env override (default 1) in image CMD,
  root/packaging compose and `.env.example`; `docker top aegis-w3-kraken`
  shows one uvicorn process (`--workers 1`), down from two. `BRAIN_WORKERS=2`
  stays unchanged (W0 invariant).
- **dnsmasq watcher**: `infra/dnsmasq/entrypoint.sh` polling 1 s + `ls | md5sum
  | cut` (three processes/s) → 2 s + single `ls -lai` inode check; CPU 0.408%
  → 0.118%.
- **Agent sensor command URL**: `CommandsURL` derived `/commands` →
  `/telemetry/commands` (Brain route is `/api/v1/telemetry/commands`), fixing
  the live `poll comandi fallito HTTP 404` every 5 s. Unit tests updated;
  fresh 5.0.0 sensor live run logged enrollment and **0** `404` / **0**
  `poll comandi fallito`.
- `.env.example` documents `KRAKEN_WORKERS=1` and `AEGIS_MALLOC_ARENA_MAX=2`;
  `BRAIN_WORKERS=2` remains unchanged.

### Fresh agent idle samples (5.0.0, clean env, fresh token/state)

| Run | Window | CPU | WorkingSet / private (Windows) or VmRSS (Linux) | Raw |
|---|---|---|---|---|
| Windows `-profile sensor` | 45 s warm-up + 30 s | 0.469% one-core / 0.029% host (16 vCPU) | 21.15 MiB / 54.50 MiB (57.15 MB) | `raw/w4-limits-agent-sensor.txt` |
| Windows `-profile unified -mode full` (polling fallback, ETW disabled) | 45 s + 30 s | 4.479% one-core / 0.280% host (16 vCPU) | 22.68 MiB / 55.57 MiB (58.27 MB) | `raw/w4-limits-agent-unified.txt` |
| Linux unified/full in `postgres:16-alpine` container | 45 s + 30 s | 0.197% one-core | 14.75 MiB VmRSS (VmHWM 14.75 MiB) | `raw/w4-limits-agent-linux.txt` |

Sensor and Linux unified pass ≤1% one-core; all three fresh runs are below
60 MB idle RSS (sensor/unified Windows private memory, Linux VmRSS). Windows
unified/full is above 1% **of one core** on this ~430-process host when ETW is
not active; its share of the 16-vCPU host is 0.280%. Earlier measurement with
`AEGIS_SCAN_INTERVAL_MS=5000` was 1.683% one-core / 0.105% host. This is a
named residual, not hidden: the ETW helper path was not active in the
standalone run, and the dedicated-ETW measurement remains open. The helper
raw outputs for unified Windows/Linux print `enrolled: False` only because
the helper grepped the legacy `enrollment completato` text; their `log_tail`
shows `enrollment Guard completato` and `state_files` includes
`secret.json`/`device.crt`/`device.key`, so Guard enrollment completed.

Activation live check rerun after tuning: **11 checks, 0 failed**
(`raw/w4-limits-activation.txt`), final mode returned to `off`.

### Linux package install/upgrade lifecycle (clean Debian container)

Packages 5.0.0 were built from this branch in a disposable
`debian:bookworm-slim` container (`SIGNING_MODE=unsigned`; **unsigned test
artifacts, not release artifacts**), with 4.3.0 packages taken from `dist/`.
`scripts/tests/linux_package_lifecycle.sh` ran in a fresh
`debian:bookworm-slim` container with dummy `ca-certificates`/`docker.io`
dependency packages and stub `systemctl`/`docker` binaries; it does not use a
real Docker daemon or systemd boot:

- **81 checks, 0 failed** (`raw/w4-limits-package-lifecycle.txt`).
- 4.3.0 install: all three packages 4.3.0; `/etc/aegis/server.env` and
  `kraken.env` created `0600 root:root`; `ak` alternative resolves to
  `ak-aegis`; units and `.env` symlinks present; postinsts call `systemctl
  enable` and `start --no-block` (stub log).
- Upgrade to 5.0.0: all versions 5.0.0; both env files byte-identical with
  operator sentinel lines preserved; `images.ok` markers removed; new Kraken
  activation controller payload and compose (`aegis-kraken-control`,
  `MALLOC_ARENA_MAX`, `KRAKEN_WORKERS`, Redis `--hz 2`) present; agent reports
  5.0.0 and keeps `/var/lib/aegis-agent` state.
- `aegis-suite` install: cross-stack wiring sets shared SSO/ingest secrets,
  `KRAKEN_INGEST_URL=http://aegis-brain:8000` and ingest key from
  `AEGIS_API_KEY`; rerunning `suite-wire.sh` is byte-idempotent; sentinels and
  `0600` modes preserved.
- Uninstall: removing suite, aegis and kraken keeps both env files
  byte-identical, removes payloads and the `ak` alternative; removing the
  agent keeps its state, purge removes `/var/lib/aegis-agent`; env files
  survive agent purge.
- Still not executed: real systemd boot and Docker image build/start from the
  installed packages on a clean host (stubbed here); Windows MSI
  install/upgrade/uninstall (non-admin shell and existing `AegisAgent`
  service; needs an elevated clean Windows host). Production signing (P4) is
  still blocked on operator secrets.

### 6 h soak RSS observation (2026-12-19, tag `2026-12-19-6h3`, passed)

The 6 h confirmation soak ran on the tuned `aegis-w3` stack (10 containers,
Kraken optional components off) with 20 simulated agents; it is **not idle**.
Raw: `raw/soak-6h/soak-2026-12-19-6h3.json` and `.jsonl` (71 samples).

| Quantity | Value |
|---|---:|
| Stack RSS first sample (sum) | 413.9 MB decimal (394.7 MiB) |
| Stack RSS per-container maximum sum | 496.5 MB decimal (473.5 MiB) |
| Highest single contemporaneous sample sum | 486.1 MB decimal (463.6 MiB) |
| Brain RSS first → max | 131,701,145 → 157,915,545 B (125.6 → 150.6 MiB; +25.0 MB) |
| Largest per-container growth | Redis +29.95 MB; PostgreSQL +16.18 MB; Kraken control +6.73 MB; others ≤0.33 MB |
| RSS growth limit per container | 128.0 MB (`max_rss_growth_mb` in report; measured values in `rss_growth_mb`) |
| Result | `passed=true`, errors 0, lost 0, health failures 0, max gap 0.0 s, 210,116 accepted/heartbeat/reports |

This confirms bounded growth under 6 h of soak load and stays below the
≤800 MB target, but it is not a quiet-host idle measurement and the 496.5 MB
figure includes cache growth from the 20-agent run. The earlier 373.58 MiB
idle pair remains the idle claim. No further tuning was applied during the
soak; any further reduction must be measured against this same-load run.

### Still open after this closure

- This is still a dev laptop, not a dedicated quiet host; after-sample
  containers were freshly recreated, so cache growth is bounded by the 6 h
  soak rather than by this 60 s pair.
- Windows unified/full with polling fallback exceeds 1% one-core (0.280% of
  the 16-vCPU host); an active-ETW measurement on a clean host is missing.
- 1-hour battery drain on Windows and Linux is blocked by the need to unplug
  a physical laptop (and a Linux laptop).
- Windows MSI install/upgrade/uninstall and a real packaged first boot remain
  open; see the lifecycle paragraph above.

## E2 — Compose and runtime tuning

- Applied: new activation controller with configurable caps (128m / 0.15 CPU /
  64 PIDs) and core-only startup. `scripts/check_compose_limits.py` PASS
  (verifies Brain, sensors, RDP and control env overrides plus RDP overlay
  port). Packaging tests: 10 passed, including YAML checks that Kraken does
  not depend on the broker and starts through `kraken-up.sh`/`ak.ps1` with
  core + controller.
- Limit-closure tuning applied and measured above: healthcheck intervals,
  Redis `--hz 2`, `MALLOC_ARENA_MAX=2`, `KRAKEN_WORKERS=1` default, dnsmasq
  watcher, control healthcheck probe. `BRAIN_WORKERS=2` unchanged.
- Reviewed but not changed: PostgreSQL defaults (no shared_buffers/work_mem
  overrides), Redis maxmemory policy, log volume, image layers/caches; no
  measured idle need in this pair.

## E3 — Agent efficiency

- Earlier measurement in `agent-idle-cpu.md`: Windows 60 s steady state, mean
  0.07% CPU, max 3.1%, 0 windows > 5% after single-snapshot parent lookup
  (raw not committed; one host only).
- Limit-closure change: fixed the sensor/router command endpoint derivation
  (`/api/v1/commands` 404 → `/api/v1/telemetry/commands`), updated `config`
  and `agent` tests. Fresh 5.0.0 live runs: Windows sensor **0.469% one-core /
  0.029% host**, WorkingSet **21.15 MiB**, private **54.50 MiB (57.15 MB)**;
  Windows unified/full polling fallback **4.479% one-core / 0.280% host**,
  WS 22.68 MiB, private 55.57 MiB; Linux unified/full **0.197% one-core**,
  VmRSS 14.75 MiB; all enroll and log **0** `404`/`poll comandi fallito`
  (raw `raw/w4-limits-agent-*.txt`).
- `cd aegis-agent && go test -count=1 ./...` -> exit 0, all packages ok
  (`raw/w4-limits-agent-go-test.txt`; raw not committed for this rerun; previous
  `raw/w4-agent-go-test.txt` exists).
- The old active installed 4.3.0 service sample (192.9 MiB WorkingSet / 230.0
  MiB private, `raw/w4-agent-process-sample.txt`) is not a fresh 5.0.0 idle
  run and is superseded by the fresh 5.0.0 idle samples above for the target.
- Battery drain over 1 hour and active-ETW Windows CPU remain unmeasured.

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

Limit-closure verification commands (2026-12-18):

| Command | Result | Raw |
|---|---|---|
| `cd aegis-agent && go test -count=1 ./...` | exit 0, all packages ok | `raw/w4-limits-agent-go-test.txt` |
| `.venv315/Scripts/python.exe -m pytest scripts/tests/test_server_packaging.py -q` | 10 passed | command output |
| `PYTHONUTF8=1 .venv315/Scripts/python.exe scripts/check_compose_limits.py` | PASS | command output |
| `docker run ... debian:bookworm-slim bash /dev/stdin < scripts/tests/linux_package_lifecycle.sh` | 81 checks, 0 failed, exit 0 | `raw/w4-limits-package-lifecycle.txt` |
| `python .tmp/limits/measure_stack.py` (60 s cgroup + stats) | 10 containers, CPU 2.695% one-core / 0.337% host, mem 516.85 MiB max | `raw/w4-limits-stack-after.txt` |
| fresh agent runs (Windows sensor/unified, Linux unified) | all enrolled, 0 404; metrics in table above | `raw/w4-limits-agent-*.txt` |
| `python .tmp/w4_activation_live.py` after tuning | 11 checks, 0 failed | `raw/w4-limits-activation.txt` |

What this does **not** prove:

- no dedicated quiet-host rerun: the limit pair meets ≤800 MB and ≤3% on this
  dev laptop's cgroup-isolated stack, but the host is not a clean benchmark
  host and after-sample containers were freshly recreated (cache growth is
  left to the 6 h soak);
- Windows unified/full polling fallback is above 1% of one core (0.280% of the
  16-vCPU host); active-ETW CPU is unmeasured;
- no 1-hour battery drain on Windows or Linux (needs unplug/Linux laptop);
- no real packaged systemd boot/Docker build on a clean host (lifecycle test
  uses systemd/docker stubs) and no Windows MSI install/upgrade/uninstall on
  an elevated clean host; 5.0.0 packages built for the lifecycle test are
  unsigned test artifacts;
- no first-paint change in Wave 4 (no frontend code changed);
- live activation measurements are container `docker stats` samples on a dev
  laptop, not production capacity or power measurements.

## 2026-12-19 — idle tuning pair (Brain 1 worker, anomaly engine without numpy)

date: 2026-12-19
branch: `5.0/integration-w3-w4` (local integration branch; PR #50 remains the Wave 3 base)
host/method: same Windows 11 dev laptop / Docker Desktop `aegis-w3` stack, 10 core containers, Kraken off, same 60 s cgroup `cpu.stat` + `docker stats` method as the 2026-12-18 pair. Before sample at 09:28 UTC (label `before-workers2`), after sample at 09:32 UTC (label `after-workers1-nonumpy`), stack recreated with the new Brain image and one worker. Raw: `raw/w5-efficiency-before.txt`, `raw/w5-efficiency-after.txt`.

| Metric | Before (2 workers, numpy) | After (1 worker, pure Python) | Change |
|---|---|---|---|
| Stack memory max (10 containers) | 536.59 MiB | 373.58 MiB | **-30.4%** (-163.01 MiB) |
| Stack CPU one-core | 3.624% | 2.682% | **-26.0%** |
| Stack CPU host-relative (NCPU=8) | 0.453% | 0.335% | -26.0% |
| Brain memory (end) | 279.60 MiB | 121.40 MiB | **-56.6%** |
| Postgres memory (end) | 32.78 MiB | 26.82 MiB | -18.2% |
| Redis memory (end) | 35.01 MiB | 35.12 MiB | ~unchanged (AOF) |
| Kraken core / control (end) | 95.27 / 41.68 MiB | 96.40 / 43.05 MiB | unchanged (not touched) |

The pair stays below the ≤800 MB RAM and ≤3% one-core/host idle targets on this dev host. Raw per-container rows are in the two files above.

Changes applied:
- `docker-compose.yml`: Brain default `BRAIN_WORKERS:-1`; `.env.example`: `BRAIN_WORKERS=1`. This supersedes the earlier `BRAIN_WORKERS=2` setting from 2026-12-18. The running `aegis-w3` Brain was recreated and its command verified as `--workers 1`; health remained 200.
- `aegis-brain/app/services/anomaly_engine.py`: removed the numpy dependency from the anomaly detector; statistics are computed in pure Python. Container test `.venv315/Scripts/python.exe ... pytest tests/test_telemetry.py::test_anomaly_detection_creates_alert -q` -> **1 passed**.

Trade-off and open measurement: the exploratory 20-host ramp (`scale-100x5000.md`) ran before this tuning (`BRAIN_WORKERS=2`, numpy path) and saturated at ~400 ev/s with Brain at the 1.0-core cap. The idle pair proves lower idle consumption, not higher ingest throughput; a single worker may lower ingest capacity. The production Brain worker/CPU budget for 100×5000 must be chosen from a dedicated-host benchmark on the final configuration. Kraken memory is unchanged; Redis remains ~35 MiB because of AOF.

## 2026-12-23 — Aegis-only / Kraken-only / pair breakdown

Derived from the same-run committed pair above (`raw/w5-efficiency-before.txt` and
`raw/w5-efficiency-after.txt`): a per-stack subset of those 60 s cgroup +
`docker stats` rows, not an isolated-stack rerun (both stacks were running
together in the pair). Arithmetic is reproducible in
`raw/w4-per-stack-2026-12-23.txt`; the pair headline keeps the raw file's
unrounded cgroup total, so displayed-row sums can differ by 0.01.

| Subset | Containers | Before max MiB | After max MiB | Memory change | Before CPU one-core % | After CPU one-core % | CPU change |
|---|---|---:|---:|---:|---:|---:|---:|
| Aegis only | 6: brain, caddy, dnsmasq, frontend, postgres, redis | 366.93 | 201.41 | **-45.1%** (-165.52 MiB) | 1.985 | 1.119 | **-43.6%** |
| Kraken only (off) | 4: kraken, control, db, redis | 169.66 | 172.17 | +1.5% (+2.51 MiB, sample variation; no regression claim) | 1.640 | 1.563 | -4.7% |
| Aegis + Kraken pair | 10 | 536.59 (headline) | 373.58 | **-30.4%** (-163.01 MiB) | 3.624 (headline) | 2.682 | **-26.0%** |

The Aegis subset reduction is the Brain one-worker + pure-Python anomaly change
(brain 279.60 -> 121.40 MiB, CPU 0.720% -> 0.491% one-core); Kraken was already
tuned in the earlier W4 limit closure. Against the pre-W4 Kraken off sample
(2026-12-18, `317.66 MiB` sum in `raw/w4-consumption-live.txt`), the tuned
Kraken-only off subset is 172.17 MiB (-45.8% memory; CPU not compared because
the earlier sample's CPU was noisy). The pre-W4 Aegis baseline (~646 MiB,
25-27% CPU, older contaminated sample) uses a different method and is not used
for a percentage claim. After tuning, Aegis-only, Kraken-only off and the pair
all stay below the <=800 MB / <=3% one-core idle targets on this dev-host
pair. No new code or tuning was needed in this closure pass; the 1-hour battery
measurement remains unmeasured/open and is outside this closure.

## Battery estimate (declared 2026-12-19; not a measured drain)

Source: Windows battery report generated 2026-12-19 10:23:26 local (`.tmp/battery-report.html`) for battery `BIF0_9` (MSI, LION): design capacity **37,802 mWh** (37.802 Wh), full charge capacity **33,470 mWh** (33.470 Wh), cycle count `-`, state AC connected / 96% remaining (estimated discharge rate 0 while on AC). The battery report writes these values as `37.802 mWh` / `33.470 mWh` with dot grouping. Usable energy at 96% of full charge is about **32 Wh**.

This is a **model estimate**, not a 1-hour unplug measurement:
- Laptop total idle draw is assumed at 8–12 W (typical for this class of laptop; not measured here): about **25–37%/h** of the ~32 Wh usable battery, i.e. the whole machine would last roughly 2.7–4 h at idle.
- Aegis stack share: measured idle is 2.682% of one core (0.335% of the 8-vCPU host) and 373.58 MiB RAM, Kraken lab off. If the stack is CPU-dominated and maps roughly to 0.2–0.5 W on this host, its share is about **0.6–1.5%/h** (about 0.2–0.5 Wh/h). The agent idle cost is not added separately because its measured CPU is small relative to the stack (fresh Windows sensor 0.469% one-core / 21.15 MiB WS; Linux unified 0.197% one-core / 14.75 MiB).
- Raw derived values and assumptions: `docs/benchmarks/5.0/raw/w5-battery-estimate-2026-12-19.txt`.
- A 1-hour run on battery (screen-on and screen-off, Windows and a Linux laptop) is still required to replace this estimate with a measurement. The device was on AC for this session (`DischargeRate` 0), so no drain sample exists.

## 2026-12-29 — Agent/network-flow consumption benchmark (AUD-29-14)

Branch `5.0/par-agents-network`, base `7383012b03d2890a0c34bf481402e1e21ed5d8aa`;
raw evidence `docs/benchmarks/5.0/raw/apn-consumption-2026-12-29/`
(`summary.json`, `summary.txt`, `samples-baseline.jsonl`, `samples-load.jsonl`,
`runtime.txt`, `compose.yml`, redacted logs) and repeater scripts
`scripts/agent_consumption_bench.py` + `scripts/agent_consumption_load.py`.
This is a repeatable lab benchmark on a disposable Compose stack, not a
production or quiet-host measurement; the host is the shared Windows 11 dev
laptop, not a dedicated test machine.

### Protocol

- **Host / runtime:** Windows 11 (10.0.26300), Python 3.15.2; Docker Desktop
  29.10.2 linux/amd64 on WSL2 kernel 6.6.87.2-microsoft-standard-WSL2;
  `NCPU=14`, `MemTotal=12541685760` B (11.68 GiB visible to Docker); the host
  was not quiesced. Stack: disposable project `aegis-par-agents-network` on a
  private Compose network, image IDs
  `fga2-aegis-brain:latest` `sha256:0cc81bdc...` and
  `fga2-aegis-frontend:latest` `sha256:69320f72...` (frontend container is not
  measured); Postgres 16, Redis and the agent run locally in the project.
- **Agent:** one agent, Linux/amd64 binary built from this tree with
  `-profile sensor` (`build_version=5.0.0-flow-e2e`, sha256
  `6f81644e901a058b0311bce20bae7b205c05e027d3f564f45e0fd8cba120e011`); no
  eBPF/auditd in the container, so `sensor_mode=fallback` with the Linux
  conntrack flow source and `nf_conntrack_acct=1` (`flow_sensor=conntrack`).
  Agent config: heartbeat/telemetry interval 10 s. One agent only: **no
  multi-agent cardinality**.
- **Workload:** warm-up: 15 s settle plus 5 loopback TCP flows at 2/s, hold
  1 s, closed with RST (5/5 completed, used to confirm the pipeline; excluded
  from the load delta). Baseline: 30 s idle with the stack and agent online.
  Load: 500 real loopback TCP flows generated by an ephemeral
  `python:3.12-slim` sidecar sharing the agent network namespace (so the
  generator is outside the agent container cgroup), dispatched at 10 flows/s
  for 50 s, each held 6 s and closed with RST (`SO_LINGER 1,0`); server
  accepted 500/500, 0 flow/server errors, dispatch 49.9 s, all done by 55.9 s;
  the load measurement window is 60 s. Expected events = 500 NETWORK_FLOW.
- **Measurement:** cgroup v2 for each measured container
  (`aegis-agent`, `aegis-brain`, `postgres`, `redis`): `cpu.stat`
  `usage_usec` delta converted to % of one core and % of the 14-vCPU host;
  `memory.current` sampled every 2 s (peak = max sample/endpoints) plus
  `memory.max`; `io.stat` read where the container exposes it; network bytes
  from `/sys/class/net/{eth0,lo}/statistics`. A shell-builtin sampler inside
  each container samples memory/network every 2 s (no forks except `sleep`;
  `USER_HZ=100`); its small CPU cost is inside the cgroup CPU number, not the
  agent PID1 number. Agent CPU/RAM acceptance uses **PID 1** `/proc/1/stat`
  ticks (utime+stime, 100 ticks/s) and `/proc/1/status` VmRSS/VmHWM/Threads,
  sampled at start/end and every 2 s. Flow persistence is verified from
  Postgres (`flow_records` delta for the load destination port): exact count
  500, all `closed`, `conntrack`, positive bytes/packets.
- **Thresholds (declared before the run):** baseline agent PID1 CPU ≤ 1.0%
  one-core; baseline agent PID1 RSS peak ≤ 60 MiB; load agent PID1 CPU ≤ 5.0%
  one-core; load agent PID1 RSS growth ≤ 20 MiB; exactly 500 flows persisted,
  all closed with conntrack counters; no secret values in logs; complete
  cleanup.

### Results (final run 2026-12-29T16:37Z)

| Phase | Agent PID1 CPU (% 1 core / % host) | Agent PID1 RSS peak | Agent PID1 RSS growth | Agent cgroup CPU (% 1 core) | Agent cgroup mem end/peak | Agent IO r/w | Agent network eth0 rx/tx; lo rx/tx (bytes) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline 30 s | **0.333%** / 0.0238% | **19.41 MiB** (19,876 KiB) | — | 0.462% | 57.09 / 57.09 MiB | 0 / 0 B | 8,968 / 18,215; 554 / 554 |
| Load 60 s | **1.267%** / 0.0905% | **19.77 MiB** (20,240 KiB) | **+0.356 MiB** | 1.391% | 59.68 / 59.68 MiB | 0 / 0 B | 308,036 / 549,196; 260,885 / 260,885 |

Pipeline containers (cgroup values, same window; CPU % of one core and
memory MiB; network deltas bytes):

| Container | Baseline CPU | Load CPU | Baseline mem end/peak | Load mem end/peak | Baseline eth0 rx/tx; lo rx/tx | Load eth0 rx/tx; lo rx/tx | IO (r/w bytes) |
|---|---:|---:|---:|---:|---:|---:|---|
| `aegis-agent` | 0.462% | 1.391% | 57.09 / 57.09 | 59.68 / 59.68 | 8,968 / 18,215; 554 / 554 | 308,036 / 549,196; 260,885 / 260,885 | 0 / 0 |
| `aegis-brain` | 2.242% | 8.615% | 129.88 / 130.66 | 130.61 / 130.61 | 60,277 / 82,556; 21,318 / 21,318 | 1,449,146 / 1,793,234; 41,630 / 41,630 | 0 / 32,768 (base); 0 / 73,728 (load) |
| `postgres` | 1.968% | 2.595% | 85.67 / 85.67 | 86.57 / 86.57 | 28,058 / 27,348; 0 / 0 | 685,064 / 755,581; 0 / 0 | 0 / 0 |
| `redis` | 2.015% | 2.238% | 10.52 / 18.99 | 10.16 / 10.20 | 45,530 / 14,714; 11,680 / 11,680 | 800,134 / 144,369; 22,630 / 22,630 | unavailable (`io.stat` absent) |
| **Sum of 4** | **6.688%** | **14.839%** | 283.16 / 292.41 sum of peaks | 287.01 / 287.06 sum of peaks | — | — | — |

- **Checks:** all 11 declared checks true: baseline agent CPU/memory within
  target, load agent CPU/memory growth within target, warm-up completed,
  load generator completed, 500 generated flows persisted exact, closed,
  conntrack, with positive counters, no secrets in logs, cleanup complete.
  DB delta: `closed=500`, `conntrack=500`, `positive_bytes=500`,
  `dst_port=39069` / `dst_port_flows=500`.
- **Cleanup:** `cleanup_ok=true`; Compose down exit 0, no residual
  containers, load sidecar, networks or volumes; ports released; no images
  created by the run. Raw logs are redacted; the secret scan found no
  credential values in logs.
- **IO note:** `io.stat` was readable for agent, Brain and Postgres, absent
  for Redis on Docker Desktop; agent IO delta was 0 both phases; Brain wrote
  only 32 KiB (baseline) / 72 KiB (load). Postgres reported 0 block IO in
  this window, so host page-cache/IO behavior is not characterized by this
  run. Network counters are the actual eth0/lo interface byte deltas.
- **Readings:** agent idle cost is well under the 1%/60 MiB target and grows
  0.356 MiB under 500 flows; Brain CPU rises from 2.24% to 8.61% one-core
  (0.16% → 0.62% of the 14-vCPU host) while ingesting the 500 flows and
  heartbeats. The baseline/load windows are sequential, not paired,
  same-host; noise from the shared laptop is not controlled beyond the
  cgroup isolation.

### Does not prove

- Not 2 000 new flows/s, not 10 000 concurrent flows, not the router/endpoint
  ceilings, not a sustained-hour or 7-day soak; the average load here is
  500 flows over 60 s (~8.3 flows/s dispatched at 10/s for 50 s), single
  agent, loopback on one container.
- Not Windows agent, ETW, AF_PACKET or `/proc` flow sources (Linux conntrack
  only); not TLS/external network overhead (internal Compose lab stack); not
  multi-agent, multi-host, Brain replicas, Kubernetes or HA.
- Not disk-pressure IO behavior (block IO mostly 0; Redis `io.stat`
  unavailable), not battery drain, not production or quiet-host runtime.
- No extrapolation from these numbers to K8s/HA or production capacity.


## 2026-12-29 — Near-real-time flow and continuous pcap ring (no consumption benchmark)

The follow-up agent changes (Linux `/proc` owner scan every 2 s, configurable
resolver log, near-real-time flow snapshots and opt-in continuous pcap ring) were
verified functionally in `flow-e2e-*-2026-12-29` runs (see `flow-capture.md`),
but their CPU/RSS/disk cost was **not benchmarked**. The ring is off by default
and bounded by config caps (default 8 segments / 128 MiB total); it runs raw
AF_PACKET capture in the agent process and has no upload path. The 2026-12-29
AUD-29-14 consumption numbers above were measured before these features and do
not include them.

## 2026-12-30 — Continuous ring consumption and R6 load probe

Branch `5.0/par-agents-network`; host Windows 11 dev laptop, Docker Desktop
29.10.2 / WSL2 kernel 6.6.87.2, NCPU=14, MemTotal 12.54 GB visible; shared host,
not a dedicated quiet host. Raw:
`raw/apn-ring-consumption-2026-12-30/` and `raw/apn-load-probe-20261230/`.

### Continuous pcap ring benchmark

Command: `python scripts/ring_consumption_bench.py --output docs/benchmarks/5.0/raw/apn-ring-consumption-2026-12-30`.
Disposable project `aegis-par-agents-network` (own ports/network, cleanup
complete), 1 Linux/amd64 agent built from this tree (`-profile sensor`,
build `5.0.0-flow-e2e`, sha256 `99b8e0a0...`), ring enabled on `lo`:
`AEGIS_CAPTURE_CONTINUOUS=true`, 2 s / 1 MiB segment, 2 MiB total, 3 kept.
10 s warm-up, 20 s idle baseline, 60 s load with 200 real loopback UDP
datagrams/s of 512 B (12 000 sent and received, 0 errors; generator sidecar
sharing the agent network namespace, outside the agent cgroup). Agent PID 1
and cgroup values sampled every 2 s; ring files inspected on the agent
filesystem. Thresholds declared before the run: ring files ≤3 and ≤2 MiB,
agent PID 1 RSS peak growth ≤20 MiB, ring running with packets >0, valid pcap
magic, traffic completed, no secret in logs, cleanup complete.

| Phase | Agent PID 1 CPU (% one core / % host) | PID 1 RSS peak | PID 1 RSS growth | Ring state / files | Ring packets / drops |
|---|---:|---:|---:|---|---:|
| Baseline 20 s (ring running, no load) | **0.45%** / 0.032% | **19.52 MiB** | — | running; 3 local files from warm-up, 33,060 B after idle | not sampled before load |
| Load 60 s (12 000 UDP datagrams) | **5.01%** / 0.358% | **19.18 MiB** (peak sampled) | **-0.34 MiB** (vs baseline end) | running; 3 × `ring-*.pcap`, **1,357,812 B** total, magic `d4c3b2a1` | **23,084** packets / **0** dropped (heartbeat last segment 993,012 B) |

All 9 checks true, `cleanup_ok=true`; load generator duration 60.196 s.
Agent cgroup CPU was 0.679% → 5.107% one-core, cgroup memory 57.73 →
57.82 MiB, and agent network `lo` rx/tx 6,480,277 B each in load. Agent
cgroup `io.stat` reported read/write 45,056/65,536 B in baseline and 0/0 B in
load while the ring files grew to 1,357,812 B on the agent filesystem (Docker
Desktop overlay/state-volume accounting is not a disk benchmark).
The load phase includes normal agent work (heartbeat, conntrack flow loop)
plus ring capture/writes; it is a single 60 s run on loopback and does not
prove long-soak RSS, sustained disk I/O, router/OpenWrt or Windows ETW cost.
At 200 datagrams/s on loopback the ring wrote ~1.36 MiB (bounded by the 2 MiB
cap), 0 drops; 5.01% one-core is the measured agent cost for this load, not an
R6 capacity claim.

### R6 load probe (2-vCPU container)

Command (test binary built with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test
-c ./internal/flow`; sha256 `7e1f7646...`): privileged container `--cpus=2
--memory=1g --user 0:0`, `unshare -n`, `lo` up, raw iptables CT rule,
`nf_conntrack_acct=1`, `GOMAXPROCS=2 AEGIS_FLOW_LOAD_PROBE=1 /probe/flow.test
-test.v -test.run '^TestLinuxFlowLoadProbe$' -test.timeout 180s`. Probe
config: kernel 6.6.87.2, table cap 10 000, rate ceiling 2 000, queue 8 192,
16 workers, 64 B frames, loopback TCP RST, 6 s per phase.

| Phase | Target / generated | Emitted/closed | Listener phase CPU | Event latency p50 / p99 / max | Errors / drops / missing | RSS |
|---|---|---:|---:|---|---|---:|
| `r6_1x` | 2 000 flows/s (achieved 1 999) | 11 984 | **7.65%** one-core (460 ms / 6 014.6 ms) | 0.241 / 0.727 / 1.713 ms | 0 / 0 / 0 | 14.37 MB |
| `r6_2x` | 4 000 flows/s (achieved 3 999) | 15 513 (event 2 585/s) | **10.65%** one-core (640 ms / 6 011.7 ms) | 0.342 / 0.929 / 1.842 ms | 0 / 0 / 0 | 14.12 MB |
| `unthrottled` | 32 757 flows/s generated | 20 225 (event 3 355/s) | **40.94%** (wall 32.41%) | 0.360 / 1.281 / 29.968 ms | 0 / table 0 / queue 0 / **source_dropped 35** / **missing 5 040** | 14.44 MB |

- The test exits 0 because it records the probe; the acceptance gate is the
  ≤5% one-core CPU target at 2 000 flows/s. On this shared 2-vCPU container the
  measured listener CPU is **7.65% at 1x** and **10.65% at 2x**, so the R6 CPU
  gate is **NOT met**. Production-like NIC, 10 000 concurrent flows, sustained
  load, multi-agent and 7-day soak remain unmeasured; do not extrapolate.
- The 2026-12-29 500-flow lab benchmark (`raw/apn-consumption-2026-12-29/`)
  remains valid for its own 10 flows/s payload; it is not replaced by this
  probe.

### R6 flow hot-path before/after — 2026-12-30

Branch `5.0/par-agents-network`, base HEAD `50c8c24`, Windows 11/Docker
Desktop (WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`, shared dev host),
probe container `--cpus=2 --memory=1g --privileged`, `GOMAXPROCS=2` inside
`unshare -n` with conntrack accounting + raw `CT` rule. Same harness and build
path for baseline (`flow-base.test`, sha256 `ab5ce402…`) and optimized
(`flow-opt.test`, sha256 `01ad367a…`): 20 s per phase, 2 s warm-up, 3 repeats
for `r6_1x` (2 000 flows/s) and `r6_2x` (4 000 flows/s). CPU is listener
process CPU divided by phase wall time, normalised to one core (100% = one
busy core). Raw evidence and exact commands: `raw/apn-r6-2026-12-30/`
(`README.md`, `final-base.txt`, `final-opt2.txt`,
`final-opt2-concurrent.txt`, `final-opt2-unthrottled.txt`, `checksums.sha256`,
profiles).

| Workload | Baseline listener CPU (3 repeats, mean) | Optimized listener CPU (3 repeats, mean) | Loss / accounting (optimized) |
|---|---:|---:|---|
| `r6_1x` 2 000 flows/s (achieved 2 000) | 6.80 / 7.15 / 7.25% (**7.07%**) | 6.00 / 6.00 / 6.10% (**6.03%**) | `source_dropped=0`, `table_unaccounted=0`, `queue_dropped=0`; boundary `missing_events` 0/-1/0; baseline had `source_dropped=3` and 69/80 missing in repeats 2/3 |
| `r6_2x` 4 000 flows/s (achieved 4 000) | 9.54 / 9.69 / 9.49% (**9.57%**) | 8.00 / 7.85 / 7.95% (**7.93%**) | `source_dropped=0`, `table_unaccounted=0`; boundary `missing_events` -2/-2/-1; baseline repeats 2/3 had 140 missing and -3 boundary |
| `r6_concurrent_10k` hold 10 000 + 2 000 new/s, 20 s | not run before | **6.56%** | `hold_connected=10000`, `baseline_active=10000`, `completed=40000`, `admitted=41124`, `closed=48790`, `expired=2334`, `evicted=2334`, `sampled=1207`, `missing_events=0`, `table_unaccounted=0`, `source_dropped=0`, RSS 20.4 MB |
| `unthrottled` 10 s | previous probe (6 s): 3 355 event/s, 35 source drops, 5 040 missing | **3 536 event/s** (39 624 generated flows/s) | `emitted=35376`, `admitted=35376`, `sampled=361095` (1:32), `source_dropped=0`, `table_unaccounted=0`, `missing_events=-4` boundary, CPU 32.92%, RSS 11.2 MB |

Optimized latency at 1x/2x: p50 0.213–0.216 ms / 0.306–0.311 ms, p95
0.389–0.401 ms / 0.519–0.531 ms, p99 0.546–0.559 ms / 0.726–0.745 ms, zero
generator errors. Changes (covered by `flow_quality_test.go`,
`flow_limits_test.go`, full Go suite): iterative conntrack attribute parser +
direct-mapped IP cache, canonical pair-key table with entry pool and cached
validation, fast IPv4/local-IP helpers, `SO_RCVBUFFORCE` 8 MB receive buffers
with `SO_RCVBUF` fallback, and `flow_admitted` accounting. The unthrottled row
uses a different duration than the earlier 6 s probe and is not a direct
speed comparison; it shows 0 source drops / 0 table-unaccounted events.

**Gate verdict (2026-12-30): FAIL; superseded by the 2026-12-31 native-WSL rerun below.** The ≤5% one-core CPU gate at 2 000 flows/s is still
not met: optimized mean **6.03%** at 1x and **7.93%** at 2x. The threshold,
workload and CPU normalisation were not changed. The 10 000-concurrent run is
now measured and functionally clean (0 missing / 0 unaccounted / 0 source
drops) but its listener CPU (6.56%) is also above 5%; no production-like NIC,
dedicated host or multi-agent soak is claimed. Optimizations reduced CPU
about 15% at 1x and 17% at 2x and removed the observed source drops, but not
enough for the GA gate.

### Flow-capture consumption (2026-12-31)

Separate from the stack idle budget above, the R6 flow-capture CPU run on
native WSL Ubuntu (2 pinned vCPU, `GOMAXPROCS=2`, 20 s phases, 3 repeats)
measured listener-process CPU **3.30%** at 1x (2 000 flows/s), **4.45%** at
2x (4 000 flows/s) and **4.07%** at 10 000 concurrent + 2 000 new/s, with RSS
27–32 MB and 0 missing/0 source drops
(`raw/apn-r6-2026-12-31-wsl-final/r6-full-wsl-native.txt`). These are
one-core percentages for the flow workload, not an idle stack sample; the
7-day RSS soak remains suspended by operator decision. On the disposable
Windows VM (2026-12-31), the full agent in `sensor` profile with the TCP
owner-table poll reported 59 904 KiB working set in `tasklist` during the
live flow capture; that host was not measured for the ≤1% idle CPU gate and
the ETW helper was absent.
