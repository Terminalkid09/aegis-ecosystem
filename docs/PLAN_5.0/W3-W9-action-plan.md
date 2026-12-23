# 5.0.0 — Wave 3 closure and Waves 4–9 action plan

Date: 2026-12-18. Base: `dev` at `b04d798` (clean, equal to
`origin/dev`). This file is the execution plan for the rest of 5.0.0. The
scope and the frozen contracts remain in `docs/PLAN_5.0.md`,
`docs/PLAN_5.0/CONTRACTS.md`, the stream briefs and `W3-action-plan.md`.
When this file and a brief disagree, the brief wins; this file adds order,
acceptance and the decisions taken on 2026-12-18.

## 1. Decisions locked with the operator (2026-12-18)

1. **Order.** Close Wave 3 first, then the new feature waves. All new work is
   part of **5.0.0**, not 5.1.
2. **5.0.0 release gate.** Wave 3 closes audits, packaging, cleanup and
   evidence on the existing tree. The final RC freeze, prebuilt-image
   packaging, full soak and the 5.0.0 tag move to Wave 9 and run again on the
   final tree, because Waves 4–8 change the code that ships. The 7-day soak is
   never compressed.
3. **Efficiency.** A dedicated consumption-optimization wave is required.
   Aegis without the Kraken lab must be light; Kraken is installed in the
   suite but its sensors and lab stay off until the operator enables them from
   the Kraken screen/UI. The agent CPU, RAM and battery cost must be measured
   too.
4. **Scalability.** Minimum target: **100 hosts and 5,000 events/s**, with a
   modular architecture that can grow without a rewrite. Preferred stack:
   PostgreSQL, Redis and partitioning. Redis Streams is added only if precise
   benchmarks prove the need. No NATS, ClickHouse, TimescaleDB or other new
   service in 5.0.0 without a measured trigger. Managed PostgreSQL and Redis
   are the production topology. Kubernetes is added only as an option after
   benchmarks show Docker is not enough.
5. **UEBA.** Statistical and explainable only, no black-box ML. Signals:
   first-time-seen process per host, DNS/TCP connection spike per
   process/host, and unusual login time. Login time uses the existing process
   telemetry (`user`, `session_id`, timestamp); no new event kind is required
   unless the measured fields are empty. A real corpus comes from the
   operator; the repository provides the exporter and the schema. Synthetic
   tests are allowed for development; a production claim needs the real
   corpus checksum.
6. **Kraken.** Ultra-configurable lab and honeypot: complete virtual networks,
   multiple simulated hosts, non-standard ports (for example SSH on 2017), and
   custom profiles. Preferred implementation is native and lightweight, with
   no mandatory new external service. Docker networks are an optional backend
   only when the lab is explicitly active. The lab is off by default and is
   enabled from the Kraken UI. This is sellable as a standalone
   honeypot-plus-lab service for red teams.
7. **UI/UX.** Full rewrite: colours, organisation, navigation, layouts,
   density and flows. Both the Aegis frontend and Kraken templates are in
   scope with the same design tokens. Accessibility, keyboard paths and
   light/dark contrast stay mandatory.
8. **Delivery.** Keep the packages separate: `aegis`, `kraken` and
   `aegis-suite`. Packages include prebuilt OCI images for offline install.
   CI builds all packages from one commit; install, upgrade and uninstall are
   simple and documented. Every microservice has its own status and runbook;
   combined and separate distributions are verified.
9. **Documentation and demo.** Add screenshots, GIF and live demo video,
   diagrams and clear component-by-component documentation. Use the Nyx
   repository structure as the example: `docs/assets/demo/`, `docs/diagrams/`
   and one topic document per area.
10. **Soak and verification.** Long, precise soaks cover the whole stack, the
    agent and the main flows; every numerical claim has a command, host,
    date, raw output and a "does not prove" line.

## 2. State verified on 2026-12-18

Commands were run on `dev` (`b04d798`) from the repository root unless noted.

| Check | Result |
|---|---|
| `git status --short --branch` | clean; `dev...origin/dev`, no ahead/behind |
| `bash scripts/ws_check.sh d p q` | 7 ok, 0 failed, 1 skipped (`q` has no local check; `benchmarks-dir` ok) |
| `cd aegis-agent && go test ./...` | exit 0, all packages ok |
| `cd frontend && npm run lint && npx tsc -b && npm run build` | exit 0; lint 0 warnings/0 errors; build exit 0; largest gzip chunk `DashboardOverview` 114.56 kB |
| Kraken unit container `aegis-kraken:local` | 154 passed, 5 warnings |
| `cd aegis-brain && env -u AEGIS_ENROLL_TOKEN_FILE ../.venv315/Scripts/python.exe -m pytest tests -q` | **725 passed, 277 skipped, 1 failed** — Windows-only path assertion in `tests/test_policy_providers.py::test_nft_script_is_literal_argv_and_hash_is_stable`; test-only fix applied in this pass, targeted test now passes (1 passed) |
| `docker stats --no-stream` (one sample, lab stack) | brain 340.5 MiB / 22.49% CPU; postgres 266.8 MiB / 2.52%; caddy 16.76 MiB / 1.39%; redis 14.42 MiB / 2.90%; frontend 7.29 MiB / 0%; dnsmasq 0.74 MiB / 0.29% |

The Docker sample is one observation on a developer host, not evidence. It
shows that the idle footprint and a high Brain CPU sample need a formal
baseline in Wave 4.

Wave state:

- **W0, W1, W2** are merged and recorded in `docs/PLAN_5.0/STATUS.md`.
  Open clauses are named in the evidence files, not hidden.
- **Wave 3** is open: WS-SA 0/7, WS-SK 0/7 (only scope/inventory on branches
  `5.0/ws-sa-audit` and `5.0/ws-sk-audit`), WS-P 0/7, WS-C 0/5, WS-Q 2 done
  (Q0, Q5) / 5 open, gate series 2/20, formal soak not started.
- `docs/benchmarks/5.0/index.md` marks `syslog.md`, `spool.md` and
  `soak-7d.md` as missing; `scripts/verify_release_signatures.py` and
  `scripts/ap127_evidence.py` do not exist yet.

## 3. Wave 3 — closure plan (existing tasks)

Order and detail stay in `W3-action-plan.md`. This plan adds the exit split:
close tasks and evidence first; move **Phase E (RC freeze, 7-day soak, tag)**
to Wave 9.

| Step | Tasks | Done condition | Current blocker |
|---|---|---|---|
| 3A — security appraisals | WS-SA, WS-SK full read; findings table; YouTrack export; executive summary; public-exposure verdict | reports complete; every Critical/High fixed or accepted with owner/reason/date; `ws_check.sh sa` and `sk` pass | read-only work; no external block |
| 3B — fixes by appointment | test-path portability today; audit fixes assigned by gatekeeper | regression test fails before fix and passes after; no contract change inside a fix PR | audit findings |
| 3C — packaging | P1–P7; plus P8 prebuilt OCI images for offline install | both packages from one commit; signing preflight; asset table; clean-host lifecycle; bundle selftest; package images verified | P4 real signing secrets; P5 elevated Windows host for upgrade |
| 3D — cleanup | CL1–CL5 | lint baseline, dead code, inventory, frontend cleanup, comments; no test assertion weakened | none |
| 3E — evidence | Q0–Q6 | existing files refreshed; missing evidence named; `report-<date>.md` updated | 7-day soak and gate dispatch wall clock; real corpus for production AP-127 |

Wave 3 code exit gate: 3A–3D done, `ws_check.sh d p q` green, Brain suite
green on Windows and Linux, branch checks green. The release tag waits for
Wave 9.

**Status update 2026-12-18 (end of Wave 3 closure):** code exit gate satisfied
on `5.0/w3-closure` (PR #50) and re-verified live on the ephemeral `aegis-w3`
stack; see §12 for the final evidence and the two live defects fixed. P4/P5/P6/
P7 and the wall-clock/external inputs remain named blocks, not code gates.

## 4. Wave 4 — Efficiency and consumption optimization

Goal: make Aegis and Kraken light enough for professional daily use, prove it
with measurements, and keep Kraken lab inactive until requested.

Tasks:

- **E0 — Baseline and targets.** Measure with the same host, image tag and
  command: idle and load CPU/RAM of every container (brain, postgres, redis,
  caddy, frontend, dnsmasq, Kraken without lab), image sizes, startup time,
  Brain worker count, agent idle CPU/RAM, battery drain on a Windows laptop
  and on Linux, and disk I/O. Record raw output in
  `docs/benchmarks/5.0/consumption.md`. Targets to confirm from the baseline:
  Aegis stack (Kraken lab off) ≤ 800 MB RAM and ≤ 3% CPU idle; agent ≤ 1% CPU
  and ≤ 60 MB RSS idle; battery drain measured over 1 hour; no service exceeds
  its Compose memory limit.
- **E1 — Kraken activation model.** In `aegis-suite` Kraken is installed but
  sensors, broker and lab are off by default. The Kraken screen exposes one
  clear start/stop control with status. Starting the lab is explicit and
  shows the resource cost before start.
- **E2 — Compose and runtime tuning.** Review worker counts, connection
  pools, Redis memory policy, PostgreSQL shared buffers/work_mem, log volume,
  healthchecks, image layers, Python/Node caches and unused services. Apply
  measured changes only.
- **E3 — Agent efficiency.** Profile polling/eBPF/ETW paths at idle and during
  a process burst; reduce wakeups, allocations and log churn; measure Windows
  battery and Linux CPU; keep sensor honesty (`none` / fallback visible).
- **E4 — Frontend efficiency.** Keep route chunks below 250 kB gzipped;
  measure first paint before/after on the same host; remove unused data
  fetching.
- **E5 — Verification.** Re-run baseline with the same method; commit raw
  before/after outputs; no claim without the pair; `ws_check.sh u p` and the
  agent/Brain suites green.

**Status update 2026-12-18 (Wave 4 on `5.0/w4-efficiency`):**

- **E1 done:** `aegis-kraken-control` (internal FastAPI + Docker SDK, fixed
  allowlist of sensors/RDP/broker containers, `X-Internal-API-Key` on
  `kraken_internal`) + Kraken `GET/POST /api/v1/activation` + dashboard panel
  with cost dialog. Packaging `kraken-up.sh` creates all then starts only
  `aegis-kraken aegis-kraken-control`; Windows `ak.ps1` starts core services
  only; broker removed from Kraken `depends_on`. Live run found and fixed a
  timeout/race defect (parallel stop/start, activation lock, 25 s timeout).
  Live API 11/11 and Chromium UI 14/14 checks pass; raw in
  `docs/benchmarks/5.0/raw/w4-consumption-live.txt` and `w4-ui-live.txt`.
- **E0/E5 partial:** Kraken container `docker stats` samples recorded for
  off/sensors/lab in `docs/benchmarks/5.0/consumption.md` (off sum 317.66 MiB,
  sensors 397.99 MiB, lab 443.57 MiB; optional components 124.69 MiB; control
  41.46–41.51 MiB; no container over its cap). Quiet-host combined ≤800 MB RAM,
  ≤3% CPU idle, 1-hour battery, Linux CPU and agent ≤60 MB RSS idle remain
  unproven/open (active host agent sample 192.9 MiB WS / 230.0 MiB private).
- **E2 partial:** controller caps configurable (128m / 0.15 CPU / 64 PIDs),
  `check_compose_limits.py` PASS; Brain workers/Redis/PostgreSQL reviewed but
  not tuned without a quiet-host measured pair. `ws_check.sh u p` 8 ok, 0 failed.
- **E3 partial:** agent `go test -count=1 ./...` exit 0; no agent code change;
  existing 0.07% idle CPU (one Windows host) cited, no new battery/RSS claim.
- **E4 verified unchanged:** frontend lint 0/0, build exit 0; largest gzip
  chunk `DashboardOverview` 114.56 kB, entry 82.64 kB, 0 chunks > 250 kB gzip;
  no frontend code changed, so no new first-paint delta is claimed.
- **Checks:** Brain 1003 passed / 7 skipped; Kraken 165 passed; packaging 10
  passed; `ws_check.sh d p q c` 9 ok / 0 failed / 1 skipped; Playwright Kraken
  2 passed; agent `go test -count=1 ./...` exit 0. Wave 4 remains partial on
  the named quiet-host/battery/agent-RSS inputs; no unsupported claim.

**Status update 2026-12-18 (Wave 4 limit closure on `5.0/integration-w3-w4`):**

- **Consumption pair (same host, 10 containers, Kraken off, 60 s cgroup +
  docker stats):** max RAM **757.53 → 516.85 MiB** (`794.32 → 541.96 MB`,
  ≤800 MB target met); CPU **6.524% → 2.695%** one-core and **0.815% →
  0.337%** host-relative (NCPU=8, both ≤3% met). Raw:
  `docs/benchmarks/5.0/raw/w4-limits-stack-before.txt` and
  `w4-limits-stack-after.txt`. Host is a dev laptop, not a dedicated quiet
  host; after-sample containers recreated fresh, cache growth left to soak.
- **Tuning applied and measured:** healthcheck intervals (postgres/Kraken DB
  15 s, Redis/Kraken Redis 30 s, Brain/Caddy/Kraken/control 30 s), control
  healthcheck socket HTTP probe, Redis `--hz 2`, `MALLOC_ARENA_MAX=2`,
  `KRAKEN_WORKERS=1` default single uvicorn process, dnsmasq watcher 2 s
  single inode listing; `BRAIN_WORKERS=2` unchanged.
- **Agent:** fixed sensor/router `CommandsURL` derivation
  (`/api/v1/commands` 404 → `/api/v1/telemetry/commands`). Fresh 5.0.0 runs:
  Windows sensor 0.469% one-core / 0.029% host, WS 21.15 MiB, private 54.50
  MiB; Linux unified 0.197% one-core, VmRSS 14.75 MiB; Windows unified/full
  polling fallback 4.479% one-core / 0.280% host (ETW disabled; residual, not
  hidden), all enrolled with 0 `404`/poll failures. Agent ≤1% passes for
  sensor and Linux unified; ≤60 MB RSS passes on all fresh idle runs.
- **Install/upgrade:** `scripts/tests/linux_package_lifecycle.sh` **81 checks,
  0 failed** in clean `debian:bookworm-slim`: 4.3.0 install → 5.0.0 upgrade
  preserves env bytes/sentinels and agent state, removes `images.ok`, ships
  new controller/compose; suite wiring idempotent; uninstall keeps env files
  byte-identical; agent remove/purge behavior. Test packages unsigned, stubs
  for systemctl/docker; real packaged boot and Windows MSI remain blocked.
- **Soak (2026-12-18):** fixed `pilot_soak.py` enroll 429 retries (62 s
  exponential backoff until deadline) and network-error counting; 20-agent
  95 s preflight passed (`raw/soak-6h-preflight20.json`, 0 errors/lost/gaps);
  6 h confirmation soak running since 16:55 UTC tag `2026-12-18-6h2` (raw live
  in `raw/soak-6h/`, untracked until complete; final report ~22:59 UTC; at
  17:05 UTC 612.8 s: healthy true, errors 0, accepted/heartbeat/reports 4809,
  lost 0, all 20 hosts enrolled). Confirmation only, not the formal 7-day RC
  soak.
- **Wave 5 S0 harness:** `scripts/bench_ingest.py` now has sustained
  multi-host mode (`--hosts/--events-per-second/--duration-minutes`, per-host
  pacing, batch endpoint, 1 ms histogram p50/p95/p99, `/metrics` queue/lost
  sampling, dry-run, failure gate); 7 local-stub tests pass; 60-minute
  100x5000 run still **not executed** (dedicated host, `pg_stat_statements`,
  managed PG/Redis). No S1/S2 changes until a measured bottleneck.
- **Still open:** dedicated quiet host, 1 h battery drain (AC-only battery,
  no Linux laptop), active-ETW Windows CPU, Windows MSI elevated clean host,
  production signing, formal 7-day RC soak, 60-minute 100x5000 run.

## 5. Wave 5 — Scalability to 100 hosts and 5,000 events/s

Goal: sustain the minimum production target and keep a modular path to more,
without adding a service unless the benchmark proves the need.

Tasks:

- **S0 — Load model and bottleneck report.** Simulate 100 hosts and a 5,000
  ev/s sustained load for 60 minutes through the real ingest path (Caddy/TLS,
  Brain, Redis, PostgreSQL). Measure p50/p95/p99 latency, errors, DB CPU/IO,
  connections, Redis memory, queue depth, disk growth and agent spool.
  Enable/collect `pg_stat_statements` if available. Record raw output in
  `docs/benchmarks/5.0/scale-100x5000.md`.
- **S1 — PostgreSQL first.** Apply partitioning, indexes, retention and batch
  writes where the measurements point. Keep `synchronous_commit` and the
  no-silent-loss rule. Verify backup/restore still works.
- **S2 — Redis Streams, only if needed.** Add a benchmark-triggered decision
  record. If the current Redis list/queue path is the proven bottleneck,
  migrate ingestion to Redis Streams with consumer groups, idempotent
  `event_id` handling, bounded pending entries and replay. No NATS, ClickHouse
  or TimescaleDB in 5.0.0 unless the operator approves a new service after
  the benchmark.
- **S3 — Multi-host HA.** Use managed PostgreSQL and Redis. Fix the known
  gaps: WebSocket single-replica fan-out, 60 s rules cache, source→agent
  cache race, shared background consumer semantics. Add a 2+ host failover
  drill and restore drill with RTO/RPO recorded; do not claim HA beyond the
  drilled topology.
- **S4 — Kubernetes decision gate.** Only if Docker/Compose fails the target
  or the operator needs cluster deployment: add optional manifests/Helm and a
  test on a real cluster. It stays optional; Compose remains supported.
- **S5 — Verification.** 100 hosts / 5,000 ev/s for 60 minutes: 0 failed
  requests, p95 ingest latency ≤ 2 s, no unbounded queue growth, declared loss
  cap respected; `ws_check.sh a g r k p` green; evidence updated.

**Status update 2026-12-18 (Wave 5 on `5.0/integration-w3-w4`):**

- **S0 partial:** sustained load harness (`scripts/bench_ingest.py`) plus
  read-only observer (`scripts/scale_observe.py`) ready. Observer covers
  container CPU/RAM/IO, PostgreSQL connections/database size/counters,
  `pg_stat_statements` (fails closed with `--require-pg-stat-statements`),
  Redis memory/clients/evictions, optional disk paths/spool and Brain
  health/metrics. Fixed `/metrics` scrape to send `--host-header` for Caddy.
  Tests: `scripts/tests/test_scale_observe.py` + `test_bench_ingest_scale.py`
  + `test_soak_7d.py` -> **18 passed**; both dry-runs exit 0; no load sent to
  the soak stack. The 60-minute 100x5000 run is **not executed**.
- **S1/S2/S4 not triggered:** no measured bottleneck yet. Decision record in
  `docs/benchmarks/5.0/scale-100x5000.md`: PostgreSQL partitioning/indexes/
  batch writes not applied (S1), Redis Streams not added (S2), Kubernetes not
  added (S4). Re-evaluate against the raw run output.
- **S3 partial:** encrypted PostgreSQL + PKI restore drill passed against a
  disposable `postgres:16-alpine` container (`raw/q4-restore-drill-2026-12-18.txt`,
  `raw/q4-dr-drill-2026-12-18.json`); multi-host failover with managed
  PostgreSQL/Redis and RTO/RPO remains blocked on 2+ hosts.
- **S5 not executed:** needs dedicated host, `pg_stat_statements`, managed
  PostgreSQL/Redis, and the 60-minute wall-clock window; the dev host is
  running the 6 h confirmation soak and must not take load.

**Status update 2026-12-19 (Wave 5 continuation on `5.0/integration-w3-w4`):**

- **Exploratory ramp (not the gate):** 20 hosts, 1 min per stage on the dev
  host before the 6 h soak (09:06:59–09:13:06 UTC): 200 ev/s -> 199.98
  (99.99%), 500 -> 433.10 (86.62%), 1000 -> 394.93 (39.49%), 2000 -> 413.59
  (20.68%); 0 HTTP errors; p95 456/598/617/620 ms; p99 up to 3071 ms. Raw
  `docs/benchmarks/5.0/raw/scale-ramp-2026-12-19/` (pre-efficiency config:
  Brain 2 workers, numpy path).
- **Measured bottleneck:** Brain CPU max **101.82%** of one core (Compose cap
  1.0; mean 55.398%), Postgres max 23.87% one-core (DB +14.86 MB, xact_commit
  86,119 / rollback 86,058, deadlocks 0), Redis max 13.32% one-core (used
  max 35,480,032 B, evictions 0); `pg_stat_statements` not installed; 37
  observer samples, 0 health/source errors. Stack saturates at ~400 ev/s;
  the bottleneck is Brain CPU, not PostgreSQL or Redis.
- **Harness gate:** added `--min-achieved-ratio` (default 0.98) to
  `scripts/bench_ingest.py`; sustained run fails with `achieved X% of target
  throughput` below target; test added. Ramp stage JSONs predate this gate
  (`rc=0` is not a pass). Focused tool tests: 13 passed (9 bench + 4 soak).
- **S1/S2/S4 still not triggered:** Postgres and Redis are not the measured
  bottleneck; Kubernetes is not needed. Next: measure the final Brain
  configuration (the 2026-12-19 efficiency tuning set 1 worker/no numpy for
  idle cost), choose the production Brain worker/CPU budget from a new ramp,
  expose `aegis_events_lost_total`/`aegis_queue_depth` or make the gate fail
  closed when absent, then run the 60-minute 100x5000 gate on a dedicated
  host with managed PostgreSQL/Redis and `pg_stat_statements`. S3 failover
  remains blocked on 2+ hosts/managed services; restore half passed locally.

## 6. Wave 6 — UEBA, statistical and explainable

Goal: add behavioural detection without a black box, and measure it on a real
operator corpus.

Tasks:

- **U0 — Real corpus exporter.** Add `scripts/export_ueba_corpus.py` (or a
  script with the same job) that exports real events from the Aegis API/DB to
  JSONL with a manifest and SHA-256. Format example (one row per event):
  `{"ts":"2026-12-18T09:12:03Z","host":"pc-01","user":"alice","session_id":"2","kind":"PROCESS_CREATED","process_name":"powershell.exe","process_path":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","command_line":"...","label":"benign"}`.
  The operator supplies real host data and labels for known benign/malicious
  windows; the script does the formatting so no hand-written corpus is needed.
- **U1 — Login time from agent telemetry.** Derive login sessions from
  `PROCESS_CREATED` events using `(host, user, session_id)` and the first
  timestamp; record data completeness and set `quality=degraded` when
  `user`/`session_id` are empty. No new event kind unless U0 shows the fields
  are not populated on a target OS.
- **U2 — Baseline engine.** Add host/process first-seen memory, hourly login
  histogram per user, and DNS/TCP connection rate baseline with robust
  statistics (median/MAD or EWMA) and declared cold-start/minimum samples.
  State lives in Redis/PostgreSQL, not per worker. Every alert carries the
  observed value, baseline, score, window and source events.
- **U3 — Integration and safety.** Map to the single severity source; no
  automatic block or isolation; suppression rules cannot hide `critical`;
  add tests for cold start, timezone, host role, Redis restart and malformed
  events. Alert volume is bounded.
- **U4 — Real-corpus evidence.** Run against the operator corpus with
  checksum, per-host/day FP/FN, label distribution and misses list. Keep the
  lab corpus result labelled lab-only. No production detection-rate claim
  without the real corpus.

**Public dataset options (2026-12-19, operator asked for alternatives to own data):**

1. **LANL Comprehensive Multi-Source Cyber-Security Events** (closest to the
   UEBA need): 58 consecutive days, 1,648,275,307 events, 12,425 users, 17,684
   computers, 62,974 processes; de-identified auth, process start/stop, DNS,
   network flows and red-team ground-truth labels; files `auth.txt.gz` 7.2G,
   `proc.txt.gz` 2.2G, `flows.txt.gz` 1.1G, `dns.txt.gz` 177M,
   `redteam.txt.gz` 4.8K; license **CC0**; cite Kent 2015, DOI
   `10.17021/1179829`; page `https://csr.lanl.gov/data/cyber1`. This is a real
   multi-source dataset with attack labels, suitable for first-seen process,
   DNS/TCP rate and login-time baselines after mapping to the UEBA schema.
2. **OTRF / Security Datasets (Mordor)**: replayable JSON security events
   mapped to ATT&CK techniques and platforms, **MIT** license; source
   `https://github.com/OTRF/Security-Datasets` and
   `https://securitydatasets.com`. Good for labelled adversarial process and
   network events; not a longitudinal per-host benign baseline.
3. **sbousseaden/EVTX-ATTACK-SAMPLES**: Windows EVTX samples mapped to ATT&CK
   tactics, **GPL-3.0**; source
   `https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES`. Useful for EVTX
   parsing/detection checks; attack-only, no benign baseline, and GPL-3.0
   must be reviewed before any redistribution or repository inclusion.

Any chosen dataset must be downloaded outside the git tree, pinned by SHA-256
and license in the evidence manifest, and labelled **public dataset** (not the
customer's production baseline). The operator must still either provide an
export of their own hosts (see U0 format) for a customer-production claim, or
explicitly accept the public dataset as the 5.0 evaluation corpus. If the
operator has no data, LANL CC0 is the first candidate (start with `proc`,
`flows`, `dns` and `redteam`; `auth` is large) and OTRF MIT is the lighter
second candidate for labelled attacks.

## 7. Wave 7 — Kraken ultra-configurable honeypot and lab

Goal: let an operator or red teamer build real-looking networks and hosts
with custom services and non-standard ports, without making the default
install heavy.

Decision to validate in a spike: **native lightweight lab by default**, with
hosts, virtual networks and listeners managed inside Kraken; Docker networks
and containers are an optional backend only when a profile asks for them and
the lab is active. If the spike cannot provide the required fidelity, the
fallback is Docker networks, explicitly opt-in. No third mandatory runtime.

Tasks:

- **K0 — Lab backend spike and decision record.** Measure native simulation
  vs Docker-network backend for CPU/RAM, startup, isolation and fidelity;
  record the decision in `docs/adr/0001-kraken-lab-backend.md` (create the
  ADR directory if needed) and state the default.
- **K1 — Topology and profile schema v2.** YAML/JSON schema for networks,
  subnets, virtual hosts, services, ports (for example SSH 2017), banners,
  credentials policy and assertions. Additive/versioned; unknown keys fail
  validation; no arbitrary scripting engine.
- **K2 — Multi-host and virtual network engine.** Create/start/stop isolated
  topologies; prevent decoys from reaching the host, Brain or the operator
  network by default; reject overlapping subnets; enforce resource caps and
  cleanup. Lab off by default; enablement is explicit from the Kraken UI.
- **K3 — Honeypot and red-team features.** Custom ports/services, per-host
  profiles, capture of attacker actions, evidence export, scenario
  assertions and repeatable runs. Keep default exposure internal; public
  exposure remains explicit lab-only.
- **K4 — UI and API.** Kraken screen shows lab state, topology, start/stop,
  resource use and warnings; API endpoints additive. Kraken templates use
  the shared design tokens.
- **K5 — Verification.** Tests for topology validation, isolation, port
  binding (including SSH 2017), multi-host scenarios, resource caps, cleanup
  and failure paths; evidence file with raw output. Standalone Kraken package
  works without Aegis.

## 8. Wave 8 — Full UI/UX rewrite

Goal: rebuild the whole console experience on a new visual and interaction
system, not a cosmetic pass.

Tasks:

- **X0 — Design audit and system.** New information architecture, navigation,
  colour system (dark/light, WCAG AA contrast), typography, spacing,
  density, states (loading, empty, error, permission denied), responsive
  breakpoints, shared tokens exported as JSON/TS.
- **X1 — Aegis console rebuild.** Rebuild the shell, dashboard, fleet,
  timeline, triage, search, rules, playbooks, deploy, users, settings, audit,
  Kraken wrapper and remaining kept screens. Keep keyboard paths, focus
  visibility, live regions and undo for destructive actions. No raw hex in
  components.
- **X2 — Kraken templates.** Rebuild Kraken's standalone UI on the same
  tokens; add lab topology/control views from Wave 7.
- **X3 — Screenshots, GIF and video.** Capture automatic screenshots and
  short GIFs of key flows; record a clean live demo video. Store under
  `docs/assets/demo/` with a README and capture commands; never use
  synthetic numbers in the demo.
- **X4 — Verification.** Playwright keyboard path per kept screen, contrast
  check, bundle chunk ≤ 250 kB gzipped, lint/typecheck/build green, mobile and
  desktop smoke; before/after measurements in `docs/benchmarks/5.0/ui-audit.md`.
- **Already landed before the rewrite (2026-12-19):** dedicated Firewall &
  DNS, Honeytokens, Packet Capture and OCSF Export screens, plus the Kraken
  Aegis-only callout, built on the shared tokens and roving-list pattern.
  Keep these screens in the X1 rebuild; live verification against the
  rebuilt stack remains part of X4.

## 9. Wave 9 — Delivery, documentation, final soak and 5.0.0 tag

Goal: ship packages that a professional can install and operate, with
evidence that matches the final tree.

Tasks:

- **D1 — Packages.** `aegis`, `kraken`, `aegis-suite` from one commit; include
  prebuilt OCI images for offline install; verify install, upgrade,
  uninstall, reinstall keeps agent identity, uninstall removes service,
  spool, firewall group and scheduled task without touching operator data.
  Signing preflight; pilot and production paths clearly labelled. Update
  `docs/PACKAGING.md`, `docs/RELEASES.md`, `UPGRADING.md` and the release
  checklist.
- **D2 — Documentation.** Update `docs/ARCHITECTURE.md`, `docs/DOCS_MAP.md`,
  `README.md`, `docs/OPERATIONS.md`, `docs/DEMO.md`, component pages and
  runbooks. Organise as in Nyx: topic documents, `docs/diagrams/` generated
  from `.drawio`, `docs/assets/demo/` for media. All commands either run or
  marked not runnable with the missing input.
- **D3 — Diagrams and demo.** Regenerate diagrams from source, add the new
  components (efficiency, scale, UEBA, Kraken lab, package flow), embed SVG,
  add screenshots/GIF/video.
- **D4 — Final security and cleanup pass.** Re-run WS-SA/WS-SK on the final
  tree (or an approved delta review), close Critical/High, rerun WS-C lint
  and `scripts/ws_check.sh c`.
- **D5 — Full soak.** Formal 7-day RC soak on a dedicated host; continuous
  regression soak; long load soak at 100 hosts / 5,000 ev/s; agent 24 h idle
  and burst soak; package clean-host lifecycle; record `soak-7d.md`,
  `scale-100x5000.md`, `consumption.md` and a final weekly report. No merges
  during the formal soak; sampling gaps reject the run.
- **D6 — Gate and tag.** 20 consecutive green gate dispatches; tag run green
  first attempt; `verify_release_signatures.py --tag v5.0.0`; release smoke
  and bundle selftest on published assets; gatekeeper writes final
  `CHANGELOG.md` and release notes with proven / not proven / operator input
  / not-allowed claims.

## 10. Execution order and checkpoints

```
Wave 3 closure (3A–3D; 3E evidence as available)
        ↓
Wave 4 efficiency + Wave 5 scalability (benchmark first; Redis Streams/K8s only on trigger)
        ↓
Wave 6 UEBA (real corpus required for final claim)
        ↓
Wave 7 Kraken lab + Wave 8 UI/UX rewrite
        ↓
Wave 9 prebuilt-image packages, docs/demo, final audits, RC soak, tag 5.0.0
```

Checkpoints:

1. After Wave 3 closure: `bash scripts/ws_check.sh d p q`, agent tests, Brain
   tests both platforms, Kraken tests, frontend build; audit reports merged.
2. After Wave 4: before/after consumption files with raw output; targets met
   or miss named.
3. After Wave 5: 100 hosts / 5,000 ev/s benchmark with raw output; Redis
   Streams decision file states add/not add with proof; HA drill recorded.
4. After Wave 6: real corpus checksum and per-host/day metrics; no claim
   without real corpus.
5. After Wave 7: native-vs-Docker decision ADR; isolation tests; Kraken
   standalone package verification.
6. After Wave 8: Playwright, contrast, bundle numbers; screenshots/GIF/video
   in `docs/assets/demo/`.
7. Wave 9: RC image, 7-day soak, gate series, tag.

## 11. Stop conditions and honest limits

- External inputs still required: operator signing keys (P4), elevated
  Windows host for upgrade (P5), second host / managed DB+Redis (P6),
  `pg_stat_statements` (P7), real UEBA corpus, live pfsense/AWS endpoints,
  OpenWrt hardware, MDM tenant, elevated hosts for live policy/capture.
- No claim of production detection rate without the real corpus checksum.
- No `exactly-once`, no "HA proven" beyond the drilled topology, no
  compression of the 7-day soak, no test-signed MSI in a production release.
- If a benchmark shows Redis Streams or Kubernetes is not needed, do not add
  it; record the decision and the raw numbers.
- A change that needs a frozen contract C1–C11 change is a separate PR with
  all consumers updated; not a side effect of another task.

## 12. Progress log (local work on `5.0/w3-closure`)

- **2026-12-18 — Windows test portability (WS-Q/CI):** fixed
  `aegis-brain/tests/test_policy_providers.py` to use
  `tempfile.gettempdir()` instead of hard-coded `/tmp`; targeted test passes
  on Windows.
- **2026-12-18 — WS-SA provisional finding SA-01 (Medium, fixed in working
  tree):** the A7 syslog listener had a bounded global queue but no
  per-source limit, so one spoofable UDP source could fill `MAX_QUEUE` and
  drop events from every sender. Added a bounded per-IP token bucket
  (`SYSLOG_RATE_LIMIT_PER_MIN`, default 600/min, 0 disables it; max 4,096
  buckets), a `rate_limited` counter, compose/env wiring and tests. Targeted
  tests: 19 passed, 1 skipped. This does not close WS-SA: the full read of
  the remaining checklist surfaces is still in progress.
- **Checked and rejected as a finding:** `X-Forwarded-For` first-IP parsing
  in `rate_limit.py` is safe for the shipped Caddy topology because Caddy
  ignores incoming `X-Forwarded-*` values by default and sets its own
  (no `trusted_proxies` configured in `Caddyfile`).
- **2026-12-18 — WS-P P2 (partial):** added
  `scripts/verify_release_signatures.py` (`--tag` via `gh release download`
  or `--dir`) checking LF-only `SHA256SUMS.txt`, cosign keyless bundle
  identity, package sidecar hashes/modes, production MSI timestamp,
  `gpg --batch --verify` for production deb/rpm, and explicit
  `PILOT_SIGNING.txt` handling (`--allow-pilot`). Added 8 unit tests
  including the corrupted-`SHA256SUMS.txt` negative case; wired tests into
  `scripts/ws_check.sh p` and `ci.yml`. P2 remains partially open because
  the positive production path cannot be executed until P4 secrets exist and
  the packaging/release preflight wiring still needs review (production jobs
  already call `signing_preflight.py`).
- **2026-12-18 — WS-C CL3 inventory:** added
  `docs/PLAN_5.0/W3-cleanup-inventory.md` for `dist/`, `release/`, `.tmp/`,
  the named stray Caddy files (absent; actual empty `aegis-brain/app;C`
  directory exists) and local `*.bak`/env backups. Inventory only; no files
  deleted. Frontend `oxlint` is already 0 warnings / 0 errors.
- **2026-12-18 — CI flake fix:** PR #50 Windows agent job hit the 20 s
  `ExecRunner` cold-start timeout in `TestLiveAuthenticodeOnSystemBinary`
  (PowerShell exited 1 at 20.01 s). Gave both live platform tests an
  explicit 60 s context deadline; local Windows run passes in 1.5 s.
- **2026-12-18 — Wave 3 closure pass (working tree on `5.0/w3-closure`):**
  - WS-SA/WS-SK reports finalised with findings/dispositions/executive
    summaries; SK-02 High stored XSS fixed in `report_pro.py` with required
    escaping/safe colours and regression test; SK-01 Medium compose exposure
    fixed to loopback default; YouTrack CSV export extended and parsed by the
    existing dry-run importer. Kraken unit suite 156 passed; Brain suite 728
    passed, 277 skipped.
  - WS-P: P1 commit SHA in PILOT_SIGNING.txt and release body; P4 asset table
    in `docs/RELEASES.md`; P5 armv7 ipk build added (execution
    `not executed`, no device); P6 `docs/RELEASE_CHECKLIST_5.0.md` created;
    P7/P8 evidenced honestly with open host inputs; bundle selftest passed.
  - WS-C: `pyproject.toml` ruff baseline added; Brain/Kraken lint clean;
    duplicate Telegram severity map unified on C2 core; frontend lint 0/0;
    cleanup inventory remains inventory-only (no deletion).
  - WS-Q: evidence files `syslog.md`, `spool.md`, `soak-7d.md`,
    `consumption.md`, `scale-100x5000.md` and weekly report 2026-12-18
    created; `scripts/ap127_evidence.py` + 4 tests added; lab-only gate raw
    output committed; `ws_check.sh d p q c` -> 9 ok, 0 failed, 1 skipped.
  - Wave 3 code closure is complete; external-input items (P4 secrets,
    elevated clean host, managed DB/Redis, OpenWrt devices, real corpus,
    formal soak wall clock) remain named blocks for the final RC/tag.
- **2026-12-18 — Wave 3 live integration and red-team closure (`5.0/w3-closure`, PR #50):**
  - Ephemeral stack `aegis-w3` (dedicated ports/volumes, no change to the
    existing `aegis` stack): all services healthy, Caddy health checks 200,
    API smoke 21/21 ALL PASS, Playwright 38 passed / 1 skipped (OIDC SSO not
    configured), live red-team 10/10.
  - Found and fixed two live defects: (1) Brain rejected the dedicated
    `KRAKEN_INGEST_KEY` generated by setup/env, so Kraken outbox delivery
    returned 403; Brain now accepts it restricted to `source=kraken` +
    `kraken:write`, and compose passes it to Brain. (2) Report HTML loaded
    Tailwind from `cdn.tailwindcss.com` and used inline script/onclick (blocked
    by Caddy CSP); replaced with same-origin `report.css`/`js/report.js`, no
    external URLs or inline scripts/handlers (SK-03 Low fixed).
  - Red-team results: SA-01 20 UDP datagrams at limit 5 → 5 stored, 15
    dropped; SK-02 title/country/city payloads escaped, Chromium dialogs=0,
    inlineHandlers=0, unauthenticated report 401; ingest auth 401/403/401/403/422;
    tokens: missing 401, invalid key 403, bad HMAC 401, wrong source 403, valid
    HMAC+key reaches validation 422. Raw: `docs/benchmarks/5.0/raw/w3-live-redteam-2026-12-18.txt`,
    `raw/w3-live-report-browser-2026-12-18.txt`.
  - Final local checks: Brain integration suite **1003 passed, 7 skipped**;
    Kraken unit **157 passed**; `ws_check.sh d p q c` → 9 ok, 0 failed, 1 skipped;
    live report Chromium check `external=0 failed=0 pageErrors=0`.
- **2026-12-18 — Wave 4 (`5.0/w4-efficiency`):**
  - E1 Kraken activation implemented: internal `aegis-kraken-control`
    allowlist controller (fixed sensors/RDP/broker names, internal network,
    shared key, non-root/caps dropped, 128m/0.15 CPU/64 PIDs configurable),
    Kraken `GET/POST /api/v1/activation` (user GET/admin POST), dashboard
    panel with declared cost dialog, packaging default core+control only
    (`kraken-up.sh` create-all/start-core, Windows `ak.ps1` core-only start),
    Compose limits check updated. Fixed live timeout/race defect found during
    stop (parallel transitions + lock + 25 s client timeout).
  - Live evidence: API 11/11 PASS, Chromium UI 14/14 PASS; `docker stats` for
    off/sensors/lab Kraken containers recorded in
    `docs/benchmarks/5.0/consumption.md` and `raw/w4-consumption-live.txt`
    (off 317.66 MiB, sensors 397.99 MiB, lab 443.57 MiB sum; no service over
    cap). Full checks: Brain 1003 passed/7 skipped, Kraken 165 passed,
    packaging 10 passed, `ws_check.sh d p q c` 9 ok/1 skipped, `u p` 8 ok,
    agent `go test -count=1 ./...` exit 0, Playwright Kraken 2 passed,
    frontend build exit 0 (largest gzip chunk 114.56 kB).
  - Open honest limits: quiet-host combined ≤800 MB/≤3% CPU pair, 1-hour
    battery, Linux agent CPU, agent ≤60 MB RSS idle (active host sample
    192.9 MiB WS), full packaged install/upgrade on a clean host.
- **2026-12-18 — Wave 5 S0 observer, restore drill and parallel checks (`5.0/integration-w3-w4`):**
  - Added `scripts/scale_observe.py` + 6 tests (read-only container/PostgreSQL/
    `pg_stat_statements`/Redis/disk/spool/Brain sampler, JSONL + summary,
    `--require-pg-stat-statements` exit 3); fixed `bench_ingest.py` `/metrics`
    scrape to send `--host-header`; combined script/soak tests **18 passed**;
    both dry-runs exit 0; no load sent to `aegis-w3`. Scale docs updated with
    combined run commands and S1/S2/S4 decision record (not triggered until
    measured).
  - Q4 encrypted restore drill passed in a disposable `postgres:16-alpine`
    container: DB and PKI restore both passed (raw
    `docs/benchmarks/5.0/raw/q4-restore-drill-2026-12-18.txt`,
    `raw/q4-dr-drill-2026-12-18.json`); multi-host failover remains blocked on
    2+ hosts/managed services. P5/P7 local Linux package lifecycle referenced
    (81 checks, 0 failed); Windows MSI/real boot still blocked.
  - Parallel checks during the soak: Brain **1003 passed, 7 skipped**; agent
    `go test -count=1 ./...` exit 0; frontend lint/tsc/build exit 0. Soak
    latest sample 18:11:59 UTC: healthy, 43510 accepted/heartbeat/reports,
    0 errors, 0 lost; final pending (~22:59 UTC).
- **2026-12-19 — Soak failure/fix/rerun, ramp, efficiency, UAC checks and policy UI (`5.0/integration-w3-w4`):**
  - Attempt `2026-12-18-6h2` failed: host suspended ~12 h after last sample
    20:24:46 UTC; report `passed=false`, `elapsed_s=56386.7` vs 21600,
    `errors=20`, 42 samples, `lost_delta=0`, `health_failures=0`; raw committed.
    `scripts/soak_7d.py` closes the trailing gap and checks elapsed vs
    requested; tests pass (13 tool tests incl. bench). Rerun `2026-12-19-6h3`
    **passed**: 20 agents, 71 samples, started 09:34:54 UTC / finished
    15:34:56 UTC, `elapsed_s=21602.0`, `max_gap_s=0.0`, all healthy, lost 0,
    errors 0, enroll_fail 0, duplicates 0, accepted=heartbeat=reports 210116;
    Brain RSS max 157,915,545 B (+25.0 MB), stack per-container max sum
    496.5 MB (max sample sum 486.1 MB) below 800 MB; raw JSONL + report
    committed; lid AC restored and verified `ACSettingIndex=2`; this is a
    6 h confirmation on the dev host, not the formal seven-day RC gate.
  - 20-host exploratory ramp: achieved 199.98/433.10/394.93/413.59 ev/s at
    200/500/1000/2000; Brain CPU max 101.82% (1.0 cap), Postgres 23.87%,
    Redis 13.32%; bottleneck Brain CPU; saturation ~400 ev/s; raw
    `raw/scale-ramp-2026-12-19/`; added `--min-achieved-ratio` 0.98 gate.
  - Idle tuning pair: 536.59 -> 373.58 MiB max, 3.624% -> 2.682% one-core
    (host 0.453% -> 0.335%), Brain 279.60 -> 121.40 MiB; default
    `BRAIN_WORKERS=1` + pure-Python anomaly engine; container anomaly test
    passed; raw `raw/w5-efficiency-before.txt`/`-after.txt`; throughput on
    final config not measured.
  - UAC: ETW burst 50/50 created+exited, 50 PIDs, 301 events, 6503 ms
    (raw `raw/etw-burst-2026-12-19.*`); test-signed MSI 5.0.0 upgrade over
    4.3.0 `msiexec_exit=0`, exe version 5.0.0, service Running, identity
    files preserved (raw `raw/w5-windows-msi-upgrade-2026-12-19.txt`).
  - Firewall & DNS console page added (`NetworkPolicy.tsx`): rule proposal,
    dry-run, approve/apply/rollback (admin), device status, flows/DNS table
    with Dst/Src/DNS prefill; lint 0/0 (50 files), tsc/bld exit 0, Playwright
    policy keyboard test 2 passed (setup + path), live read-only API check
    rules `[]`, flows count 100, 0 errors; docs `network-policy.md` §2.8 and
    `ui-audit.md` updated.
  - Battery estimate and UEBA public dataset options recorded (`consumption.md`,
    above §6); 1 h unplug and operator corpus authorization remain open.
  - External detection-quality replay added: `scripts/build_real_detection_corpus.py`
    (Nextron evtx-baseline v0.8.5 win7-x86 + OTRF Security-Datasets, pinned
    commit/sha256 manifest `raw/detection-quality-real-sources.json`),
    `scripts/detection_quality_corpus.py` extended with F1/MCC/FNR/specificity,
    severity, per-rule precision/FP share, scenario and host-day breakdown,
    `--no-results`. Corpus 2,099 rows (596 benign, 1,503 malicious, 105
    scenarios, sha256 `d8dd8f83…`). First run exposed FPs; rule fixes (wmic
    dual-use, System32 interpreters, quoted-path discovery/OpenAs rundll32) +
    regression tests (169 passed). After fixes: TP 106, FN 1,397, FP 27, TN
    569, recall 0.0705, FPR 0.0453, precision 0.7970, F1 0.1296, MCC 0.0467,
    scenarios 71/105; gate fails recall (expected). Raw report
    `raw/detection-quality-real-v1.json`; doc `detection-quality-real.md`;
    lab corpus gate still exits 0 on all three splits. Not a production claim.
  - Kubernetes decision record `kubernetes-vs-compose.md`: no K8s bundle now,
    Compose remains default; 100 hosts / 5,000 ev/s implies ~13 Brain replicas
    at measured ~400 ev/s per 1.0 CPU; K8s runtime untested (no cluster).
  - Free signing guide `docs/FIRMA_GRATIS.txt` added (GPG, self-signed PFX,
    cosign keyless, preflight, portfolio checklist); no secrets generated in
    the repository; `secrets/` ignored.

## 13. Operator decisions (2026-12-23)

- **Kraken order remains:** security and realism, then red-team lab, then
  distribution and tests. Keep the default install light and the lab off until
  explicitly enabled.
- **No new product-in-product expansion in 5.0.** Aegis Total remains the
  Brain's static analyzer (it was not removed; the UI cleanup removed VaultX and
  ReleaseTour). Kraken keeps bounded capabilities: honeypot sensors, native lab
  and file analysis with optional external CAPEv2 detonation. Do not merge
  these into a second all-purpose product; close and harden the existing ones
  first.
- **advanced profiles scope:** time machine and context, scale/HA, air-gapped/tactical
  support; UEBA/ML remains excluded. Air-gapped means offline install and
  operation with no Internet dependency (bundles, prebuilt images, local
  assets, signed offline updates). Tactical means a portable or intermittent
  edge deployment with local store-and-forward and sync when connectivity
  returns; it is a deployment profile, not a separate product.
- **Kubernetes:** the Helm chart stays optional; a real 3-node cluster test is
  required, with deploy/use documentation, after the formal soak ends
  (`2026-12-28T12:24:34Z`) and with sufficient RAM.
- **Tests:** add coverage and remove mocks where a real backend/fixture can
  run; never weaken assertions or hide failures.
- **Kraken UX defects:** access token expiry without refresh, unclear tab
  name and missing brand icons for Aegis and Kraken are tracked and fixed in
  the same pass as this decision record.
- **Parallel sessions:** each Freebuff instance gets its own worktree, branch,
  write scope and ports; the live stack has one owner. The operator keeps the
  local operating guide outside version control.
