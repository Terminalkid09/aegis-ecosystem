# Advanced profiles closure: Time Machine, context, scale/HA, air-gapped and tactical

Date: 2026-12-23. Branch: `5.0/integration-w3-w4` (HEAD during closure:
`2c1eabb` plus the advanced profiles docs/helper work). Lab host: Windows 10.0.26300 with
Docker Desktop and WSL2; not production hardware. Raw evidence:
[`raw/advanced-profiles-2026-12-23/`](raw/advanced-profiles-2026-12-23/README.md).

This is the consolidated evidence file for the advanced profiles stream. It covers four
areas: Time Machine/context, scale/HA, and the air-gapped and tactical
profiles. Each area keeps its own limits; no area is upgraded into a claim it
did not measure.

## 1. Time Machine and time-scoped AI context

Implementation commit `2c1eabb` (`feat(timemachine): add time machine replay and
time-scoped AI context`):

- Backend: `app/services/time_machine.py`, `app/api/v1/time_machine.py`,
  router `/api/v1/time-machine`; timeline `since`/`until` support;
  `app/services/ai_context.py`; `app/api/v1/ai.py`.
- Frontend: `src/components/pages/TimeMachine.tsx`, navigation entry
  `Time Machine`, store handoff, `timeMachineAPI`, AI Chat chip and payload,
  `e2e/time-machine.spec.ts`, updated `e2e/pages.spec.ts`.

### Behaviour

`GET /api/v1/time-machine` replays a **closed read-only window**
`[at - minutes, at]`. Default `at` is now, default window is 30 minutes,
`minutes` is bounded to 1–1440 and `limit` to 1–500; `at` more than 5 minutes
in the future is rejected with HTTP 422. It returns window bounds, per-source
totals and window events without mutating data. Current row fields such as
`is_resolved` and `status` are returned as their current database values, not
as a historical snapshot; the UI states this next to the replay controls.

AI Chat accepts optional `context_at` (ISO-8601) and `context_minutes`
(1–1440): the context is built for the same closed window, includes
`window_start`/`window_end` in the context header and is audited. No database
migration was added; there is no rollback or historical snapshot engine.

### Checks (exit 0)

- Focused backend tests with disposable PostgreSQL and Redis: `19 passed`,
  including `test_time_machine.py`, `test_timeline.py`,
  `test_ai_context.py` and `integration/test_ai_context.py`. Ruff on the
  changed files passed.
- Frontend `npm run lint` (0 warnings/errors) and `npm run build` passed.
- Live on the `aegis-w3` stack after rebuilding and recreating only Brain and
  frontend (rollback tags
  `aegis-w3-aegis-brain:rollback-20261223-pre-profiles` and
  `aegis-w3-aegis-frontend:rollback-20261223-pre-profiles`):
  `GET /api/v1/time-machine?minutes=1440&limit=5` returned HTTP 200 with totals
  `alerts=21, incidents=1, telemetry=353, flows=721, total=1096`.
- Playwright live against `https://aegis.local:18443`:
  `npx playwright test e2e/time-machine.spec.ts e2e/pages.spec.ts` ->
  **5 passed** (real Time Machine page, AI Chat handoff, every page renders).
- Screenshot: [`raw/advanced-profiles-2026-12-23/time-machine-w3.png`](raw/advanced-profiles-2026-12-23/time-machine-w3.png)
  (real database, list/detail and flow table while events are present).

### Limits

- Replay is not a historical state reconstruction: changing a row after the
  window does not change the replay label or make old field values reappear.
- No battery, production-scale retention window or non-lab browser matrix was
  measured for this page.
- AI answers still depend on the configured provider; the context building and
  audit were verified, not a live external LLM answer in the air-gapped drill
  (`AI_PROVIDER=disabled` there).

## 2. Scale and HA status

Already committed evidence, consolidated here without re-running:

- **60-minute 100 hosts / 5,000 ev/s gate (single dedicated VM, PASS):**
  `docs/benchmarks/5.0/scale-100x5000.md` — 17,693,200 accepted of 18,000,000
  planned, **4,914.5 ev/s (98.29%)**, 0 rejected/duplicates/errors, p95
  **342 ms**, `passed=true`, 245 observer samples, 0 health failures; raw
  [`raw/scale-100x5000-2026-12-20/`](raw/scale-100x5000-2026-12-20/).
  Limits: single QEMU/KVM VM inside WSL2, local containers, not bare metal or
  managed PostgreSQL/Redis, no multi-host HA during the run.
- **WSL two-namespace failover drill (PASS):**
  `docs/benchmarks/5.0/wsl-multihost.md` — two network namespaces on one WSL2
  kernel with real PostgreSQL 19 primary/standby, Redis 7 master/replica plus
  3 Sentinels and two native Brain replicas behind VIPs; product drill
  `scripts/multi_host_failure_drill.sh --yes` exit 0; PostgreSQL
  `primary replica` -> `unknown primary`, Redis Sentinel
  `172.28.10.11:6379` -> `172.28.10.12:6379`, both Brain JSON `ready`,
  `aegis_events_lost_total` 0 -> 0, probe loss 0, script-level RTO 3 s,
  post-failover writes succeeded; exact restore check all booleans true; raw
  [`raw/w3-multihost-2026-12-23/`](raw/w3-multihost-2026-12-23/README.md).
  Limits: two namespaces on one WSL2 kernel/host, not independent physical
  hosts, managed services, node power loss or network partition; HTTP on an
  isolated bridge, no production TLS/mTLS.
- **Kubernetes 3-node:** the Helm chart is documented in
  [`k8s-helm.md`](k8s-helm.md) and `docs/KUBERNETES_HA.md`, but a real 3-node
  cluster install/failover test is **blocked** until the formal seven-day soak
  ends (`2026-12-28T12:24:34Z`) with sufficient RAM. No 3-node K8s claim is
  made here.

## 3. Air-gapped and tactical profiles

Full operator guide and limits: [`../../AIRGAPPED_TACTICAL.md`](../../AIRGAPPED_TACTICAL.md).
Summary of the 2026-12-23 drills:

- **Air-gapped Compose bundle:** `deploy/airgap/offline-images.sh` seals the
  locally present images resolved by `docker compose config --images`, writes
  `.sha256` and `.images.txt` sidecars, verifies before load and checks loaded
  references. Drill: 4 images (Brain, frontend, PostgreSQL 16, Redis 7) in a
  `393,230,022`-byte gzipped archive, SHA-256
  `047576285e826b126638007ed2d94e15833ea0bab5d1d8a61122c6049c6ac03d`;
  tamper rejected; aliases removed then restored by `load` (4 references).
  Compose started with `--no-build --pull never` on an `Internal=true` network.
  Brain egress checks failed (`Network is unreachable` to `1.1.1.1:443`,
  name-resolution failure to `example.com`); UI via a local-only gateway
  returned 200 and Playwright rendered Time Machine with only
  `127.0.0.1:28080` as request host and no failed responses after login.
  Raw [`raw/advanced-profiles-2026-12-23/airgap.txt`](raw/advanced-profiles-2026-12-23/airgap.txt).
- **Tactical store-and-forward:** static Linux/amd64 agent (12,951,889 bytes,
  SHA-256 `eba3247e9fd02dc3d6802dbd047533b9948fc6bc1353be62f81ca510ce7fb5c7`)
  enrolled as `tactical-edge-01` on a disposable PostgreSQL/Redis/Brain/agent
  internal network. Brain stopped `11:02:27Z`–`11:02:41Z`: agent running,
  Brain stopped, telemetry count 59 at both samples, spool file 4,411 bytes.
  Brain restarted healthy: telemetry count 79, spool 0 bytes, 7 replayed
  samples with timestamps inside the outage window. Raw
  [`raw/advanced-profiles-2026-12-23/tactical.txt`](raw/advanced-profiles-2026-12-23/tactical.txt).

### Limits

- Air-gapped archive drill used the four-image subset (no Caddy/dnsmasq/Kraken
  in that archive; the helper default covers those core services when saving
  the root Compose file). No physical disconnected host, no Windows MSI/Debian
  offline package install, no production TLS.
- Server packages still do not embed prebuilt OCI images; packaging workflow
  for package-embedded offline images remains open.
- Tactical drill restarted Brain, not the agent; the agent stayed alive during
  the outage. Agent crash/restart while disconnected, spool cap, field radio
  links and battery/power loss were not tested.
- Lab host is Windows/Docker Desktop; no managed PostgreSQL/Redis or
  independent second physical host.
