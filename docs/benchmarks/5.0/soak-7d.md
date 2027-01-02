# Soak — 6 h confirmation runs and seven-day RC release gate

## 6 h confirmation soak — attempt 2026-12-18 (tag `2026-12-18-6h2`): FAILED

date: 2026-12-18 (started 16:55:19 UTC; final evaluation 2026-12-19 08:35:06 UTC)
commit: `a28f852` on `5.0/integration-w3-w4` (soak started after this commit)
image tag: local `aegis-w3` stack; 10 core containers, no rebuild or restart during the run
host: Windows 11 dev laptop, Docker Desktop/WSL2; not a quiet dedicated host
preflight: 20-agent 95 s run **passed** (`raw/soak-6h-preflight20.json`; see the 2026-12-18 report)

command:
```bash
python scripts/soak_7d.py --agents 20 --duration 6h --sample-interval 300 \
  --base http://127.0.0.1:18000 --out-dir docs/benchmarks/5.0/raw/soak-6h \
  --containers aegis-w3-brain,aegis-w3-caddy,aegis-w3-dnsmasq,aegis-w3-frontend,aegis-w3-kraken,aegis-w3-kraken-control,aegis-w3-kraken-db,aegis-w3-kraken-redis,aegis-w3-postgres,aegis-w3-redis \
  --require-docker --tag 2026-12-18-6h2
```
raw output: `docs/benchmarks/5.0/raw/soak-6h/soak-2026-12-18-6h2.jsonl` (42 samples) and final report `docs/benchmarks/5.0/raw/soak-6h/soak-2026-12-18-6h2.json`, both committed on 2026-12-19.

result: **failed** (`passed=false`):
- started 2026-12-18 16:55:19 UTC; last sample at 20:24:46 UTC (elapsed 12560.5 s, `healthy=true`);
- the host laptop suspended for about 12 h after the last sample, so no samples were written for the rest of the window;
- final report: `elapsed_s=56386.7` vs `requested_duration_s=21600`, `samples=42`, `errors=20`, `failures=["HTTP errors: 20"]`, `accepted=heartbeat=reports=122256`, `duplicates=0`, `enroll_fail=0`, `lost_delta=0`, `health_failures=0`, `max_rss_growth_mb=128.0`;
- the old runner reported `continuity_gaps_s=[]` and `max_gap_s=0.0` because it only checked gaps between samples, not the gap after the last sample; it also did not reject the elapsed-time overrun (`56386.7 s` vs `21600 s`).
- All recorded samples were healthy and the stack lost 0 events; the run is still failed because a host suspend is a sampling gap and the wall clock no longer matches the requested 6 h.

runner fix (2026-12-19, `scripts/soak_7d.py`):
- `continuity_gaps(..., end_time)` closes the gap from the last sample to the end of the run and returns it as a gap when larger than the allowed sample interval;
- `evaluate` checks `elapsed_s` against `requested_duration_s` and rejects an early exit or a wall-clock overrun;
- the report includes `sample_interval_s`;
- regression tests in `scripts/tests/test_soak_7d.py` cover the trailing gap, overrun and early exit. Combined tool test run: `.venv315/Scripts/python.exe -m pytest scripts/tests/test_bench_ingest_scale.py scripts/tests/test_soak_7d.py -q` -> **13 passed** (9 bench + 4 soak).

does not prove: nothing about the stack's stability. The attempt is kept as a failed run and its raw files are committed so the gap-detection fix has evidence.

## 6 h confirmation soak — rerun 2026-12-19 (tag `2026-12-19-6h3`): PASSED

date: 2026-12-19, started 09:34:54 UTC, finished 15:34:56 UTC (elapsed 21,602.0 s vs 21,600 requested)
commit: local `5.0/integration-w3-w4` working tree with the 2026-12-19 efficiency tuning (Brain one worker, no numpy); 10 core containers
host: same Windows 11 dev laptop, Docker Desktop/WSL2; not a dedicated quiet host
command:
```bash
python scripts/soak_7d.py --agents 20 --duration 6h --sample-interval 300 \
  --base http://127.0.0.1:18000 --out-dir docs/benchmarks/5.0/raw/soak-6h \
  --containers aegis-w3-brain,aegis-w3-caddy,aegis-w3-dnsmasq,aegis-w3-frontend,aegis-w3-kraken,aegis-w3-kraken-control,aegis-w3-kraken-db,aegis-w3-kraken-redis,aegis-w3-postgres,aegis-w3-redis \
  --require-docker --tag 2026-12-19-6h3
```
raw output: `docs/benchmarks/5.0/raw/soak-6h/soak-2026-12-19-6h3.jsonl` (71 samples) and final report `docs/benchmarks/5.0/raw/soak-6h/soak-2026-12-19-6h3.json`, committed together after the run.

result: **passed** (`passed=true`, `failures=[]`):
- start `2026-12-19T09:34:54.118354+00:00`, finish `2026-12-19T15:34:56.169830+00:00`; `elapsed_s=21602.0`, `monotonic_elapsed_s=21602.0`, `max_gap_s=0.0`, `sleep_guard=true`, `require_continuous=true`;
- 20 agents, 71 samples, all `healthy=true`, all `lost=0`; `accepted=heartbeat=reports=210116`, `duplicates=0`, `enroll_fail=0`, `errors=0`; `lost_before=0`, `lost_after=0`, `lost_delta=0`, `health_failures=0`;
- RSS first-to-max per container: Brain 131,701,145 → 157,915,545 B (+25.0 MB), Redis +29.95 MB, PostgreSQL +16.18 MB, Kraken control +6.73 MB, others ≤0.33 MB; `rss_growth_mb` max observed 29.95 MB per container, below the 128.0 MB limit (`max_rss_growth_mb=128.0` is the limit; `rss_growth_mb` holds the measured values);
- stack RSS first sample sum 413.9 MB, per-container maximum sum 496.5 MB (max single contemporaneous sample sum 486.1 MB); stays below the ≤800 MB idle target; the stack was running the 20-agent soak load, not idle.

The AC lid-close action was temporarily set to `0` (do nothing) so the laptop did not sleep with the lid closed during the run; original value is `2` (`.tmp/lid-original.txt`). It was restored after the run with elevated `.tmp/restore_lid.ps1`; verified `ACSettingIndex=2`.

does not prove: production stability, a dedicated-host result, or the formal seven-day RC soak gate; it is a 6 h confirmation on the dev laptop.

## Seven-day soak — RC release gate

date: not started
commit: to be frozen RC
image tag: to be frozen RC digest
host: dedicated host with `scripts/soak_7d.py` and gap detection
command (after the RC is frozen):
```bash
python scripts/soak_7d.py --agents <N> --duration 7d --sample-interval 300 \
  --base <brain-url> --out-dir docs/benchmarks/5.0/raw/soak-7d \
  --containers <same 10 container names, comma-separated> \
  --require-docker --tag <rc-tag>
```
raw output: not produced
result: **not executed** — wall clock has not started. The formal soak runs on the frozen 5.0.0 RC in Wave 9 after code freeze; it is never compressed or simulated by a short run. The 6 h confirmation runs above are separate evidence and do not replace this gate.
does not prove: nothing yet. Missing inputs: frozen RC commit/image and a dedicated host with no deployments during the seven days. Continuous regression soak (`scripts/pilot_soak.py`) and the short gate dispatches are separate evidence and do not replace this file.

## Seven-day soak — attempt `2026-12-20-7d-rc` (FAILED / NOT VERIFIABLE)

date: started 2026-12-21T12:24:34Z; finishes 2026-12-28T12:24:34Z
branch: 5.0/integration-w3-w4 working tree
host: dedicated QEMU/KVM VM `aegis-gate` (8 vCPU, 7168 MB RAM) inside WSL2 Ubuntu 24.04; full Compose stack with Caddy TLS, Brain, PostgreSQL 16, Redis 7, frontend, dnsmasq
command (running inside the VM as user `aegis`):
```bash
AGENT_ENROLL_KEY=... python3 soak_7d.py --agents 20 --duration 7d \
  --sample-interval 300 --base http://127.0.0.1:8000 \
  --out-dir /opt/aegis/soak-7d \
  --containers aegis-brain,aegis-postgres,aegis-redis,aegis-caddy,aegis-frontend,aegis-dnsmasq \
  --require-docker --tag 2026-12-20-7d-rc
```
raw output: in the VM at `/opt/aegis/soak-7d/soak-2026-12-20-7d-rc.jsonl` (samples every 300 s) and final report `/opt/aegis/soak-7d/soak-2026-12-20-7d-rc.json`; first sample copied to `docs/benchmarks/5.0/raw/soak-7d-2026-12-20/soak-samples-start.jsonl`.
result: **failed / not verifiable** — on 2026-12-28 the VM was off, no qemu/soak process was running, `/root/vm/gate.pid` was stale (23072), and no final JSON report existed. The recovered JSONL `/opt/aegis/soak-7d/soak-2026-12-20-7d-rc.jsonl` (copied out as `.tmp/archive/soak-2026-12-20-7d-rc.jsonl`) has only 88 samples: first `2026-12-21T12:24:34Z` at elapsed 0 s (stats 20/20/20, errors 0, lost 0), last `2026-12-22T13:35:17Z` at elapsed 26,287.2 s of 604,800 s (~7.3 h), 253,168 reports accepted, 6 HTTP errors starting `2026-12-21T18:42:14Z` (13 samples with cumulative errors=6), lost 0, duplicates 0, enroll_fail 0. The process stopped after ~7.3 h; the scheduled end `2026-12-28T12:24:34Z` passed without a report. No PASS; the 7 real days were not completed. The first-sample copy remains in `docs/benchmarks/5.0/raw/soak-7d-2026-12-20/`.
notes: The host laptop/WSL must stay on and must not suspend for the full seven days; a suspend fails the continuity/elapsed checks by design. The previous VM disk is left untouched until the new attempt is prepared.

## Seven-day soak — attempt `2026-12-28-7d-rc2` (PREPARED, not started)

date: prepared 2026-12-28; wall-clock start to be recorded when the runner starts
commit (frozen RC): `f9e1d36f4400b1bbdba85e2bdf639794f82f9bb4` on `dev` (includes Pillow guard `63fffec`, verified remote updater `f9e1d36`, Brain OTA artifact/version validation; docs-only commits after the freeze do not change runtime images)
target: dedicated QEMU/KVM VM `aegis-gate` (8 vCPU, 8192 MB RAM, aegis-gate qcow2 100G) inside WSL2 Ubuntu 24.04; Compose stack with Brain, PostgreSQL 16, Redis 7, Caddy TLS, frontend, dnsmasq and the other core services
base URL: `http://127.0.0.1:8000` inside the VM (Brain health/ingest/telemetry API)
load: 20 synthetic enrolled agents (`scripts/soak_7d.py`, using `pilot_soak.py`)
duration: `7d` = 604,800 s of real wall clock; not compressible; no PASS before the final report
sample interval: 300 s; readiness, server lost-event delta, HTTP error counters, enrollment failures, heartbeats and reports are sampled; RSS is sampled for the named Compose containers every interval
command (to run inside the VM as user `aegis` from the RC checkout):
```bash
AGENT_ENROLL_KEY=... python3 scripts/soak_7d.py --agents 20 --duration 7d \
  --sample-interval 300 --base http://127.0.0.1:8000 \
  --out-dir /opt/aegis/soak-7d \
  --containers aegis-brain,aegis-postgres,aegis-redis,aegis-caddy,aegis-frontend,aegis-dnsmasq \
  --require-docker --tag 2026-12-28-7d-rc2
```
pass thresholds (enforced by `scripts/soak_7d.py` `evaluate`): `passed=true`, `failures=[]`; `enroll_fail=0`; `reports>=1` and `accepted>=1`; `heartbeat>=1`; `errors=0`; `lost_delta=0`; `health_failures=0`; no continuity gap > max(2 * 300 s, 330 s) including the tail after the last sample; `elapsed_s` within 604,800 s - 150 s and + 600 s (no early exit, no overrun); per-container RSS growth from first to maximum sample <= 128.0 MiB.
monitoring and logs: runner writes `/opt/aegis/soak-7d/soak-2026-12-28-7d-rc2.jsonl` (one sample per 300 s) and the final `/opt/aegis/soak-7d/soak-2026-12-28-7d-rc2.json`; additionally record VM serial log `/root/vm/gate-serial.log` and `docker ps`/health counters at start and during checks; copy raw JSONL/JSON into git only after completion.
failure management: any sample with HTTP error, readiness failure, lost delta != 0, missing Docker RSS, or gap > 330 s fails the run; a VM stop, WSL suspend, host reboot or container restart is recorded as a failed attempt (never patched, truncated or averaged). A failed attempt is documented in this file with the observed gaps/counters and a new tag is used for a later run; the host laptop must stay powered on and awake for all seven days. No modification is made while the run is active except read-only checks; a planned restart ends the attempt.
teardown (only after the run ends or is abandoned): stop the runner, copy the JSONL/JSON and logs out of the VM, stop the Compose stack created in the VM with `docker compose down` (preserve volumes only if evidence is needed, then remove the dedicated VM disk if cleanup is authorized), and shut down the VM. Never touch the live host stack at `127.0.0.1:13000`.
status: **PREPARED / NOT STARTED** — read-only check on 2026-12-31: `/dev/kvm` is now present in WSL2 Ubuntu (CPU `vmx`), `aegis-gate` is still off and unmodified, snapshot `pre-rc2-20261228` exists; prerequisites and the HA/K8s plan are in [`soak-ha-prerequisites.md`](soak-ha-prerequisites.md). The run is still not started: RC images are absent from the VM and the host must stay awake for 7 real days. Read-only host check on 2026-12-28 found the VM off and its base intact; for inspection the VM was booted with TCG only and shut down again. Inside the VM the source is the 2026-12-20 snapshot (`aegis-aegis-brain:latest` image ID `308f4593420f`, no `.git`) and the soak scripts live in `/opt/aegis/soak/soak_7d.py`, so the frozen RC `f9e1d36` images are not present and the new run was not started. Prerequisites to start: restore KVM or accept slower TCG with the RC rebuilt/synced into the VM (`aegis-brain`, `frontend`, compose/scripts at `f9e1d36`), verify health and rerun `soak_7d.py` from `/opt/aegis/soak`, and leave the host laptop powered on/awake for 7 real days. No soak clock has started for `2026-12-28-7d-rc2`; there is no PASS claim.

## Seven-day soak — RC release gate (historical template, not started at that time)

date: not started at the time of the 2026-12-19 template; superseded by attempt `2026-12-20-7d-rc` above
commit: to be frozen RC
image tag: to be frozen RC digest
host: dedicated host with `scripts/soak_7d.py` and gap detection
command (after the RC is frozen):
```bash
python scripts/soak_7d.py --agents <N> --duration 7d --sample-interval 300 \
  --base <brain-url> --out-dir docs/benchmarks/5.0/raw/soak-7d \
  --containers <same 10 container names, comma-separated> \
  --require-docker --tag <rc-tag>
```
raw output: not produced at template time
result: not executed at template time; see attempt `2026-12-20-7d-rc` above.
does not prove: the template is kept for history; the active attempt above has no pass claim until 2026-12-28.

## Seven-day soak — protocol and manifest for `5.0/par-agents-network` (prepared 2026-12-30; BLOCKED)

Status: **BLOCKED / NOT STARTED**. No seven-day clock has started for this
branch; none of the attempts above passed at seven days. This section is the
handoff protocol and manifest, not a result. The soak is 604 800 s of real wall
clock and cannot be compressed or replaced by a short run.

### Tracks (same frozen candidate)

1. **Stack/control soak (existing runner).** On the frozen candidate images and
   commit, run `scripts/soak_7d.py --agents 20 --duration 7d --sample-interval
   300 --base <brain-url> --out-dir <raw-dir> --containers <core containers>
   --require-docker --tag <tag>` and keep its existing `evaluate` gates:
   `passed=true`, `failures=[]`, `enroll_fail=0`, `reports>=1`, `accepted>=1`,
   `heartbeat>=1`, `errors=0`, `lost_delta=0`, `health_failures=0`, no gap
   `> max(2 * sample_interval, 330 s)` including the trailing gap, elapsed
   within `604800 s -150/+600`, per-container RSS growth first→max `<=128 MiB`.
2. **Agents/Network flow soak (this lane).** Same frozen stack plus one Linux
   agent with conntrack source and opt-in local ring capture, driven at a
   sustained 2 000 new flows/s for the same 604 800 s by a long-running
   agent-side flow workload. The current load harness
   (`source_linux_load_test.go`) is a short measurement probe (20 s phases),
   not a seven-day daemon; a dedicated long-running driver/runner must be
   supplied before this track starts. The track records stability and leaks
   and never waives the separate R6 CPU gate (currently FAIL).

### Metrics sampled every 300 s (plus start/end)

- Agent: process and cgroup CPU one-core % (process CPU / wall time, same
  normalisation as R6), RSS/HWM, `flow_active`, `flow_emitted`, `flow_admitted`,
  `flow_dropped`, `flow_evicted`, `flow_sampled`, `source_dropped`,
  `queue_dropped`, `table_dropped`, `table_unaccounted_events`, `missing_events`,
  sample factor, source health/counters, heartbeat/telemetry failures and last
  OK timestamps, close→`/api/v1/flows` visibility latency p50/p95/p99.
- Capture ring: files, bytes, rotations, packets, dropped, pcap magic, free
  disk; local retention/cleanup; nothing uploaded automatically.
- Stack/Brain: readiness, HTTP errors, enrollment failures, heartbeats,
  accepted reports, lost delta, Postgres/Redis health and size growth,
  per-container RSS; no container restarts or host suspend during the window.
- Host: UTC/NTP, CPU/RAM/disk, kernel, Docker and server versions.

### Pass criteria (all, with no post-hoc averaging)

- All `soak_7d.py` stack gates above; elapsed 604 800 s real wall clock with no
  gap >330 s; a suspend, reboot or restart fails the attempt and requires a new
  tagged run.
- Flow track: `table_unaccounted_events=0`, `source_dropped=0`,
  `queue_dropped=0`, `table_dropped=0` (small negative boundary skew documented
  per sample, never hidden), no RSS leak beyond 128 MiB per container, ring
  `dropped=0`, valid pcap magic, no unintended sensor/fallback regression, and
  zero unexplained Brain API/DB errors.
- CPU gate remains separate: ≤5% one-core at 2 000 flows/s, currently **FAIL**
  (6.03% at 1x / 7.93% at 2x in `raw/apn-r6-2026-12-30/`); the soak reports the
  measured CPU and cannot override it.

### Manifest to archive (`docs/benchmarks/5.0/raw/soak-7d-<tag>/`)

- Frozen candidate commit, branch, image IDs/digests, agent binary sha256,
  exact commands and environment (no secrets).
- Host identity, CPU/RAM/disk, kernel, Docker/server versions, start/end UTC,
  `elapsed_s`, sample count, `soak-<tag>.jsonl` (all samples), final
  `soak-<tag>.json`, runner/flow-track logs, agent capability snapshots,
  container `ps`/health at start/mid/end, and `checksums.sha256`.
- Any failure is recorded unedited; a retry uses a new tag. Do not delete a
  failed run.

### Blocking inputs

- Dedicated host/VM that stays powered, awake and deployment-free for all seven
  real days (the dev laptop is not acceptable).
- Frozen candidate commit/images after integration (including the pagination
  branch `5.0/par-brain-api` and packaging/CI handoffs).
- A long-running flow workload driver for the flow track.
- A fix/decision for the open R6 CPU gate.

No raw output exists for this protocol; the seven-day soak remains unproven
and must not be reported as passed.

## Preflight 1 h — attempts `2026-12-31-preflight-rc3` (FAILED) and `2026-12-31-preflight-rc3b` (PASSED)

date: attempt 1 2026-12-31T17:56:04Z→18:56:07Z (3602.2 s); attempt 2 2026-12-31T18:58:58Z→19:59:00Z (3601.8 s); both 1 h (3600 s) requested
commit: RC tree from HEAD `1be772b` (includes `87470b2` assessment/ibrido, `575cfd7` packaging fix, `1af3b47`, `1be772b`); copied into the VM with `git archive HEAD`
host: disposable copy VM `aegis-gate-rc3.qcow2` under QEMU/KVM in WSL2 Ubuntu 24.04 (6 vCPU, 4 GiB; guest Ubuntu 24.04.5 kernel `6.8.0-155-generic`, 3.8 GiB RAM, 89 GiB free); original `aegis-gate.qcow2` and its snapshot `pre-rc2-20261228` untouched
stack: 6 containers rebuilt in the VM from the RC tree: `aegis-brain d69905532d1b` (228 MB), `aegis-frontend b43cf0ab5f1d` (31 MB), `aegis-dnsmasq a3b7a6bb7031` (3.83 MB), `postgres:16-alpine`, `redis:7-alpine`, `caddy:2-alpine`; old stack and volumes removed on the copy; `.env` and `docker-compose.gate.yml` preserved; compose override `AEGIS_BRAIN_CPUS=3 AEGIS_BRAIN_MEM_LIMIT=1g BRAIN_WORKERS=2` for the 4 GiB/6 vCPU guest; `/health/ready` → `status=ready`; Alembic `0034`
command (inside the VM as root so `docker stats` works):
```bash
sudo -n python3 /opt/aegis/scripts/soak_7d.py --agents 20 --duration 1h \
  --sample-interval 300 --base http://127.0.0.1:8000 \
  --out-dir /opt/aegis/soak-7d \
  --containers aegis-brain,aegis-postgres,aegis-redis,aegis-caddy,aegis-frontend,aegis-dnsmasq \
  --require-docker --tag 2026-12-31-preflight-rc3
```
raw output: `raw/soak-preflight-2026-12-31/failed-rc3/` (attempt 1: JSONL, JSON, `preflight.out`, `preflight.exit`, `vm-state.txt`) and `raw/soak-preflight-2026-12-31/passed-rc3b/` (attempt 2: JSONL, JSON, `preflight.out`, `preflight.exit`, `vm-state.txt`); environment metadata in `raw/soak-preflight-2026-12-31/environment.txt`; index in `raw/soak-preflight-2026-12-31/README.md`
result attempt 1 (`2026-12-31-preflight-rc3`): **FAILED** — 12 samples, elapsed 3602.2 s, continuity gaps [], lost 0, enroll_fail 0, accepted 24763/reports 24767, **errors 15**, **health_failures 1**; `failures=["HTTP errors: 15", "readiness failures: 1"]`, exit 1. Brain container `Restarts=0`/`OOMKilled=false`; no non-200 application responses after startup enroll 429 retries; the failed sample at 18:16:37 has no `/health/ready` access log and the 15 client errors occur between 18:21:49 and 18:26:52: transient client/network timeouts while the server stayed healthy, no lost events. RSS growth Brain 30.0 MB, Postgres 31.07 MB, Redis 4.01 MB, others ≤ 0.04 MB.
result attempt 2 (`2026-12-31-preflight-rc3b`, same stack, new tag): **PASSED** — 12 samples, elapsed 3601.8 s, continuity gaps [], **health_failures 0, errors 0, enroll_fail 0, duplicates 0**, lost 0→0, accepted=reports=heartbeat=28062; RSS growth Brain 14.9 MB, Postgres 0.3 MB, Redis 4.14 MB, Caddy 0.02 MB, frontend 0, dnsmasq 0.69 MB; `passed=true`, `failures=[]`, exit 0; `Restarts=0`/`OOMKilled=false`, `/health/ready` ready after the run.
does not prove: a 1 h preflight is not a seven-day soak and does not close the 7-day gate. The first attempt shows that a transient 10–15 s client timeout fails the strict preflight; the exact cause was not conclusively isolated (host/VM scheduling or client/network path) and the second identical run passed. The host laptop suspended after attempt 2 finished (resumed 2027-01-01T09:26Z), confirming that a 7-day soak requires a dedicated always-awake host. The 7-day run `2026-12-31-7d-rc3` has not started.
