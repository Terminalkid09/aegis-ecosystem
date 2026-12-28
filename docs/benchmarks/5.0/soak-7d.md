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
status: **PREPARED / NOT STARTED (BLOCKED on environment)** — read-only host check on 2026-12-28 found the VM off and its base intact; for inspection the VM was booted with TCG only (`/dev/kvm` is absent in WSL2; no nested virtualization) and shut down again. Inside the VM the source is the 2026-12-20 snapshot (`aegis-aegis-brain:latest` image ID `308f4593420f`, no `.git`) and the soak scripts live in `/opt/aegis/soak/soak_7d.py`, so the frozen RC `f9e1d36` images are not present and the new run was not started. Prerequisites to start: restore KVM or accept slower TCG with the RC rebuilt/synced into the VM (`aegis-brain`, `frontend`, compose/scripts at `f9e1d36`), verify health and rerun `soak_7d.py` from `/opt/aegis/soak`, and leave the host laptop powered on/awake for 7 real days. No soak clock has started for `2026-12-28-7d-rc2`; there is no PASS claim.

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
