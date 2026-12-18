# Soak — 6 h confirmation run and seven-day RC release gate

## 6 h confirmation soak (2026-12-18, pre-RC)

date: 2026-12-18
commit: a28f852 (soak started on `5.0/integration-w3-w4` after this commit)
image tag: local `aegis-w3` stack from the working tree; all 10 core containers, no rebuild or restart during the run
host: Windows 11 dev laptop, Docker Desktop/WSL2; not a quiet dedicated host
preflight raw output: `docs/benchmarks/5.0/raw/soak-6h-preflight20.json`
preflight command:
```bash
python scripts/soak_7d.py --agents 20 --duration 95s \
  --sample-interval 20 --base http://127.0.0.1:18000 \
  --out-dir .tmp/limits/soak-preflight20 \
  --containers aegis-w3-brain,aegis-w3-caddy,aegis-w3-dnsmasq,aegis-w3-frontend,aegis-w3-kraken,aegis-w3-kraken-control,aegis-w3-kraken-db,aegis-w3-kraken-redis,aegis-w3-postgres,aegis-w3-redis \
  --require-docker --tag preflight20
```
preflight result: **passed** — 20 agents, 97.0 s elapsed, 5 samples, `enroll_fail=0`, `reports=613`, `accepted=613`, `heartbeat=613`, `duplicates=0`, `errors=0`, `lost_delta=0`, `health_failures=0`, `max_gap_s=0.0`, `sleep_guard=true`, max RSS growth per container 3.4 MiB (`aegis-w3-postgres`), `failures=[]`.

The first 6 h attempt lost 12/20 enrollments with `429` because Brain enrollment is rate-limited to 10/minute; that attempt was stopped and the partial directory removed. `scripts/pilot_soak.py` was fixed in `a28f852` to retry retryable enrollment failures (62 s exponential backoff until the deadline) and to count heartbeat/report network exceptions as errors. Brain's enrollment limit was not weakened.

command:
```bash
python scripts/soak_7d.py --agents 20 --duration 6h --sample-interval 300 \
  --base http://127.0.0.1:18000 \
  --out-dir docs/benchmarks/5.0/raw/soak-6h \
  --containers aegis-w3-brain,aegis-w3-caddy,aegis-w3-frontend,aegis-w3-dnsmasq,aegis-w3-kraken,aegis-w3-kraken-control,aegis-w3-kraken-db,aegis-w3-kraken-redis,aegis-w3-postgres,aegis-w3-redis \
  --require-docker --tag 2026-12-18-6h2
```
live raw output: `docs/benchmarks/5.0/raw/soak-6h/soak-2026-12-18-6h2.jsonl` (written every 300 s; untracked until the run completes; final JSON report expected at ~22:59 UTC)
status: **running** — started 2026-12-18 16:55:19 UTC, 20 agents, background log `.tmp/limits/soak-6h.log`, PID 991 (shell pid in `.tmp/limits/soak-6h.pid`). All 20 `soak-2026-12-18-6h2-*` hosts enrolled after the 429 retries (Brain log count 20). Samples verified:
- 17:00:32 UTC, elapsed 306.5 s: `healthy=true`, `lost=0`, `sleep_guard=true`, accepted/heartbeat/reports **1829**, errors 0, enroll_fail 0, duplicates 0.
- 17:05:38 UTC, elapsed 612.8 s: `healthy=true`, `lost=0`, `sleep_guard=true`, accepted/heartbeat/reports **4809**, errors 0, enroll_fail 0, duplicates 0; Brain RSS 311,112,499 B, Postgres 61,488,496 B (no growth alarm).
- 18:06:53 UTC, elapsed 4288.1 s: `healthy=true`, `lost=0`, `sleep_guard=true`, accepted/heartbeat/reports **40542**, errors 0, enroll_fail 0, duplicates 0; Brain RSS 328,623,718 B, Postgres 61,079,552 B, Redis 10,527,703 B (no growth alarm).
- 18:11:59 UTC, elapsed 4593.9 s: `healthy=true`, `lost=0`, `sleep_guard=true`, accepted/heartbeat/reports **43510**, errors 0, enroll_fail 0, duplicates 0; Brain RSS 329,986,867 B, Postgres 60,513,320 B, Redis 10,915,676 B (no growth alarm). Monitoring continues; the last sample is checked again before the final evaluation.
result: **pending** — this is a confirmation soak launched only after the Wave 4 limits were closed and the 20-agent preflight passed; it is not used to debug test failures. Final evaluation with `scripts/soak_7d.py` (`evaluate`, 0 enroll failures/reports/errors/lost/health failures, no sampling gaps, RSS growth ≤128 MiB per container) is still required, and the live raw files will be committed with the final report.
does not prove: anything final until the run completes and the final report is evaluated. Even then it is a 6 h confirmation run on the dev host, not the formal seven-day RC gate and not a dedicated-host performance claim.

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
result: **not executed** — wall clock has not started. The formal soak runs on the frozen 5.0.0 RC in Wave 9 after code freeze; it is never compressed or simulated by a short run. The 6 h confirmation run above is separate evidence and does not replace this gate.
does not prove: nothing yet. Missing inputs: frozen RC commit/image and a dedicated host with no deployments during the seven days. Continuous regression soak (`scripts/pilot_soak.py`) and the short gate dispatches are separate evidence and do not replace this file.
