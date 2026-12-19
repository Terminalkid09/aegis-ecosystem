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
