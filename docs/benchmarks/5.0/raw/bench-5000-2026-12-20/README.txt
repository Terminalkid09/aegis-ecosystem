Raw evidence — 100 hosts x 5,000 events/s confirmation on the dev host (2026-12-20)

Host: Windows 11 dev laptop, Docker Desktop/WSL2 (8 CPUs, 12.5 GiB RAM limit for Docker).
Stack: separate review/bench stack aegis-ui-* (not aegis-w3), current-branch image built from working tree
on 2026-12-20. PostgreSQL 16 (max_connections=300), Redis 7, Brain image aegis-helm-brain:5.0.0-local.
Brain: 8 uvicorn workers, DB_POOL_SIZE=14, DB_MAX_OVERFLOW=8, DB_POOL_TIMEOUT=30.
Load: scripts/bench_ingest.py --hosts 100 --events-per-second 5000 --batch-size 10
--path /api/v1/telemetry/report/batch --warmup 2 --timeout 30, 100 pre-enrolled agents.
Bench host-side client runs outside the Docker CPU/RAM limits.

Files:
- bench-30s.json: passed 30 s check, 4,988.76 ev/s (99.78% of target), p50 84 ms, p95 171 ms,
  14,984 requests / 149,840 events, 0 errors, 0 rejected, 0 duplicates.
- bench-3m.json: passed 3 min confirmation, 4,931.04 ev/s (98.62% of target), p50 77 ms,
  p95 211 ms, p99 277 ms, 88,851 requests / 888,510 events, 0 errors, 0 rejected, 0 duplicates.
  Redis had RDB disabled (--save "") and no AOF in this run (ephemeral bench instance).
- stats-3m.txt: docker stats samples during bench-3m (brain mean 496.11% CPU, min 416.07, max 551.57;
  postgres mean 60.90%, max 67.84%; redis mean 35.92%, max 42.21%; brain RSS ~1.04 GiB at end).
- bench-2m-before-redis-tune.json: FAILED 2-minute run before Redis tuning: 4,820.39 ev/s (96.41%),
  p50 77 ms, p95 244 ms, 0 HTTP errors. Root cause observed in the same run: Redis default RDB
  snapshot (save 3600 1 300 100 60 10000) fired repeatedly once >10k dedup keys had been written;
  rdb_last_bgsave_time_sec=3 and a 130% CPU sample coincided with the throughput dip.
  observe-2m-before-redis-tune.* are the companion observer files from that failed run
  (observer Redis source failed because the observer has no Redis password option; pg_stat_statements
  not installed). Kept as raw evidence of the failure and of the cause.
- bench-ui-8w-combined3-30s? Not stored separately; bench-30s.json is that run.

Redis sizing measured: after bench-3m Redis held 889,010 keys / 143.64 MiB used memory (~161 B/key,
dedup TTL 86400 s). Extrapolated to 60 min at 5,000 ev/s: ~18M keys / ~2.9 GiB. At ~110 B/key of AOF
write amplification (from earlier runs: 1.86M keys, 203 MB AOF) budget at least 2-3 GB of Redis AOF
disk and 4 GiB container memory for the 60-minute gate. PostgreSQL: after 3 min + earlier tests the
telemetry table was ~253 MB at 1.47M rows (approx 3-3.5 GB for 18M rows plus indexes).

Not a formal 60-minute gate: shared dev host, no Caddy/TLS full stack, no pg_stat_statements,
no dedicated observer host, duration 3 min. The wall-clock 60-minute gate and 7-day soak remain open.
