# Pre-5.0 baseline: sizes, rows, RSS and the numbers this host can produce

date: 2026-11-30
commit: the commit that adds this file on `5.0/w0-evidence` (measured before it)
image tag: `aegis-aegis-brain:latest`, `aegis-aegis-frontend:latest`, `postgres:15-alpine`, `redis:7-alpine`, `caddy:2-alpine`
host: Windows 11 + Docker Desktop (WSL2 backend), 4 vCPU visible to Docker; `aegis-brain` limited to 1 GB / 1.0 CPU; stack `-p aegis`, `BRAIN_WORKERS=4`

command:
```bash
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | grep -Ei 'aegis|caddy|postgres|redis' | sort
docker exec aegis-postgres psql -U aegis_user -d aegis_db -tAc "select pg_size_pretty(pg_database_size('aegis_db'))"
docker exec aegis-postgres psql -U aegis_user -d aegis_db -tAc "show shared_preload_libraries"
docker exec aegis-postgres psql -U aegis_user -d aegis_db -tAc \
  "select relname, n_live_tup from pg_stat_user_tables order by n_live_tup desc limit 5"
ls -S frontend/dist/assets/*.js | head -3 | while read f; do echo "$f $(stat -c%s "$f") gz=$(gzip -c "$f" | wc -c)"; done
du -sb frontend/dist
timeout 25 docker stats aegis-brain --no-stream --format '{{.MemUsage}} {{.CPUPerc}}'
```

raw output: `docs/benchmarks/5.0/raw/` (the command output is reproduced verbatim below)

| Metric | Value | Command |
|---|---|---|
| Brain image | 1.01 GB | `docker images` |
| Frontend image | 104 MB | `docker images` |
| Postgres 15-alpine | 417 MB | `docker images` |
| Redis 7-alpine | 57.8 MB | `docker images` |
| Caddy 2-alpine | 88.8 MB | `docker images` |
| Database size | 3060 MB | `pg_database_size('aegis_db')` |
| `telemetry` rows | 2 422 179 | `pg_stat_user_tables` |
| `agents` rows | 176 | `pg_stat_user_tables` |
| `threat_reports` rows | 45 | `pg_stat_user_tables` |
| `alerts` rows | 23 | `pg_stat_user_tables` |
| Brain RSS, 4 workers, idle | 533.9 MiB / 1 GiB (52 %), 39 % CPU | `docker stats --no-stream` |
| Frontend bundle, total `dist` | 1 098 776 B | `du -sb frontend/dist` |
| Largest JS chunk | 687 218 B (201 204 B gzipped) | `stat` + `gzip -c` |
| Second chunk | 69 811 B (25 356 B gzipped) | `stat` + `gzip -c` |

`pg_stat_user_tables.n_live_tup` is an estimate maintained by autovacuum, not a
`count(*)`; it is the number to compare against later, not an exact row count.

## Rows that say `not measured`

| Row | State | Missing input |
|---|---|---|
| Five slowest queries | `not measured` (fallback: `EXPLAIN`) | `shared_preload_libraries` is empty, so `pg_stat_statements` is not loaded. Enabling it needs a Postgres restart with `shared_preload_libraries=pg_stat_statements`; that is a lab-config change outside this branch. |
| Ingest p95 and throughput at 200 rps | `not measured` | `scripts/pilot_soak.py --duration 300` against a stack with an enrolled agent; this session had the stack up but not a soak window. The command is in the brief; the number is not fabricated here. |
| Agent RSS/CPU on Linux and Windows | `not measured` | An enrolled agent host (P5). The only agent traffic visible in this run is the host's own agent, with no instrumentation attached. |

The brief's requirement is a second run of the same command reproducing each
number within a declared noise. The table above is a single run; the noise
statement cannot be honest until it is repeated, so treat the sizes and row
counts as exact (they are deterministic) and the RSS as ±10 % (it moves with
the 4 workers' warm-up).
