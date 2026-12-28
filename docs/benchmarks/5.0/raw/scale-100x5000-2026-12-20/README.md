# Formal 60-minute 100×5000 ingest gate — 2026-12-20

Status: **PASS** (local dedicated VM inside WSL on a Windows laptop; not a
managed-PostgreSQL / multi-host HA proof).

## Environment

- Host: Windows 11 laptop, Intel Ultra 9 285H, 16 logical CPUs, 32 GB RAM,
  AC power, Balanced power plan. WSL2 Ubuntu 24.04 with 14 vCPUs / 12 GB RAM
  and nested `/dev/kvm`.
- Gate VM: QEMU/KVM `aegis-gate`, 8 vCPU (`-cpu host`), 7168 MB RAM, 8 GB
  swap, virtio disk, user-mode networking with host forwards
  `18543 -> 443` and `18180 -> 80`.
- Stack inside the VM: full Docker Compose with Caddy TLS
  (`https://127.0.0.1.nip.io:18543`), `aegis-brain`, PostgreSQL 16
  (`max_connections=300`, `pg_stat_statements` loaded and available), Redis 7
  (`--appendonly yes --save ""`, `aegis-redis-aof-rewrite-min-size=8gb`), frontend
  and dnsmasq. Resource caps: Brain 8 CPU / 2 GiB (8 uvicorn workers), PostgreSQL
  2 CPU / 6 GiB, Redis 1 CPU / 4 GiB, Caddy 0.5 CPU.
- Load: 100 pre-enrolled agents (`.tmp/bench-agents.json`, test-only secrets,
  not committed), batch size **20**, path
  `/api/v1/telemetry/report/batch`, target 5,000 ev/s for 60 minutes.
- Window: bench started `2026-12-20T13:10:08Z`, ended `2026-12-20T14:10:11Z`.
  Host observer: `2026-12-20T13:09:51Z` to `2026-12-20T14:10:54Z`, 245 samples,
  interval 15 s.
- Host note: CAPEv2 services on the same WSL host were stopped at ~13:52 UTC
  to free memory for the gate VM; the VM and its stack were not restarted.

## Gate result (`bench-60m.json`)

| Metric | Value |
|---|---|
| Planned events | 18,000,000 |
| Accepted events | 17,693,200 |
| Achieved throughput | **4,914.5 ev/s** |
| Achieved ratio | **98.29%** (minimum 98.0%) |
| Request batches | 884,660 (`batch_size=20`) |
| HTTP status codes | `{200: 884660}` |
| Rejected / duplicates / errors | 0 / 0 / 0 |
| Elapsed | 3,600.201 s |
| Latency p50 / p95 / p99 / max | 114 / 342 / 585 / 4,040.9 ms |
| Mean latency | 147.6 ms |
| Lost delta / queue depth max | 0 / 0 |
| `passed` / `failures` / `errors` | `true` / `[]` / `[]` |

## Observer summary (`observe.summary.json`)

- 245 samples; `health_failures=0`; `source_errors=[]`; availability
  brain/docker/postgres/redis = 245/245/245/245;
  `pg_stat_statements.available=true`; postgres and redis sources configured.
- Brain: CPU mean 466.983% / max 695.79% of 8 cores; memory first
  1,010,827,264 B, max/last 1,236,950,581 B (+226,123,317 B); PIDs max 44.
  Observer deltas: accepted +17,643,080, received +17,642,380, lost 0, queue
  depth 0. (Observer Prometheus snapshots lag the client counter by a few
  seconds; the bench JSON is the gate counter.)
- PostgreSQL: CPU mean 74.758% / max 143.31%; memory max 1,189,705,940 B;
  database size 10,877,975 -> 3,142,229,015 B (+3,131,351,040 B); connections
  max 121, active max 16, idle-in-transaction max 65, lock waiters max 1;
  deadlocks 0; tuples inserted +17,693,658; temp bytes 0; block writes
  19,773,000,000 B. `xact_commit` +888,685 and `xact_rollback` +890,868:
  rollbacks are about one per batch request, not deadlocks (0) and not lost
  events; investigate session close behaviour as a follow-up.
- Redis: CPU mean 54.539% / max 114.41%; used memory max 3,357,841,616 B,
  RSS max 3,404,271,616 B, maxmemory 0 (no eviction); evicted keys 0; expired
  keys +5,900; dbsize 0 -> 17,693,700; connected clients max 330; block writes
  5,239,991,811 B.
- Other containers: Caddy CPU mean 28.962% / max 54.61%, memory max 78,192,312 B;
  frontend 0%; dnsmasq CPU mean 0.261%.

## Files

- `bench-60m.json` — bench gate output and 59 per-interval metric snapshots.
- `bench-60m.stderr.log` — empty (0 bytes).
- `observe.jsonl` — 245 observer samples.
- `observe.summary.json` — observer aggregate.
- `observe.log` — observer log.

## Limits

- Single VM on one laptop host, not a bare-metal dedicated server; no
  multi-host failover, no managed PostgreSQL/Redis, no HA.
- `pg_stat_statements` was available but the observer's `pg_stat_statements_top`
  field is null (no top-statement rows recorded); query-level tuning is not
  claimed from this run.
- The 3-minute earlier confirmation (`../bench-5000-2026-12-20/`) and the
  LANL/UEBA replay are separate evidence; the 7-day soak is still open.
