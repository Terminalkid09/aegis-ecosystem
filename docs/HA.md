# High availability — runbook (audit P4)

Rewritten 2026-12-13 (WS-A A1/A2) from the closed inventory in
`docs/benchmarks/5.0/shared-state.md`. Every row below states whether
the component is shared between Brain workers/replicas or deliberately
per-process, and names the test or drill that proves the claim. There
is no "unknown" column left; known races are written down as races.

## Proven topology

What is proven: the **same-host** overlay with two Brain replicas and one
Redis replica for the shared-state drills (see
[`benchmarks/5.0/shared-state.md`](benchmarks/5.0/shared-state.md) and
[`benchmarks/5.0/raw/redis-ha-drill.json`](benchmarks/5.0/raw/redis-ha-drill.json)),
plus the unit/integration tests named in the table below. On 2026-12-23 a
two-network-namespace WSL drill ran real PostgreSQL 19 streaming replication,
Redis 7 master/replica with three Sentinels, and two real Brain replicas
through VIPs: external trigger, role/master change, both Brains JSON-ready,
writes on the new primaries, zero lost events and zero probe loss; see
[`benchmarks/5.0/wsl-multihost.md`](benchmarks/5.0/wsl-multihost.md) and
[`raw/w3-multihost-2026-12-23/`](benchmarks/5.0/raw/w3-multihost-2026-12-23/README.md).
On 2026-12-31 the WSL two-namespace drill was rerun cleanly on branch
`5.0/par-agents-network` with the same PASS and all `restore-check.json`
booleans true (`benchmarks/5.0/raw/w3-multihost-20261231/`), and a 3-node kind
HA demo passed (`benchmarks/5.0/raw/k8s-ha-kind-20261231/`: `K8S_EXIT=0`,
PDB `minAvailable: 2`, drain rollout, health `alive` before and after).
What is **not** proven: independent physical hosts, managed PostgreSQL/Redis,
production TLS/credentials, Patroni-style automatic promotion, shared RWX
volumes, or HA beyond this drilled topology (the WSL namespaces share one
kernel). The 2026-12-13 WS-A pass did not re-run the full two-replica kill
drill; that limit is stated again under "Failure drill".

## Component state: shared or per-process

| Component | State | Proof / reason |
|---|---|---|
| Event dedup (`event_id`) | **Shared** via Redis SETNX, in-memory LRU only as fast path | `tests/test_event_pipeline.py`; redis-ha drill 2026-12-05 (`docs/benchmarks/5.0/raw/redis-ha-drill.json`): same `event_id` on two workers stored once, replica loss lost no accepted event |
| Ingest rate limit | **Shared** via Redis (slowapi storage) | Enroll drill in `shared-state.md`: 20 concurrent enrollments on 4 workers -> exactly 10×429, i.e. one shared 10/min budget, not four |
| JWT blacklist, correlation, anomaly features | **Shared** through Redis | Existing Redis-backed paths; per-worker copies are fast paths only and revocation is re-checked against the DB/Redis on every request |
| Agent secret cache (`_AGENT_SECRET_CACHE`) | Per-process, duplicate-safe | Pure fast path around Argon2; revocation is checked on every request, so a worker that never saw a revoke still denies the token |
| Rules list cache (`_rules_cache`, TTL 60 s) | Per-process, **deliberate bounded staleness** | A write invalidates only the serving worker; others converge within 60 s. Bounded and visible (worst case: stale rules for one TTL), documented here instead of silently wrong forever. Moving invalidation cross-worker (Redis pub/sub) is future work, not a correctness hole today |
| Source→agent cache (`_SOURCE_AGENT_CACHE`) | Per-process, **known race** | Two workers can both miss and both create a synthetic agent for one source name. Closing this needs a unique index on the synthetic source name (one C4 migration, gatekeeper assigns order) — recorded here as an open item, not smoothed over |
| App settings cache (`_TG_CACHE`) | Per-process, duplicate-safe | Read-mostly; writes invalidate the writer, others converge on next read; no security decision rests on a cached value without a DB check |
| OUI vendor table (`_OUI_CACHE`) | Per-process, identical | Static table loaded per worker; every copy is the same data |
| SIEM partition flags (`_partitions_ready`) | Per-process, duplicate-safe | Caches a DB fact; a miss costs one idempotent re-check |
| Retention purge scheduler | **Once per deployment** via Redis lease (`SET NX EX`, token-safe release) since WS-A A1 | `tests/test_retention_lease.py`: holder runs+releases, second worker skips, Redis-down runs anyway as counted `fallback`. Outcome series: `aegis_retention_runs_total{outcome}` |
| Background consumers (ingest pipeline workers) | Per-process by design | Each worker must consume independently; sharing them would serialise ingestion |
| SEQ gap tracker | Per-worker memory, metrics only | With two consumers gaps can be counted twice; never data loss. Accepted and documented |
| WebSocket live fan-out | **Single-replica only** | Declared, not proven multi-replica. Run one Brain replica where live push matters, or accept per-replica streams. (Compose comment update requested from gatekeeper under C9.) |
| Commands | **Shared** via Redis atomic claim + processing list + visibility timeout + DLQ | At-least-once (C5): crash between execution and ack can duplicate the action; idempotent ack, never exactly-once. Overflow is an explicit `queue_full` rejection counted once (`aegis_commands_dropped_total{reason}`), never a silent eviction — `tests/test_command_queue.py` |

## Scaling (same host, available today)

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml \
  -f docker-compose.ha.yml up -d --scale aegis-brain=2
```

Caddy balances through DNS round-robin on `aegis-brain` (no Caddyfile
change). Verify `GET /health/ready` on both replicas and
`docker compose ps`.

## Database scaling and migration (shared DB, not per replica)

Every Brain replica shares **one logical PostgreSQL database** and one Redis;
replicas are stateless app processes, not database shards. A DB per pod is not
supported. For Kubernetes details and the SQLAlchemy pool / PgBouncer guidance,
see [KUBERNETES_HA.md](KUBERNETES_HA.md#database-topology-one-shared-db-not-one-per-pod).

- **Connection budget:** each pod has its own pool; ensure
  `replicas × (pool_size + max_overflow)` stays under PostgreSQL
  `max_connections`. Use PgBouncer or a managed pooler before scaling out
  widely. This is the first place the shared DB can become a bottleneck.
- **Write/read pressure:** partitions for SIEM events and existing indexes limit
  hot-table scans; reporting/export queries should use a read replica
  (operator-managed; Brain does not auto-route reads). Measure on the target
  deployment; no PgBouncer/multi-host throughput claim is made here.
- **Migrations:** Alembic runs behind a PostgreSQL advisory lock on startup, so
  replicas do not race the schema. For large changes, use expand/contract and a
  pre-deploy Job/step; back up and test restore first. Redis is shared for rate
  limits, revoked tokens, dedup, command queues and retention lease — run it
  with persistence/HA.
- **Kubernetes volumes:** shared Brain replicas also need shared RWX volumes for
  PKI (`/app/pki`), artifacts and dnsmasq policy; the chart defaults to per-pod
  `emptyDir`, so configure `brain.pki.existingClaim`, `brain.artifacts.existingClaim`
  and `brain.dnsmasq.existingClaim` (see KUBERNETES_HA.md). The kind demo only
  checks health/failover with ephemeral volumes.

## True production (multi-host, still to do)

1. **Managed PostgreSQL with a replica** (RDS/Cloud SQL/on-prem Patroni) plus
   verified encrypted backups (purge already requires them).
2. **Redis Sentinel or Cluster** and `REDIS_URL` on the Brain pointing to the
   VIP.
3. **Brain on 2+ nodes** (Swarm/K8s or Compose on separate hosts) with
   Caddy configured for both upstreams.
4. **Shared backup directory** (`BACKUP_DIR` on a shared volume/S3).
5. **Alerts**: `sendFailed>0`, growing DLQ, `not_ready`, p99 latency.

## Restore drill

Executed 2026-12-18 against a disposable `postgres:16-alpine` container, separate from the lab stacks: `bash scripts/tests/restore_drill_disposable.sh --tag 2026-12-18` runs `scripts/dr_drill.sh` and restored an encrypted PostgreSQL backup (probe row verified) and an encrypted PKI/artifact fixture. Evidence: `docs/benchmarks/5.0/raw/q4-restore-drill-2026-12-18.txt` and `raw/q4-dr-drill-2026-12-18.json` (`database_encrypted_restore: passed`, `pki_encrypted_restore: passed`). This proves the backup/restore scripts and encryption path on disposable targets; it does not prove multi-host failover or RTO/RPO targets.

## Failure drill

After starting the HA overlay, run the guarded same-host drill:

```bash
./scripts/ha_failure_drill.sh --yes
```

It kills one of two Brain replicas, requires the service to return to
two running replicas and readiness to recover, and writes
`dist/drills/ha-*.json`. The script refuses to run without `--yes`
(exit 3) and without 2 replicas (exit 2). It records Postgres and
Redis failover as **NOT_TESTED_SINGLE_HOST**. See
[PRODUCTION_VALIDATION.md](PRODUCTION_VALIDATION.md) for the full
boundary. A full two-replica kill run against a fresh HA overlay was
not re-executed in the 2026-12-13 WS-A pass (the lab stack is a
single-replica stack on overridden ports); the 2026-12-05 redis-ha
drill evidence above stands for the dedup/replica-loss properties.

### WSL two-namespace failover drill (2026-12-23)

On WSL Ubuntu, two isolated network namespaces ran a PostgreSQL 19
primary/standby pair, Redis 7 master/replica with three Sentinels, and two
native Aegis Brain replicas behind shared PG/Redis VIPs:

```bash
# Prerequisites: root in WSL Ubuntu, PostgreSQL 19 binaries, redis-server,
# and /tmp/aegis-w3-venv + /tmp/w3-aegis-brain (no local .env).
bash scripts/tests/wsl_multihost_failover_drill.sh
```

The wrapper waits for the product drill's trigger prompt, then simulates the
external operator: stops the PostgreSQL primary, promotes the standby, kills
the Redis master, lets Sentinel promote the replica and moves the VIPs. The
product drill `scripts/multi_host_failure_drill.sh --yes` passed with
`pg_before=primary replica` -> `pg_after=unknown primary`, Redis master
`172.28.10.11:6379` -> `172.28.10.12:6379`, both Brain endpoints JSON-ready,
`aegis_events_lost_total` 0 -> 0, and probe loss 0; observed script-level RTO
was 3 s. A cleanup trap removed all processes/namespaces/temp links and
verified addresses, routes, `/etc` files and `.wslconfig` hashes unchanged
(no `.wslconfig` edit was needed). Evidence:
[`benchmarks/5.0/wsl-multihost.md`](benchmarks/5.0/wsl-multihost.md),
[`benchmarks/5.0/raw/w3-multihost-2026-12-23/`](benchmarks/5.0/raw/w3-multihost-2026-12-23/README.md).

The product drill now also requires `/health/ready` JSON `status=ready`
(HTTP 200 is not enough when a critical check returns `not_ready`). This
proves the failover sequence on two network stacks sharing one WSL2 kernel;
it does not prove independent physical hosts, managed services, node power
failure, network partition or production TLS/mTLS.

Rerun on 2026-12-31 on branch `5.0/par-agents-network` after deleting a
concurrent kind cluster: `W3_EXIT=0`, `multihost-failover.json` `passed=true`
(PG `primary replica` -> `unknown primary`, Redis master
`172.28.10.11:6379` -> `172.28.10.12:6379`, lost events 0 -> 0), and
`restore-check.json` all true. Evidence:
[`benchmarks/5.0/raw/w3-multihost-20261231/`](benchmarks/5.0/raw/w3-multihost-20261231/).
The 3-node kind control-plane demo is recorded in
`benchmarks/5.0/raw/k8s-ha-kind-20261231/`.

## Non-HA by decision (documented)

- `aegis-postgres`, `aegis-redis`: single-instance in Compose. They are the only
  SPOFs; the plan above removes them.
- Ollama: optional best-effort (degrades, does not block readiness).
- Agents: one per host by design (anti-double PidLock).
