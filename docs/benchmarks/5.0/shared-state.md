# Which in-process state must be shared between Brain workers

date: 2026-11-30
commit: source tree (branch `5.0/w0-evidence`, see the commit that adds this file)
image tag: `aegis-aegis-brain:latest` built from this tree
host: Windows 11, Docker Desktop, 4 vCPU; stack `-p aegis` with `BRAIN_WORKERS=4`

command:
```bash
BRAIN_WORKERS=4 docker compose -p aegis up -d aegis-brain
python - <<'PY'   # 20 concurrent POST /api/v1/enroll/enroll from one IP
# ... see raw/enroll-drill.json for the exact probe
PY
```
raw output: `docs/benchmarks/5.0/raw/enroll-drill.json`

result: 20 concurrent enrollments from one IP with 4 workers return
`{"403": 10, "429": 10}` — exactly ten rejected by the limiter, so the
`10/minute` budget is shared by all four workers rather than being applied
four times. The `403` are the bogus `enroll_key`, i.e. the requests that got
past the limiter and reached the key check.

does not prove: that a *successful* enrollment survives a worker restart, and
that two workers see the same event-dedup verdict for the same `event_id`
while both are writing; those rows are listed as `not measured` below.

## Inventory

Every in-process dict or cache under `aegis-brain/app/`, with the line that
declares it. "Duplicate-safe" means a per-worker copy cannot answer a question
differently from the database; "must share" means two workers can disagree.

| Structure | File:line | What it holds | Class | Why |
|---|---|---|---|---|
| `_AGENT_SECRET_CACHE` | `app/core/agent_deps.py:75` | token → valid, to skip Argon2 | duplicate-safe | Pure fast path. The revocation check is a DB read on **every** request (`agent_deps.py:96-101`), so a worker that never saw the revoke still denies the token. Worst case: one extra Argon2 verify per worker. |
| `_rules_cache` | `app/api/v1/rules.py:30` | rule list, TTL 60 s | must share (bounded) | `_invalidate_rules_cache()` (`rules.py:45`) clears only the worker that served the write; the others serve the old set for up to 60 s. Bounded and visible (a reload after the TTL), never a silently different answer forever. |
| `_SOURCE_AGENT_CACHE` | `app/services/siem_pipeline.py:39` | `source_name` → agent UUID | must share | Two workers can both miss and both create a synthetic agent for one source name. Needs a unique index on the source name to be duplicate-proof; until then the row is a race, not a cache. |
| `_TG_CACHE` | `app/services/app_settings.py:118` | settings values | duplicate-safe | Read-mostly; a write invalidates the writer's copy and the others converge on the next read. No security decision is taken on a cached settings value without a DB check. |
| `_OUI_CACHE` | `app/api/v1/discovery.py:29` | OUI → vendor | duplicate-safe | Static table, identical in every worker. |
| `_partitions_ready` | `app/services/siem_store.py:36` | "partitions exist" | duplicate-safe | It caches a **DB fact** that is idempotent to re-check; a miss costs one query. |
| `_retention_task` | `app/services/retention.py:163` | the daily purge loop | one per worker (legitimate) — **but** | The task per worker is by design; the *purge* is not. With 4 workers there are 4 schedulers, and `retention_scheduler()` (`retention.py:166`) has no cross-worker lock, so four identical purges can run on the same second. This is the one item in the inventory that must move. |
| `_consumer`, `_engine` | `app/main.py:102`, `app/rules/sigma/engine.py:218` | background consumers | one per worker (legitimate) | Each worker must consume independently; sharing them would serialise ingestion. Recorded here so nobody "fixes" it. |
| `_REDIS_DOWN_UNTIL` | `app/core/rate_guard.py:45` | circuit-breaker deadline | **out of scope** | `rate_guard` is scheduled for removal and is not fixed here; listed only so the list is complete. |

Not in this table on purpose: the rate limiter. It is not in-process — slowapi
keeps its counters in Redis, which is exactly why the drill above returns 10 ×
429 across four workers instead of 40.

## The minimum move

The inventory says one structure must move, and it is not a cache: the daily
retention purge must run once per deployment, not once per worker. The
smallest correct change is a Redis `SET NX EX` lease around
`run_retention_purge()` in `retention_scheduler()`, with the failure path
explicit (if Redis is unreachable the purge still runs on one worker and logs
that the lease could not be taken — a maintenance job must not be silently
skipped).

That change is scoped to WS-A A1, not to Wave 0: it is a behaviour change in a
job that W0 does not otherwise touch, and the brief for A1 already owns
"background jobs run once per deployment". What Wave 0 delivers is the closed
list above, so A1 starts from evidence instead of a search.

## Rows this file does not claim

- `same event_id to two workers is stored once, one duplicate`: not measured in
  this session. It is a database uniqueness property, and the drill needs two
  workers writing the same `event_id` with a real agent token; the test to add
  is `aegis-brain/tests/test_multiworker_state.py`.
- Losing a replica during ingestion loses no accepted event: **measured on
  2026-12-05** with `scripts/redis_ha_drill.py` and the replica defined in
  `docker-compose.ha.yml`. The raw output is
  `docs/benchmarks/5.0/raw/redis-ha-drill.json`.

## Drill 2026-12-05 — real replica, both properties

command: `python scripts/redis_ha_drill.py` (starts `aegis-redis-replica`,
runs the dedup path inside the `aegis-brain` container, stops the replica,
restarts it, removes container and volume at the end)
host: Windows 11, Docker Desktop; stack `-p aegis`, `aegis-redis` as master

result:

| Property | Measured |
|---|---|
| same `event_id`, two distinct worker processes | first `false`, second `true`; 1 key on master, 1 on replica |
| 100 new keys accepted before replica loss | 100 accepted, 100 replicated |
| replica stopped | 100 more keys accepted, 100 present on master (no loss) |
| replica restarted | `master_link_status: up`, 100 of 100 keys present on replica |

The first run of this drill **failed** and found a defect: Redis `SET ... NX`
returns `None` when the key already exists, but `is_duplicate()` compared
against `False`, so the duplicate verdict fell to the per-process memory cache
and both workers accepted the same event. Fixed in
`aegis-brain/app/services/event_dedup.py`; the run above is after the fix, on
the rebuilt Brain image.

does not prove: automatic failover. The replica is a second copy, not Sentinel;
with the master down ingestion still stops. That is the WS-A A2 item, and it
needs three Sentinel nodes, not this overlay.
