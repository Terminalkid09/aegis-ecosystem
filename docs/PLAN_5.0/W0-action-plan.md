# W0 — action plan

This is not a second brief. `W0-evidence-foundation.md` says **what** has to be
true; this file says **in what order, in what files, and what is already broken
today**. Facts below were verified on `docs/5.0-plan-revision-5` (branched from `main`) on
2026-11-30, with the command that proves each one.

One agent, one branch: `5.0/w0-evidence`. One commit per task, the task's
acceptance command in the commit body. Nothing here is a refactor.

---

## 1. What the repo actually looks like today

| Fact | Verified with | Consequence |
|---|---|---|
| `scripts/ws_check.sh c` **fails**: `lint` → `Found 1 error`, F823 in `aegis-brain/app/services/ai_service.py` (`json.dumps` at line 350, local `import json` at line 370 shadows the module-level import at line 1) | `bash scripts/ws_check.sh c` | T6 is real and is the first thing to fix: the verification tool is red before any work starts |
| `metrics.py` keeps counters in `_counters` / `_histograms` / `_gauges`, per process | `aegis-brain/app/core/metrics.py:1-176` | T1's root cause, exactly as the brief states |
| 26 call sites in 6 files: `telemetry.py` 13, `main.py` 4, `redis_consumer.py` 4, `retention.py` 3, `command_queue.py` 1, `heuristic_engine.py` 1 | `rg '(^|\s)(inc|observe_hist|set_gauge)\(' aegis-brain/app` | The brief's sizing is right; the public API can stay |
| `prometheus-client` is **not** in `aegis-brain/requirements.txt`; it is pinned `0.20.0` in `services/kraken/requirements.txt`, and is not installed in the local interpreter | `python -c "import prometheus_client"` → `ModuleNotFoundError` | T1 adds one line; nothing else in the project gains a dependency |
| `aegis_sensor_state` has **no writer**: no `set_gauge("aegis_sensor_state", …)` exists anywhere under `aegis-brain/app/` | `rg aegis_sensor_state` → only `metrics.py` and docs | T1's acceptance row cannot pass as written. Either T1 adds the writer from the heartbeat path, or the row is recorded `not measured` — decide in the session, do not quietly drop it |
| `aegis_queue_depth` is set to a **per-request accepted count** (`telemetry.py:605`) as well as to a real depth (`redis_consumer.py:107`) | both call sites | Two different meanings in one family. T1 must pick one; the honest pick is the redis depth, and the ingest line becomes a counter |
| `_HELP` declares families never incremented in `aegis-brain/app/` (`aegis_mtls_*`, `aegis_db_errors_total`, `aegis_redis_errors_total`, `aegis_query_duration_seconds`) | `rg 'aegis_(mtls|db_errors|redis_errors|query_duration)' aegis-brain/app` | With `prometheus_client` a family with no samples does not appear. Pre-register the declared set so two scrapes return the same series set |
| `.env` has `KRAKEN_DB_PASSWORD=` **empty**, and compose requires it → the stack does not start | `docker compose … up` → `required variable KRAKEN_DB_PASSWORD is missing` | Prerequisite P1: no 4-worker run is possible until this is set |
| `docs/benchmarks/5.0/` does not exist (WS-Q Q0) | `ls docs/benchmarks/` | Three W0 evidence files have no home yet; Q0 is the first commit |
| `pg_stat_statements` appears nowhere in the repo | `rg pg_stat_statements` | T8 records `not measured` unless it is enabled; check `SHOW shared_preload_libraries` first |
| `Compose E2E Gate` exists as job `e2e` (needs `kraken`, 30 min timeout); `ci.yml` has `workflow_dispatch`; release `needs` already contains `e2e` | `.github/workflows/ci.yml:8,583,804` | The 20 dispatches are possible today with `gh workflow run ci.yml`; no workflow edit needed for T2 |
| `gh` is installed (2.102.0) and authenticated as `Terminalkid09` | `gh auth status` | The gatekeeper work is not blocked on tooling |

## 2. Prerequisites — clear these before the first stack run

- **P1 — `KRAKEN_DB_PASSWORD`**: put a lab value in `.env` (never commit it), or
  pass `--env-file` for local runs. Without it `docker compose up` refuses to
  start and every acceptance command that needs the stack fails for a reason
  that has nothing to do with W0.
- **P2 — the evidence tree**: create `docs/benchmarks/5.0/` with `README.md`
  (Q2 format) and `index.md` listing every file the briefs name, `draft` for the
  ones that do not exist. This is WS-Q Q0, done by the same agent in the same
  branch because Wave 0 cannot produce evidence without it.
- **P3 — local tooling**: `pip install -r aegis-brain/requirements.txt` into
  `.venv315` after adding `prometheus-client==0.20.0`, so `pytest` and `ruff`
  both run in the same interpreter the container uses.
- **P4 — signing inputs for T5** (operator): `AEGIS_WINDOWS_PFX_BASE64`,
  `AEGIS_MSI_PFX_PASSWORD`, `AEGIS_GPG_PRIVATE_KEY`, `AEGIS_GPG_KEY_ID`, plus the
  cosign identity. The **negative** path can be written and tested today; the
  positive path waits on these and is the only thing in W0 that is blocked on a
  human. Ask for them in the first session, not on the last day.
- **P5 — Windows host for T4's live evidence and T8's agent RSS/CPU.** If it is
  not reachable, those rows say `not measured` and name the missing input. That
  is an acceptable Wave 0 outcome; a fabricated number is not.

## 3. Order, and the reason for it

`T6 → T5 → T1 → T2 → T3 → T4 → T7 → T8a → T8b`, then the 20 dispatches.

1. **T6 first (≈1 h).** A red verification tool is the defect this wave exists to
   remove; fixing it first means every later session starts from a green check
   it can trust.
2. **T5 second (≈2 h).** Independent of everything else, and its positive path
   is blocked on the operator (P4) — starting it early is how the wait does not
   land on the last day.
3. **T1 third (≈3 sessions).** The root cause. T2 and T3 are both written against
   its result, so anything before it is rework.
4. **T2 fourth (≈2 h).** Depends on T1: with a correct multiprocess exposition
   the assertion becomes deterministic and the bounded wait is a guard, not a
   wish.
5. **T3 fifth (≈1.5 sessions).** Inventory first, then the minimum move. Its
   measurements need the same 4-worker stack T1 left running.
6. **T4 anytime after T1 starts (≈1 session).** Go-only, no stack needed for the
   unit test; the live evidence needs the stack and 15 agents.
7. **T7 (≈10 min).** `CONTRACTS.md` is already in the docs branch; the task is to
   announce the freeze and record the commit hash. Nothing to write.
8. **T8 last, in two halves.** T8a is static (image sizes, DB size, row counts,
   slow queries, bundle size, agent RSS/CPU) and can run at any time. T8b is the
   ingest p95 / throughput number, and it must exist **before** T1 changes the
   ingest path and again after — so the file holds two rows per metric with the
   commit of each. Taking it only at the end would measure the new code and call
   it the baseline.

## 4. Session-by-session

### Session 1 — T6, T5 negative path, P2

- `ai_service.py`: delete the local `import json` at line 370; keep the
  module-level import. No other change in the function.
- Add `test_generate_threat_report_json_defined` to
  `aegis-brain/tests/test_ai.py` (the module that already covers
  `ai_service`) that calls `generate_threat_report` with a stub `call_llm` and
  asserts it does not raise `UnboundLocalError`. The test must fail on the old
  code — verify by reverting the import locally, not by believing it.
- `scripts/signing_preflight.py`: check the five variables plus the cosign
  identity, print the **complete** missing list, exit 1 with the list, exit 0
  with a one-line summary. Wire it into `packaging.yml` before the build steps;
  a production label without it passing is a refusal, not a warning.
- Create `docs/benchmarks/5.0/{README.md,index.md}` (P2).
- Acceptance: `bash scripts/ws_check.sh c` → exit 0;
  `python scripts/signing_preflight.py` → non-zero naming exactly the missing
  variables, and zero with dummy values exported;
  `pytest aegis-brain/tests -q -k threat_report`.

### Session 2–3 — T1

Files: `aegis-brain/app/core/metrics.py` (only module rewritten),
`aegis-brain/entrypoint.sh`, `aegis-brain/requirements.txt`,
`docker-compose.yml` (env only), `aegis-brain/tests/test_observability.py`,
`docs/benchmarks/5.0/metrics-multiprocess.md`.

1. Add `prometheus-client==0.20.0` to `aegis-brain/requirements.txt` (same pin as
   Kraken, so the project has one version, not two).
2. Rewrite `metrics.py` keeping the public shape — `inc(name, value, labels)`,
   `observe_hist`, `set_gauge`, `Timer`, `render_prometheus`, plus `fmt_labels`
   and `normalize_path_label` unchanged — over `prometheus_client` with
   `MultiProcessCollector`. Label strings arrive already formatted, so parse
   them into a dict once and cache the child per `(name, labels)`.
3. Declare the label set per family in one dict, and map a missing label to `""`
   (a Prometheus family cannot change labels after creation, and every worker
   must declare the same ones). Sets found today:
   `aegis_events_received_total{agent,type}`,
   `aegis_events_dropped_total{reason,agent}` ← currently also emitted with
   `reason` alone (`main.py:278,300`),
   `aegis_agent_errors_total{agent,error}`,
   `aegis_queue_depth{agent,stage}` ← currently also `stage` alone
   (`redis_consumer.py:107`),
   `aegis_retention_purged_total{table}`, `aegis_retention_pending_total{table}`,
   `aegis_commands_dropped_total{reason}`, `aegis_rule_errors_total{…}` (read the
   call site at `heuristic_engine.py:176` before declaring it).
4. Aggregation per type: counters and histograms `livesum`; `aegis_queue_depth`
   `livesum`; state gauges (`aegis_sensor_state`, `aegis_retention_last_run_ts`)
   must **not** sum — use `multiprocess.MultiProcessCollector` with the default
   registry and set them via `Gauge(..., multiprocess_mode="max")`.
5. Drop `<hist>_avg`. Update the one test that asserts it
   (`test_observability.py:16`) and add the `Changed` changelog entry. There is
   no dashboard in the repo consuming `_avg` (searched: only docs mention it),
   so the blast radius is one test plus prose.
6. `entrypoint.sh`: `mkdir -p` and **empty** `PROMETHEUS_MULTIPROC_DIR` before
   `exec`, in both branches (the root branch re-execs through `gosu`, so it has
   to happen before that `exec` too, after `chown`). Stale files from a dead
   worker keep contributing otherwise — that is a wrong number, not a warning.
7. `docker-compose.yml`: `PROMETHEUS_MULTIPROC_DIR: /tmp/prometheus` in the
   brain's `environment` block; `BRAIN_WORKERS` untouched (default 2, and the
   E2E gate keeps 2 — lowering it to hide a race is the defect).
8. Pre-register the declared families so the series set is stable across
   scrapes, including the ones with no writer yet.
9. Decide the `aegis_queue_depth` question from §1 in the open: keep the redis
   depth, turn the ingest line into a counter, and say so in the evidence file.

Acceptance (the brief's, verbatim): with `BRAIN_WORKERS=2` and `BRAIN_WORKERS=4`,
after N requests `aegis_http_requests_total` totals exactly N; two consecutive
scrapes may hit different workers and return the same series set; no series
disappears when a worker restarts; `aegis_sensor_state` reads 1 on a healthy
sensor with 4 workers — which requires the writer from §1, so add it in the
heartbeat path in this same task or record the row `not measured`.

Tests that will break and must be changed on purpose, not deleted:
`test_prometheus_render_has_types` (the `_avg` assert),
`test_metrics_concurrent_increments_are_exact` (reads `m._counters` directly —
rewrite it against `render_prometheus()` output; poking private state is what
made the old module feel tested), and the `render_prometheus()`-in-process tests
need a `PROMETHEUS_MULTIPROC_DIR` fixture (temp dir, set before the module is
imported) or they will raise at import time.

### Session 4 — T2

- `scripts/api_smoke.py`, `metrics()`: the plain `assert` becomes a bounded wait
  (≤10 s, 0.5 s steps), and the failure prints the parsed families, the labels
  it expected and the worker that served it. The acceptance is that the check
  fails on a 500 and on a body that never leaves the empty state within 10 s —
  both proven by a test, not a comment.
- Keep `release`'s `needs` list as it is (`e2e` at `ci.yml:583`).
- The 20 consecutive green dispatches are the **wave gate**:
  `gh workflow run ci.yml --ref <branch>` twenty times, results appended to
  `docs/RELEASES.md`. This is wall-clock (≈2 days) and starts as soon as T2 is
  merged — not on the last day.

### Session 5 — T3

Start from this candidate list (verified today), classify every row, and write
`docs/benchmarks/5.0/shared-state.md` **before** moving anything:

| Structure | File:line | Why it is a candidate |
|---|---|---|
| `_AGENT_SECRET_CACHE` | `app/core/agent_deps.py:75` | Caches agent token validity — a worker that has not seen the revocation still accepts the old token |
| `_rules_cache` | `app/api/v1/rules.py:46` | Two workers can answer different rule sets; detection consistency |
| `_SOURCE_AGENT_CACHE` | `app/services/siem_pipeline.py:39` | Two workers can create two synthetic agents for one source name |
| `_REDIS_DOWN_UNTIL` | `app/core/rate_guard.py:61` | Circuit state is per process; one worker backs off, the other keeps hammering |
| `_TG_CACHE` | `app/services/app_settings.py:118` | Settings read per process; benign until a write does not propagate |
| `_OUI_CACHE` | `app/api/v1/discovery.py:29` | Static vendor prefix table; duplicate-safe by construction |
| `_partitions_ready` | `app/services/siem_store.py:65` | Partition existence is a DB fact cached per worker |
| `_consumer` / `_retention_task` / `_engine` | `main.py:102`, `retention.py:188`, `correlation.py:373`, `rules/sigma/engine.py:218` | One task per worker is legitimate; record it so nobody "fixes" it |

Move only what the classification says must be shared, with a TTL and an
explicit degradation path. Acceptance: 20 concurrent `/enroll` from one IP →
exactly 10 × 429 with 2 and with 4 workers; the same `event_id` to two workers is
stored once with `aegis_events_duplicate_total` incremented once; losing a
replica during ingestion loses no accepted event (drill output kept).

### Session 6 — T4

`aegis-agent`: honour `Retry-After` and `X-RateLimit-Reset` on `/enroll` and
telemetry ingestion, with jitter, a cap and a declared maximum of attempts; a
429 without headers falls back to exponential backoff; a persistent 401/403 fails
fast. Acceptance: 15 agents enrolling from one IP within 60 s all succeed, none
exits permanently, none waits more than 2× the header. Go test against a fake
Brain first, live run second.

### Session 7 — T8

`docs/benchmarks/5.0/baseline.md`, one row per metric with command, host
description and raw output path:

- ingest p95 and sustained throughput at 200 rps (`scripts/pilot_soak.py`),
  **before** and **after** T1/T3, two rows each;
- agent RSS/CPU at 10 s interval, Linux and Windows — `not measured` if the
  Windows host is absent (P5);
- image sizes for Brain, Postgres, Redis, Caddy, frontend;
- database size, row counts on hot tables, five slowest queries from
  `pg_stat_statements` — `not measured` if `shared_preload_libraries` does not
  include it, and the file says so;
- frontend bundle total and largest chunk, gzipped.

## 5. Leaving Wave 0 — the checklist, with the commands

- [ ] `bash scripts/ws_check.sh w0` → exit 0 (requires T6).
- [ ] `bash scripts/ws_check.sh c` → exit 0.
- [ ] `BRAIN_WORKERS=4 docker compose up -d aegis-brain` + the 200-request
      counter probe, numbers in `metrics-multiprocess.md`.
- [ ] `pytest aegis-brain/tests/test_observability.py -q` and
      `pytest aegis-brain/tests/test_multiworker_state.py -q` → green against a
      real Redis.
- [ ] 20 consecutive green `Compose E2E Gate` dispatches, recorded in
      `docs/RELEASES.md`.
- [ ] `docs/PLAN_5.0/STATUS.md`: one block per task, `check:` with the command
      and its real exit status, `evidence:` pointing at the file, `state:` done
      or `blocked` with the missing input named (P4 and P5 are the only two
      legitimate blockers).

## 6. What will actually go wrong

| Risk | Guard |
|---|---|
| Label set declared twice differently → `ValueError` at import, container crash-loops | One dict in `metrics.py`, a test that asserts every family's declared labels equal its `_HELP` entry, and the 4-worker boot in the acceptance |
| `PROMETHEUS_MULTIPROC_DIR` not empty on restart → numbers from a dead worker | Clean in `entrypoint.sh` before `exec`, plus a test that a stale `.db` file in the dir does not appear in the exposition after the clean |
| State gauges summed across workers → `aegis_sensor_state` reads 2 or 4 | `multiprocess_mode="max"` and the 4-worker acceptance row |
| Tests that poke `_counters` "pass" and prove nothing | Rewrite them against the exposition; a test that touches private state is a test of the implementation, not of the number |
| `aegis_queue_depth` fixed silently | It is decided in writing in the evidence file, because changing what a series means is a `Changed` entry, not a bug fix |
| The 20 dispatches become the long pole | Start them the day T2 merges; they are wall-clock and cannot be compressed by running more sessions |

## 7. The first ninety minutes

```bash
git checkout -b 5.0/w0-evidence
# T6
.venv315/Scripts/ruff.exe check aegis-brain/app/services/ai_service.py --select F823   # 1 error, line 350
# ... remove the local `import json`, add the test ...
bash scripts/ws_check.sh c                                                            # must exit 0

# P1 — then the stack can start at all
grep -c '^KRAKEN_DB_PASSWORD=$' .env                                                  # 1 = empty value
# set a lab value in .env (not committed), then:
BRAIN_WORKERS=4 docker compose up -d aegis-brain
curl -s localhost:8000/metrics | head -3                                              # today: "# no metrics yet"
```

The last line is the defect in one command: a healthy 4-worker brain with
traffic that reports no metrics is what Wave 0 exists to make impossible.
