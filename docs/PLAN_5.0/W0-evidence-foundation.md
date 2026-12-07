# W0 — evidence foundation

Role: one agent, serial. Branch `5.0/w0-evidence`. Wave 0. Blocks every other
workstream, so nothing here is optional and nothing here is a refactor.

This brief says **what must be true**. `W0-action-plan.md` says in what order to
do it, in which files, and what is already broken in the repo today — read both,
the plan first.

Outcome: the repo can measure itself honestly — the E2E gate stops producing
false reds, `/metrics` is correct with N workers, shared state is proven, the
agent honours the rate limit it is given, and a missing production signing key
is one clear message instead of a surprise during a release.

---

## Invariants (do not break these)

1. `/enroll` stays **10 requests per minute per source IP**. No test may raise
   it, no code may bypass it, no workstream after this one may touch it.
2. `BRAIN_WORKERS=2` stays the E2E default. Lowering it to hide a race is the
   defect, not the fix.
3. Italian code comments are left as they are; new comments are English.
4. A red check is fixed at the cause. Never add a retry, a sleep, or a weaker
   assertion to a release-gating job.

## T1 — Metrics with N workers (the root cause)

`aegis-brain/app/core/metrics.py` keeps a registry in memory, per process.
Families are emitted only once they have samples, and the HTTP middleware counts
a request after the handler runs — so a scrape served by a freshly started
worker returns `# no metrics yet`. Measured on tag run `45241292544`.

Migrate to `prometheus_client` multiprocess mode. Sizing measured during design
review, keep it in mind when estimating:

- 26 metric call sites in 6 files: `app/api/v1/telemetry.py` 13, `app/main.py` 4,
  `app/services/redis_consumer.py` 4, `app/services/retention.py` 3,
  `app/services/command_queue.py` 1, `app/rules/heuristic_engine.py` 1. Keep the
  public shape (`inc`, `observe_hist`, `set_gauge`, `render_prometheus`) so call
  sites do not change; the diff stays inside one module plus tests.
- Label sets are not uniform per family today: `aegis_events_dropped_total`
  appears with `reason` alone and with `reason` + `agent`. A Prometheus family
  cannot change its label names after creation and every worker must declare the
  same ones — declare the set in code, map a missing value to `""`.
- Aggregation differs by type: `aegis_queue_depth` and retention counters sum
  across workers (`livesum`); `aegis_sensor_state` must not, or two workers
  reporting a healthy sensor render state `2`.
- `<hist>_avg` disappears. Consumers move to `rate(_sum)/rate(_count)`; that is
  a `Changed` entry in the changelog, not `Fixed`.
- `PROMETHEUS_MULTIPROC_DIR` must start empty on every boot or the files of a
  dead worker keep contributing. The clean belongs in `aegis-brain/entrypoint.sh`
  (it already runs before `exec uvicorn`), never in the app process, where
  workers would race each other.

Acceptance: with `BRAIN_WORKERS=2` and `BRAIN_WORKERS=4`, after N requests
`aegis_http_requests_total` totals exactly N; two consecutive scrapes may hit
different workers and return the same series set; no series disappears when a
worker restarts; `aegis_sensor_state` reads `1` on a healthy sensor with 4
workers. Evidence file: `docs/benchmarks/5.0/metrics-multiprocess.md`.

Verify: `BRAIN_WORKERS=4 docker compose up -d aegis-brain`, then
`python scripts/api_smoke.py ...`, plus a probe of 200 requests asserting the
counter; `pytest aegis-brain/tests/test_observability.py -q`.

Note: `prometheus-client` is already pinned by
`services/kraken/requirements.txt`, so it is not a new dependency for the
project — it is a new line in `aegis-brain/requirements.txt`. Dependency changes
are additive and need the gatekeeper's approval in the PR description.

## T2 — The gate asserts the contract, not a race

`scripts/api_smoke.py` currently asserts `aegis_http_requests_total` in the
first `/metrics` body (around lines 136–141, message `metrica http assente`).
With T1 merged the assertion becomes deterministic. Keep a bounded wait (≤ 10 s)
as a guard, and make the failure self-explaining: on failure print the parsed
worker and label set, so the next red does not need a rerun to diagnose.

Acceptance: the smoke check fails on a 500 and on a body that never leaves the
empty state within 10 s — both proven by a test, not by a comment. `release`
keeps `needs: [..., e2e]`.

The **20 consecutive green runs** of `Compose E2E Gate` are dispatched by the
gatekeeper (`gh workflow run`) and recorded in `docs/RELEASES.md`. They are the
Wave 0 gate: they are not moved into Wave 1 to save a day, because the wave that
measures nothing measurable is the one this plan exists to avoid.

Verify: `pytest aegis-brain/tests/test_observability.py -q`; one manual
twice-scrape run against the 4-worker stack.

## T3 — Shared state inventory, then the minimum move

Inventory every in-process dict/cache under `aegis-brain/app/` and classify each
as safe-to-duplicate or must-be-shared. The inventory is the first deliverable;
do not write to Redis before it exists. Move only what must be shared, with a
bounded TTL and an explicit degradation path (never a silently correct-looking
answer).

Acceptance: 20 concurrent `/enroll` requests from one IP return exactly 10 × 429
with 2 workers and with 4; the same `event_id` delivered to two workers is
stored once with `aegis_events_duplicate_total` incremented once; losing a
replica during ingestion loses no accepted event.

The inventory is committed at `docs/benchmarks/5.0/shared-state.md`, and it is
the **closed list** WS-A A1 works from: a cache that is not in it is an addition
to the evidence, not a Wave 0 omission.

Verify: new `aegis-brain/tests/test_multiworker_state.py` against a real Redis;
`scripts/ha_failure_drill.sh` with the output kept under
`docs/benchmarks/5.0/`.

## T4 — Agent retry under the documented limit

`aegis-agent` honours `Retry-After` and `X-RateLimit-Reset` on `/enroll` and
telemetry ingestion, with jitter, a cap and a declared maximum of attempts. A
429 without headers falls back to exponential backoff. A persistent 401/403
still fails fast — no retry storm.

Acceptance: 15 agents enrolling from one IP within 60 s all succeed, none exits
with a permanent error, none waits more than 2× what the header suggested.

Verify: Go test against a fake Brain returning 429 with headers; `go test ./...`
in `aegis-agent/`; live run recorded as evidence.

## T5 — Production signing is a preflight, not a discovery

**Create `scripts/signing_preflight.py`** — it does not exist today, and a brief
that reads as if it does is a worker looking for a file for twenty minutes. It
checks the environment and exits with the exact
missing variable list before any build starts (`AEGIS_WINDOWS_PFX_BASE64`,
`AEGIS_MSI_PFX_PASSWORD`, `AEGIS_GPG_PRIVATE_KEY`, `AEGIS_GPG_KEY_ID`, and the
cosign identity). The tag workflow refuses to label a release production when
the preflight did not pass; `PILOT_SIGNING.txt` stays mandatory for pilot
releases.

Acceptance: preflight fails with a precise message when one variable is missing
and passes with all of them; a release without operator keys is labelled pilot
and says so.

Verify: `python scripts/signing_preflight.py` twice, negative and positive, both
in CI with dummy inputs; `python scripts/youtrack_import.py`-style exit codes
(0 pass, non-zero with the list).

## T6 — Make the baseline green so the check is usable

Running `scripts/ws_check.sh c` today fails on a pre-existing defect, and that is
not a reason to weaken the check — it is the reason to fix the defect here.

`aegis-brain/app/services/ai_service.py:350` (`generate_threat_report`)
references `json` inside an f-string before the import in the same function:
`ruff` reports `F823 Local variable json referenced before assignment`, and the
path raises `NameError` the first time it is reached.Fix the import order, add the test that would have caught it
(`test_generate_threat_report_json_defined`, which `-k threat_report` selects),
and note the severity honestly in the changelog: a latent crash, not a
vulnerability.

Why it is in Wave 0 rather than in WS-A: a verification script that is red
before the first line of work trains every agent to ignore it. That is the same
class of failure as the false-red gate this wave exists to remove.

Verify: `scripts/ws_check.sh c` exits 0; `pytest aegis-brain/tests -q -k
threat_report`.

## T7 — Freeze the contracts

Merge `docs/PLAN_5.0/CONTRACTS.md` unchanged, or with the gatekeeper's edits, and
announce it. Every later workstream reads it before its first commit.

## T8 — The baseline every later number is measured against

Every target in `PLAN_5.0.md` ("Non-functional targets") is a budget against a
number taken **before** the work starts, on one host, with one method. Without
this task those rows are opinions with a table around them.

Record in `docs/benchmarks/5.0/baseline.md`, each with the exact command and the
host description:

- ingest p95 latency and sustained throughput at 200 rps (`scripts/pilot_soak.py`);
- agent RSS and CPU with a 10 s snapshot interval, on Linux and on Windows;
- image sizes for Brain, Postgres, Redis, Caddy, frontend;
- database size, row counts per hot table, and the five slowest queries from
  `pg_stat_statements` (or the `EXPLAIN` output when it is not enabled);
- frontend bundle size, total and largest chunk, gzipped.

Acceptance: a second run of the same command reproduces each number within the
noise you declare in the file. Where a measurement cannot be taken (no Windows
host, no `pg_stat_statements`), the row says `not measured` and names the missing
input.

Verify: the commands are in the file and were run; `scripts/ws_check.sh w0`
exits 0.

## Leaving Wave 0

- `scripts/ws_check.sh w0` exits 0 (which requires T6; see the note there).
- The 20-run dispatch series for `Compose E2E Gate` has finished green: it is the
  Wave 0 gate, not a parallel activity, and it is recorded in `docs/RELEASES.md`.
- `docs/PLAN_5.0/STATUS.md` has one block per task above, each with its evidence
  file.
