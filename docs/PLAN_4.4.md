# Aegis 4.4 — Action plan

> **Superseded on 2026-11-25 by `docs/PLAN_5.0.md`.** The 4.4 fixes below were
> folded into 5.0 Wave 0 (they remain the first thing to land), and the requests
> listed under "Requested additions" became workstreams WS-N and WS-U. This
> file is kept as the record of how the scope was decided, not as the plan.

Status: 2026-11-24. Working plan for the whole `4.4.0` cycle, written after
`v4.3.0` was published (`0c92ce5`, 70 assets, tag run `45433766631` green).

`4.3.0` is closed as a controlled-pilot release. Its declared limits stay true:
packages are pilot-signed (self-signed), the 7-day soak is not complete, and the
Compose E2E gate has one known false-red. 4.4 exists to remove those limits
rather than to add features, with two exceptions that are already promised in
the 4.3 notes (agent retry and Kraken lab expansion).

## What 4.4 must fix, in priority order

1. **Gate reliability.** A release must not depend on a rerun. `Release
   Artifacts` needs `e2e`, so a false red on the tag stops publication.
2. **Multi-worker correctness.** `BRAIN_WORKERS=2` is the default, but
   `/metrics` (and any in-process state) is per process. The declared HA is not
   proven while that is true.
3. **Agent resilience under the documented rate limit.** `/enroll` stays at
   10 requests per minute per source IP; the agent must honour
   `Retry-After`/`X-RateLimit-Reset` instead of failing the enrollment.
4. **Production signing path.** The code exists; the operator input does not.
   4.4 must make the missing input a single fail-closed preflight, not a
   discovery during a release.
5. **Detection quality measured on a real corpus**, not on a synthetic set.
6. **Kraken lab expansion** and the observability defects already tracked in
   YouTrack.

## Constraints that do not change

- `/enroll` keeps 10 requests/minute/IP. It is an anti-brute-force control, not
  a tunable.
- Release assets are immutable and upload refuses to overwrite. The signed
  bundle keeps its closed manifest list.
- The packaging job stays fail-closed: a missing signature skips the package,
  it does not publish an unsigned one.
- Docs and commits stay in English. Translation of the remaining ~720 lines of
  Italian code comments is **out of scope** for 4.4 (explicit decision,
  2026-11-24) and is not a release gate.
- Branch protection is not modified to make a job pass.

---

## Work packages

| ID | Outcome | Input required | Depends on |
|---|---|---|---|
| WP-01 | E2E gate no longer produces false reds | none | — |
| WP-02 | `/metrics` is correct with N workers | none | — |
| WP-03 | Shared state proven at 2 and 4 workers | none | WP-02 design |
| WP-04 | Agent retry honours 429 headers | none | — |
| WP-05 | Agent recovery verified after a hard kill | Windows + Linux host | — |
| WP-06 | Production signing is a one-command, fail-closed path | PFX + GPG key + cosign identity | operator |
| WP-07 | Detection quality on a real labelled corpus | corpus + authorized sample | operator |
| WP-08 | Kraken lab: scenarios, multi-host, retention | lab hosts | — |
| WP-09 | Release asset surface justified and pruned | none | — |
| WP-10 | 7-day soak completed and recorded | dedicated host | — |
| WP-11 | Multi-host failover drill executed | 2+ hosts | — |
| WP-12 | Docs and roadmap reflect the published state | none | — |

### WP-01 — E2E gate reliability

**Problem.** `scripts/api_smoke.py` asserts `aegis_http_requests_total` in the
first `/metrics` body. Metrics are per process and emitted only for families
that already have samples, and the middleware counts a request after the
handler. With `BRAIN_WORKERS=2`, a scrape served by a worker that has handled
no request yet returns `# no metrics yet`. Measured: tag run `45241292544`,
`[FAIL] (A) metrics exposition: metrica http assente`, `/metrics` returned 200.

**Scope.** Fix the check to assert the real contract instead of a race, and
make the failure diagnosable.

- The smoke check scrapes with a bounded wait (≤ 10 s) while the body is the
  empty exposition, then fails. A real outage still fails: the wait only
  covers "200 but no samples yet", never an error status or a missing endpoint.
- `docker-compose.yml` keeps `BRAIN_WORKERS=2` for the E2E stack; do not lower
  it to hide the race — WP-02 fixes the cause.
- The job prints the parsed worker/label set on failure, so the next red is
  self-explaining.
- `aegis-brain/tests/test_observability.py` gains a test that a fresh process
  answers `/metrics` with a stable contract under the wait rule.

**Acceptance criteria.**
- 20 consecutive `Compose E2E Gate` runs on `main` (manual dispatch) are green;
  the count is recorded in `docs/RELEASES.md`.
- The smoke still fails when `/metrics` returns 500 or the body never leaves
  the empty state within 10 s.
- `release` keeps `needs: [..., e2e]`.

**Verification.** `python scripts/api_smoke.py --base ... --email ... --password ...`
plus the 20-run dispatch series; `pytest aegis-brain/tests/test_observability.py`.

### WP-02 — Metrics with multiple workers

**Decision to make (before code).** Two viable shapes:

- **A. `prometheus_client` multiprocess mode** (`PROMETHEUS_MULTIPROC_DIR`,
  per-process shards, aggregated at scrape). Correct by construction, adds one
  well-known dependency; `render_prometheus()` and its hand-written exposition
  are replaced.
- **B. Keep the custom registry, add a worker label and aggregate in Redis.**
  No new dependency, but scraping now depends on Redis and the exposition is
  still hand-written.

Recommendation: **A**. It removes an in-house exposition formatter, fixes the
first-scrape race by construction, and the dependency is a single, widely
audited package. Decision recorded in the PR and in the observability section
of `docs/OPERATIONS.md`.

**Acceptance criteria.**
- With 2 and with 4 workers, `aegis_http_requests_total` after N requests
  totals N (±0) across scrapes.
- Two consecutive scrapes can hit different workers and return the same series
  set.
- `api_smoke.py` no longer needs the wait from WP-01 (keep the wait anyway as
  a guard).
- No metric disappears when a worker restarts.

**Verification.** `BRAIN_WORKERS=4 docker compose up -d aegis-brain` +
`scripts/api_smoke.py` + a concurrency probe that issues 200 requests and
asserts the counter total.

### WP-03 — Shared state and the HA claim (AEGIS-OPS-007)

**Problem.** Rate limiting is Redis-backed, but dedup, cache and WebSocket
fan-out are per process. `docs/HA.md` describes an HA deployment that has never
been tested with real replicas.

**Scope.**
- Inventory every in-process dict/cache in `aegis-brain/app/` and classify each
  as safe-to-duplicate or must-be-shared.
- Move what must be shared to Redis, with a bounded TTL and a failure mode that
  degrades explicitly (never silently correct-looking).
- Prove `/enroll` still enforces 10/min per IP across workers: 20 requests from
  one IP return exactly 10 × 429 regardless of which worker answers.
- Dedup: the same `event_id` delivered to two workers is stored once.
- Run `docker-compose.ha.yml` with two Brain replicas behind Caddy and execute
  the documented failover drill.

**Acceptance criteria.**
- 20 concurrent `/enroll` requests from one IP: 10 accepted, 10 rejected with
  `Retry-After`, with 2 and with 4 workers.
- Duplicate delivery to two workers: one row, `aegis_events_duplicate_total`
  incremented once.
- Replica loss during ingestion loses no accepted event (outbox/replay
  evidence recorded).
- `docs/HA.md` states exactly what is proven and on which topology.

**Verification.** New `aegis-brain/tests/test_multiworker_state.py` against real
Redis; `scripts/ha_failure_drill.sh` evidence file under `docs/benchmarks/4.4/`.

### WP-04 — Agent retry under the enrollment rate limit

**Scope.** `aegis-agent` honours `Retry-After` and `X-RateLimit-Reset` on
`/enroll` and on telemetry ingestion, with jitter, a cap and a declared maximum
number of attempts. The Windows installer and the one-liner keep their current
behaviour; a fleet rollout still uses batches, as the runbook says.

**Acceptance criteria.**
- 15 agents enrolled within 60 s from one IP: all succeed, none exits with a
  permanent error, none exceeds 2× the wait suggested by the header.
- A 429 without headers falls back to exponential backoff with jitter.
- A persistent 403/401 still fails fast (no retry storm).
- `/enroll` limit is unchanged in code and in tests.

**Verification.** New Go test against a fake Brain that returns 429 with the
headers; `go test ./...`; live run with 15 agents recorded in
`docs/benchmarks/4.4/`.

### WP-05 — Agent recovery after a hard kill

**Scope.** The MSI already configures three restarts at 5 s; 4.3 documented the
service recovery as planned. 4.4 proves it and fixes what the proof finds:
spooled events survive a `Stop-Process -Force` / `SIGKILL`, the agent reuses
its identity instead of re-enrolling, and the outbox drains without duplicates
beyond the declared at-least-once.

**Acceptance criteria.**
- Windows: kill -9 equivalent, service back within 30 s, spooled batch
  delivered, agent id unchanged, no second enrollment row.
- Linux: `systemctl kill -s SIGKILL`, same assertions.
- A corrupt spool file is quarantined and never blocks the outbox.

**Verification.** `scripts/persistence_check.py --live-windows/--live-linux`
plus a manual evidence block in `docs/PERSISTENCE.md`.

### WP-06 — Production signing (operator input)

**Problem.** The `production-signing` environment is empty: no
`AEGIS_WINDOWS_PFX_BASE64`, `AEGIS_MSI_PFX_PASSWORD`, `AEGIS_GPG_PRIVATE_KEY`,
`AEGIS_GPG_KEY_ID`. Every release so far is pilot-signed by design.

**Scope.**
- `scripts/signing_preflight.py`: checks the environment and fails with the
  exact missing variable list, before any build starts.
- `scripts/verify_release_signatures.py`: runs against a published release and
  asserts `Valid` Authenticode with timestamp, GPG-signed deb, and a cosign
  bundle matching `SHA256SUMS.txt`.
- The tag workflow refuses to label a release as production when the preflight
  did not pass; `PILOT_SIGNING.txt` stays mandatory for pilot releases.
- `docs/RELEASE_SIGNING.md` documents the operator steps and the verification
  command.

**Acceptance criteria.**
- Preflight fails with a precise message when one variable is missing, and
  passes with the five set.
- With operator keys, a tag run produces packages whose signatures verify with
  the script; without them, the release is labelled pilot and says so.
- No test-signed MSI is ever attached (existing rule, covered by a test).

**Verification.** `python scripts/signing_preflight.py` (negative and positive
cases in CI with dummy inputs); `python scripts/verify_release_signatures.py
--tag v4.4.0` after publication.

### WP-07 — Detection quality on a real corpus (AP-127)

**Scope.** Freeze the synthetic 4.3 set, add a benign corpus of legitimate
admin tools with unusual arguments, and measure precision/recall per host and
per day. Close the single declared FN (`/etc/shadow`, T1003.008): either
collect file-access auditing or state explicitly that the rule is unsupported
without it and stop scoring it as a miss.

**Acceptance criteria.**
- Recall ≥ 0.98 and zero false positives on the clean-host corpus, or every
  remaining miss/false positive is listed with an owner and a reason.
- Severity correctness ≥ 90% on the labelled set.
- Results recorded in `docs/benchmarks/4.4/detection-quality.md` next to the
  raw JSON, reproducible with one command.

**Verification.** `scripts/ap127_evidence.py` against the corpus; the run is
not accepted without the corpus path and its checksum.

### WP-08 — Kraken lab expansion

**Scope.** From `docs/ROADMAP_LIVE_VALIDATION.md` Phase 3: scenario/assertion
engine, per-sensor port profiles, source-IP preservation on Linux, multi-host
decoys, and a signed `xrdp` log shipper. Plus the tracked observability
defects: sample retention (KRAKEN-OPS-003), bounded `sha256_prefix` and
`country` labels (KRAKEN-OPS-001/002), declared pagination beyond 200 rows
(KRAKEN-OPS-004).

**Acceptance criteria.**
- A scenario file declares expected events; the runner asserts them and exits
  non-zero on a miss.
- Source IP is preserved end to end on Linux; the limitation on other platforms
  is documented.
- Sample retention is enforced by a job, not by manual cleanup.
- Label cardinality is bounded and proven by a test.

**Verification.** `pytest services/kraken/tests`; lab run evidence in
`docs/benchmarks/4.4/kraken-lab.md`.

### WP-09 — Release asset surface

**Answer to "70 assets is a lot".** It is proportionate, not accidental:
32 files are packages plus their `sha256`/`asc`/`signing.json` sidecars, 6 are
SBOMs, 6 are integrity/signing artifacts, 5 are bundles, 4 are agent archives,
17 are docs and config that mirror the repository. Nothing in the set is
unverifiable, and every package needs its sidecar because `ak update` reads it.

There is still redundancy worth removing, with a rule: **no removal may break a
documented consumer** (`ak update --latest`, `--require-agent`, the install
one-liners, `release-smoke.py`).

**Candidates for review.**
- `unified-latest.tar.gz` / `unified-latest.zip`: duplicate the versioned
  archives and defeat reproducibility (they change under a fixed URL).
- `sbom.cyclonedx.json` at the root: overlaps the per-image SBOMs.
- `frontend.zip` vs `aegis-suite-*.tar.gz`: confirm what each is for and keep
  one if they contain the same tree.

**Acceptance criteria.**
- Every remaining asset has one line in `docs/RELEASES.md` explaining why it
  exists and who consumes it.
- `release-smoke.py` allowlist updated in the same change; the selftest passes.
- Target: ≤ 62 assets without removing a single package or sidecar.

**Verification.** `python scripts/release-bundle-selftest.py`;
`python scripts/release-smoke.py --require-agent` on the built bundle; a dry-run
`ak update --latest` against the new asset set.

### WP-10 — 7-day soak

**Scope.** Run `scripts/soak_7d.py` on a dedicated host for seven continuous
days with the sleep guard active, then record throughput, lost events, RSS
growth and readiness in `docs/benchmarks/4.4/soak-7d.md`.

**Acceptance criteria.**
- 7 × 24 h continuous, no wall-clock gap above two sampling intervals.
- 0 lost events, 0 5xx, RSS growth bounded and stated.
- The report is linked from `CHANGELOG.md` and `docs/PRODUCTION_VALIDATION.md`.

**Verification.** The generated JSON plus the report; a run with a gap is
rejected by the script, and that rejection is part of the evidence.

### WP-11 — Real failover drill

**Scope.** Multi-host PostgreSQL/Redis failover using
`scripts/multi_host_failure_drill.sh` on at least two hosts, plus the documented
restore of the encrypted backup. `docs/HA.md` currently describes intent.

**Acceptance criteria.**
- Primary loss during ingestion: no accepted event lost, recovery time
  measured and stated.
- Restore from backup verified against a disposable instance.
- The topology used and the commands are in the evidence file.

**Verification.** Evidence file under `docs/benchmarks/4.4/`; `docs/HA.md`
updated in place with what is proven and what remains untested.

### WP-12 — Documentation truth

**Scope.**
- `docs/RELEASE_GATE_4.3.md` reflects the published release, not "nothing is
  published".
- `docs/ROADMAP_LIVE_VALIDATION.md` Phase 3 points to this plan instead of
  duplicating it.
- `CHANGELOG.md` `[Unreleased]` is filled as work lands, never at the end.
- `README.md` verification commands still run from a clean checkout.

**Verification.** Links resolve; every command in the docs is executed at least
once during the cycle and its result recorded.

---

## Sequence

Order is by risk: the two items that can block a release come first.

**P0 — unblock the release (WP-01 + WP-02, one PR).** If only one thing ships
in 4.4, it is this: the gate stops producing false reds and metrics are correct
with N workers. They cannot be split — the deterministic assertion only holds
once the exposition is identical on every worker.

**P1 — correctness under load (WP-03, WP-04).** Shared state, rate limit across
workers, agent retry. These are the ones a pilot at 100 hosts will hit.

**P2 — operator unblock (WP-06, WP-05).** Production signing as a verified
path, plus crash recovery on both platforms.

**P3 — evidence (WP-07, WP-10, WP-11).** Detection quality, soak, failover.
These run in parallel and take wall-clock time, not developer time; start them
early even if they report late.

**P4 — product (WP-08).** Kraken lab expansion and the label/retention fixes.

**P5 — closing (WP-09, WP-12).** Asset surface, docs, release notes, tag.

## Definition of done for 4.4.0

- [ ] WP-01: 20 consecutive green E2E runs on `main`, recorded.
- [ ] WP-02/03: metrics and rate limit correct at 2 and 4 workers, tests in CI.
- [ ] WP-04/05: retry and recovery proven with Go tests and live evidence.
- [ ] WP-06: preflight + verification script merged; release labelled honestly
      (production only with operator keys).
- [ ] WP-07: measured precision/recall on the real corpus, every miss explained.
- [ ] WP-08: scenario assertions and retention enforced in CI.
- [ ] WP-09: every asset justified; smoke allowlist updated.
- [ ] WP-10/11: soak and failover evidence recorded, or explicitly declared
      not executed with the missing input named.
- [ ] `CHANGELOG.md` has a dated `[4.4.0]` section; version literals bumped
      everywhere `version_guard` checks.
- [ ] Tag run green on the first attempt (that is WP-01's real acceptance).

## Out of scope for 4.4

- Translation of the remaining Italian code comments and `.env.example` notes
  (deferred by decision; operator-facing docs are already English).
- Windows server availability before login (post-4.3, unscheduled; needs the
  service-wrapper / Hyper-V / native-service decision).
- Kubernetes, Kafka/Redpanda, multi-tenancy: 5.0 gates.
- Agent rollback to Guard/NodeTrace (excluded from the 4.3 contract and not
  reintroduced).
- Real malware detonation certification and production FP/FN as a warranty:
  requires an authorized lab, and the results are evidence, not a certificate.
- Redesign of the release asset list beyond WP-09 (no renaming of packages:
  `ak update` resolves by name).

## Risks and rollback

| Risk | Mitigation |
|---|---|
| Metrics migration changes dashboards silently | Ship WP-02 with the old and new exposition compared in a test; document the new series in `docs/OPERATIONS.md`. |
| Shared-state move degrades ingestion latency | Measure before/after with `scripts/pilot_soak.py`; keep the 200 rps gate. |
| Soak or corpus evidence arrives late | Start in P0 as background work; 4.4.0 does not depend on marketing dates, and the report says what was not executed. |
| Production keys never arrive | WP-06 ships the fail-closed preflight and keeps the pilot label; the release is honest without them. |
| A new gate red appears during P5 | Fix the cause; do not add retries to `release`, do not remove `e2e` from `needs`. |

Rollback for the product work is the same boundary as 4.3: previous package
plus a compatible database restore. Rollback for the CI work is a revert of the
workflow commit; it does not affect published artifacts.

## Tracking

One GitHub issue per work package, labels `4.4` and the area (`ci`, `brain`,
`agent`, `kraken`, `release`, `docs`). The YouTrack export
(`docs/youtrack_tickets.csv`) keeps the finding IDs; `scripts/youtrack_import.py`
still needs `YOUTRACK_URL`, `YOUTRACK_TOKEN` and `YOUTRACK_PROJECT`, which are
not configured, so **no YouTrack issue exists for this cycle yet**.

---

## Requested additions (2026-11-25) and where they belong

The requests that arrived after this plan was written are below. Each one is
placed deliberately: 4.4 exists to remove declared limits, and every large
feature added to it pushes the tag out without making the release more honest.

### Wanted in 4.4 (fits the current promise)

- **Kraken lab made configurable** (expands WP-08). Declarative scenario files
  (sensors, ports, expected events, assertions), per-sensor profiles instead of
  hard-coded listeners, and a runner that exits non-zero when an expected event
  is missing. This is what turns the lab from a demo into a reusable asset, and
  WP-08 already carries the retention and label fixes it needs.
- **Aegis small defects already tracked** (no new work package): the frontend
  ships one 682 kB chunk (`AEGIS-OPS-003`), 25 lint warnings
  (`AEGIS-OPS-004`), `arp -a` through a shell (`AEGIS-OPS-006`). Each is hours,
  not days, and the first one has a measurable effect on first paint.
- **Agent hardening that belongs with WP-04/WP-05**: the device secret must not
  travel in `curl` argv where `/proc/<pid>/cmdline` exposes it
  (`AEGIS-SEC-011`), and the command queue must stop dropping the oldest
  entries silently (`AEGIS-LOGIC-003`, already surfaced by
  `aegis_commands_dropped_total`).
- **UI/UX: one slice, not the overhaul.** A full information-architecture
  rewrite inside 4.4 would either delay the tag or ship half-designed. The 4.4
  slice is: a written audit of the current screens (what the analyst does, where
  they lose time), design tokens (spacing, type scale, colour for states), and
  the three screens that carry the product (fleet, event timeline, alert
  triage) rebuilt on those tokens with keyboard navigation and the bundle split
  from `AEGIS-OPS-003`. Everything else waits.

### Belongs to 4.5, by the decision already in the repo

- **Firewall and DNS policy.** `docs/archive/ROADMAP.md`, `PLAN_POST_4.3.md` and
  `PRODUCTION_VALIDATION.md` all state 4.5 for this, and the 7-day soak was
  explicitly deferred until after it. The feature is not small: rules with TTL,
  scope, dry-run, approval, audit and rollback; `nftables`/`ipset` on the host;
  DNS sinkhole only where the resolver is managed; connectors for pfSense/
  OPNsense/FortiGate/UniFi and for AWS SG / Azure NSG / GCP firewall; plus the
  CDN/shared-IP protection, which is the part that makes `block_ip` dangerous in
  the first place. Putting it in 4.4 would displace the soak and the failover
  evidence — the two items that make the HA claim true. Recommendation: keep 4.5
  as **Network Visibility** and start its design in 4.4 only as a written
  spec + provider-agnostic rule model, with no code.
- **Full dashboard and UX overhaul.** Needs the design audit above as input,
  a component library, and the Kraken consoles in the same system. It is a
  cycle of its own; doing it as a big-bang rewrite mid-release is how a release
  loses its date and its quality at the same time.
- **Kraken multi-host lab orchestration.** Building on the configurable lab in
  WP-08: several decoy hosts, shared scenario, cross-host assertions. Needs
  two or more hosts to be meaningful, which the operator does not have yet.

### Open questions this raises

1. Do you want firewall/DNS moved into 4.4 after all? If yes, say which of
   WP-10 (soak), WP-11 (failover) or WP-07 (corpus) is dropped to pay for it —
   the plan's promise is those three, so the trade has to be explicit.
2. For the UI/UX slice: confirm the three screens above are the right ones for
   the analysts you have in mind. The audit comes before the code either way.
3. Kraken configurability: is the target "a lab I can reproduce on one host"
   (4.4, WP-08) or "a range I can drive from a UI" (4.5)?

---

## Implementation approach

Written after the P0 design review (2026-11-25). Nothing from it is merged: the
working tree carries this plan only. The purpose is to fix the delivery order
and the approval points before the first line of code.

### How the work is delivered

- One branch per work package, `4.4/wp-NN-<slug>`, PR into `dev`. No direct
  push to `main`, no change to branch protection.
- One PR closes one work package and carries its acceptance evidence: test
  output, run ids, and the evidence file under `docs/benchmarks/4.4/`.
- The `CHANGELOG.md` entry ships in the same PR that changes behaviour, never
  in a batch before the tag.
- A WP merges only with its verification green. A red check blocks the PR; it
  is never answered with a retry or a weakened assertion.

### First increment: WP-01 and WP-02 in one PR

They are coupled and must ship together: WP-01's deterministic assertion
(`# TYPE aegis_http_requests_total counter`) is only honest once the exposition
is identical on every worker, which is WP-02's job. Shipping WP-01 alone would
turn a real signal into a weaker one.

Sizing measured during the review:

- 26 metric call sites in 6 files: `api/v1/telemetry.py` 13, `main.py` 4,
  `services/redis_consumer.py` 4, `services/retention.py` 3,
  `services/command_queue.py` 1, `rules/heuristic_engine.py` 1. The public API
  (`inc`, `observe_hist`, `set_gauge`, `render_prometheus`) is kept, so call
  sites do not change and the diff stays in one module plus tests.
- Label sets are not uniform per family today: `aegis_events_dropped_total`
  appears with `reason` alone and with `reason` + `agent`. A Prometheus metric
  cannot change its label names after creation and every worker must declare
  the same ones, so each family needs a declared set in code; a missing value
  becomes `""`, which PromQL treats as absent.
- Gauge semantics are not interchangeable: `aegis_queue_depth` and the
  retention counters sum across workers, `aegis_sensor_state` must not
  (otherwise two workers report state 2 and a healthy sensor looks like two).
- `<hist>_avg` does not exist in the new backend: consumers must use
  `rate(_sum)/rate(_count)`. That is client-visible, so it belongs under
  `Changed` in the changelog, not `Fixed`.
- `PROMETHEUS_MULTIPROC_DIR` has to start empty on every boot, otherwise the
  files left by a dead worker keep contributing to the totals. The clean
  belongs in `aegis-brain/entrypoint.sh`, which already runs before
  `exec uvicorn`, not in the application process (workers would race).

Approval points before that PR: adding `prometheus-client` to the Brain image
and setting the new environment variable in `docker-compose.yml`. Both follow
from the decision recorded in WP-02, and the PR description states them
explicitly.

Review weight: roughly 350 changed lines in `metrics.py`, 60 in the two test
modules, and a handful in requirements, compose and the entrypoint.

### Order and dependencies

1. WP-01 + WP-02 — unblocks a tag release. The 20 dispatch runs of the gate
   start the day the PR merges, so they finish in parallel with the next item.
2. WP-04 — the agent retry is Go-only and independent of the Brain; it can run
   in parallel with the gate series.
3. WP-03 — after WP-02, because the metrics design is what proves the worker
   topology used in the rate-limit and failover drill.
4. WP-06 — no infrastructure needed; only the operator inputs keep it from
   being closed completely, and the fail-closed preflight is useful without
   them.
5. WP-07, WP-10, WP-11 — start as background evidence work the moment the
   corpus or the hosts exist. They report late, so starting early is the only
   way they do not become the critical path.
6. WP-08, WP-09, WP-12 — closing items.

### Decisions still open before coding

- WP-02: confirm that no dashboard or alert in `infra/prometheus/` depends on
  `<hist>_avg`. If one does, the PR keeps it as a derived gauge instead of
  removing it.
- WP-09: the `<= 62` target depends on whether `ak update --latest` must keep
  resolving `unified-latest.*`. Until that is answered, no asset is removed.
- WP-03: which in-process caches are safe to duplicate is an inventory result,
  not an assumption; the inventory is the first deliverable of that WP, before
  any Redis write.

### Discovered during the review (separate ticket, not 4.4 scope)

- `aegis-brain/app/services/ai_service.py:350` (`generate_threat_report`)
  references `json` inside an f-string before the import in the same function:
  `ruff` reports F823 and the path would raise `NameError`. One-line defect with
  its own blast radius; it does not belong in this plan.
