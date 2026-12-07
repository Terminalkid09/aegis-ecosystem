# W1 — action plan

`W0-action-plan.md` did this job for the evidence wave. The briefs say **what**
must be true in each stream; this file says **in what order one serial agent does
them, in which files, and what is already measured or already broken today**.

Everything in §1 was re-run on `5.0/w0-evidence` on 2026-12-01, with the command
that proves it. Nothing here is "probably still true".

---

## 1. Where Wave 0 actually left us

| Fact | Verified with | Consequence for Wave 1 |
|---|---|---|
| The Wave 0 gate is green again: `w0` → 2 ok (lint, aegis-tests) | `bash scripts/ws_check.sh w0` → exit 0 | A red here is now a real regression, not inherited noise |
| CI green **including** `Compose E2E Gate` (13 jobs success, `Release Artifacts` skipped) | `gh run view 46465645143` | That is **3 of the 20** dispatches (`46465645143`, `46681520737`, `46691858412`), then a restart after a partial commit of mine forced run 4 to be cancelled: rows 4-5 in `docs/RELEASES.md` are the honest record of it. The other 18 are wall clock and start today |
| `.trivyignore` was red this morning: both caddy groups had `expiry: 2026-11-30`, so `test_trivyignore_expiry_forces_review` failed by design on 2026-12-01 | `pytest aegis-brain/tests/test_trivyignore.py -q` before the fix → 1 failed | Calendar-driven gates exist. The **next one is 2026-12-31** (`python:3.12-slim` groups: util-linux, parsers, perl-base, wget) and it lands inside Wave 1 |
| The 16 caddy advisories are all still real: image `caddy:2-alpine` is v2.11.4 built with `go1.26.3`, 130 findings total; fixes exist in Go 1.26.11 / grpc 1.83.1 but not in the published image | Trivy 0.66.0 on a saved `caddy.tar` (`docker save` + `image --input`) | The renewal is honest (kept, re-dated to 2027-01-31 with the scan date). Rebuilding the image is WS-P work, not an edit to the ignore file |
| `aegis-link` still has **42 reference lines in 24 files** (target 0) | `bash scripts/ws_check.sh l` → `link-refs 42 lines in 24 files` | L1's burn-down target is a real number, not the 44/94 of Decision 5 |
| `arp -a` is still built as an f-string: `aegis-brain/app/api/v1/discovery.py:83` | `grep -rn "arp -a" aegis-brain/app` | A4 is one call site plus a parser fixture, not an audit |
| Retention runs a per-worker loop: `retention_scheduler()` is `while True: … asyncio.sleep(24*3600)` at `app/services/retention.py:165-185` | `grep -nE "^async def |while True|sleep" aegis-brain/app/services/retention.py` | This is the single "must be shared" item from W0's inventory. A1 owns the Redis `SET NX EX` lease |
| `command_queue.py` contains **no** `ltrim` / `maxlen` / `zremrangebyrank` | `grep -nE "ltrim\|maxlen\|zremrangebyrank" aegis-brain/app/services/command_queue.py` → empty | A3 must locate where the oldest entry is actually dropped **before** designing the overflow signal. The counter says it happens; this file does not show the mechanism |
| C2's only schema copy is `docs/archive/EVENT_SCHEMA_V2.md` | `CONTRACTS.md` C2 | S5's first act is promoting it to a live `docs/EVENT_SCHEMA_V2.md`; a contract pointing at an archive is uncheckable |
| `ha_failure_drill.sh`, `multi_host_failure_drill.sh`, `pilot_soak.py`, `soak_7d.py` all exist | `ls scripts/` | A2/Q6 are not blocked on writing a harness, only on running it with real replicas |
| `ws_check.sh` targets: `w0 s g r k l u dt sa sk n h p d c q` | `bash scripts/ws_check.sh --list` | Every acceptance command below uses one of these; no new script in Wave 1 |

Wave 0's three open items are **not** repeated as new tasks — they are assigned:

- **T5 positive path** (real signing keys) → closes inside **P2's** acceptance in WS-P; until then the pilot label is the honest one (prerequisite **P4**).
- **T3's two missing drills** (same `event_id` on two workers, replica loss) → **A2**, which needs a second replica (**P6**).
- **T8's three `not measured` rows** (soak p95 at 200 rps, slow queries, agent RSS on Linux/Windows) → **Q6** + **A1**, using `pilot_soak.py` and **P5/P7**.

## 2. Composition and the serial order

Wave 1 is **WS-L, WS-A, WS-G, WS-R, WS-S**. Wave 2 (WS-K, WS-DT, WS-U, WS-N,
WS-H) and Wave 3 (WS-P, WS-C, WS-SA, WS-SK) do not open here; WS-D is continuous
and WS-Q runs from Wave 0.

The briefs assume five streams in parallel. One agent means one order. The order
below is not taste; each arrow is a dependency named in a brief or in
`CONTRACTS.md`:

```
L1 → A7 → L2 → L3 → L4 → L5 → L6 → L7
                                  ↓
                        R0 → R1 ──┤ (must be inside the C2 window)
                                  ↓
                  S1 → S2 → S3 → S4 → S5 (schema: frozen) → S7 → S6
                                  ↓
                  A1 → A2 → A3 → A4 → A5 → A6
                                  ↓
                  G1 → G3 → G2 → G6 → G4 → G5 → G7 → G8
                                  ↓
                  R2 → R3 → R4 → R5 → R6 → R7 → R8
```

Why each positioning:

1. **WS-L first.** Its deletions move the grep baseline every later stream uses.
   Doing A1 before L7 means re-running every evidence command after the trees go.
2. **A7 before L3 and L7.** The syslog receiver is the only part of `aegis-link`
   with a future (Decision 5). Deleting the routes first, then re-adding them, is
   the same work done twice with a broken intermediate commit.
3. **R1 before S5.** C2 says Wave 1 is the **only** window for additive schema
   change, and `NETWORK_FLOW` is exactly the kind that rebuilds the timeline if
   it lands later. The freeze (`schema: frozen` appended to `STATUS.md`) is WS-S's
   act and closes the window behind R1.
4. **A1 after the soak harness is proven.** A1's gate is "200 rps floor, before
   and after". That number is one of Wave 0's `not measured` rows: prove
   `pilot_soak.py` on the current tree first, then change the code it measures.
5. **WS-G last, and early at the same time.** It needs no stack for its tests.
   When a Wave 1 day is blocked on an operator input (P4, P6, P7), WS-G is what
   that day produces.

## 3. Prerequisites — the only legitimate blockers

| id | Input | Blocks |
|---|---|---|
| **P4** | `AEGIS_WINDOWS_PFX_BASE64`, `AEGIS_MSI_PFX_PASSWORD`, `AEGIS_GPG_PRIVATE_KEY`, `AEGIS_GPG_KEY_ID` (+ cosign identity) | T5's positive path, P2 acceptance |
| **P5** | A Windows host that can run the agent | T4's live 15-agent evidence, T8's agent RSS, G2's hard-kill evidence on Windows |
| **P6** | A second Redis replica and/or a second Brain host | T3's two missing drills, A2's HA drill, Q4's failover row |
| **P7** | `pg_stat_statements` in `shared_preload_libraries` | T8's slow-query row, A6's query budget |
| **P8** | Wall clock | 19 more green `Compose E2E Gate` dispatches (≈2 days of clock, ~40 min each). Start on day 1 of Wave 1 |

None of these is a reason to start a task early in a different order: P8 is the
long pole and it is already running.

## 4. Phase 1 — removal (WS-L, with A7 as its precondition)

**Files:** `aegis-guard/**`, `NodeTrace/**`, `aegis-link/**`,
`aegis-brain/app/api/v1/nodetrace.py`, `.github/workflows/ci.yml`,
root `aegis.bat` / `build.bat`, `scripts/pack-artifacts.py`,
`scripts/pilot.py`, `scripts/install-agents-autostart.ps1`,
`aegis-brain/app/api/v1/discovery.py`, `aegis-brain/tests/test_deploy_security.py`.

1. **L1** — inventory and burn-down list. Live counts, not the brief's
   (measured 2026-11-28): `ws_check.sh l` prints 42 `aegis-link` reference lines
   in 24 files; the `aegis-guard`/`NodeTrace` counts come from the brief
   (64 files / 8,971 Java lines, 30 files / 3,807 Python lines) and are re-checked
   once with `git ls-files`.
2. **A7** — UDP syslog receiver inside the Brain. One writer for `syslog_events`
   (today the table has five files, all readers/models), route registration by
   the gatekeeper per C9. Acceptance: a UDP datagram produces one
   `syslog_events` row and one timeline event; `rg SyslogEvent aegis-brain/app`
   now returns a writer.
3. **L2** — remove the CI jobs that build `aegis-guard` / `NodeTrace`, **after**
   A7 is merged, so the syslog path is never uncovered.
4. **L3** — Brain routes and imports; **L4** packaging and SBOM references;
   **L5** one cycle of config compatibility; **L6** hand the list to WS-D;
   **L7** delete the trees, last.

**Acceptance:** `bash scripts/ws_check.sh l` → `link-refs 0 lines in 0 files`,
`legacy-refs` 0, lint and brain tests ok; the syslog test from A7 still green
after L7.

## 5. Phase 2 — the contract window (WS-R R1, then WS-S)

**R1 (first, inside C2):** define and emit `NETWORK_FLOW` in
`aegis-agent/internal/event/` + `internal/flow/`; metadata only (5-tuple,
direction, counters, state, optional DNS qname/owner — Decision 6). The
metadata-only guard is already part of `ws_check.sh r`.

**S1–S4:** measure before improving (`S1`), process telemetry that survives
triage (`S2`), kernel explicit not silent (`S3`), network observation with the
seam to WS-R (`S4`).

**S5 — the freeze:** promote `docs/archive/EVENT_SCHEMA_V2.md` to
`docs/EVENT_SCHEMA_V2.md`, reconcile with what the agent emits, then append
`schema: frozen` + the commit hash to the WS-S block in `STATUS.md`. **S7**
reserves the `DECOY_ACCESS` kind (decision 9) before the freeze, with its four
optional fields. **S6** records the volume budget.

**Acceptance:** `bash scripts/ws_check.sh s` ok; `docs/EVENT_SCHEMA_V2.md`
exists and `rg "schema: frozen" docs/PLAN_5.0/STATUS.md` finds the WS-S block;
`pytest aegis-brain/tests -q` green (the Brain accepts every emitted kind).

## 6. Phase 3 — backend and agent

**A1 — shared state.** Work from the closed list in
`docs/benchmarks/5.0/shared-state.md`. The one real move is the daily purge: a
Redis `SET NX EX` lease around `retention_scheduler()` in
`app/services/retention.py:165`, with the lease exported as a metric so a
starved worker is visible. Every other cache is either moved or **documented in
`docs/HA.md` as per-process with its reason**. Soak before and after
(`pilot_soak.py`) at ≥200 rps.
**Acceptance:** `docs/HA.md` has no "unknown" column; the soak rows exist;
`ws_check.sh a` ok.

**A2 — HA.** `docker-compose.ha.yml` with two replicas behind Caddy, exercised.
The drill script must exit non-zero on loss. This is where T3's two
`not measured` drills are finally measured (needs **P6**).
**Acceptance:** `scripts/ha_failure_drill.sh` output in
`docs/benchmarks/5.0/`, recovery time printed.

**A3** — overflow policy in `command_queue.py`: find the drop point first (this
file has no trim), then declare reject-with-error or backpressure. No
exactly-once claim (C5).
**A4** — `discovery.py:83`: argument vector, parser tested against a fixture of
real `arp -a` output. **A5** — guard on the `ai_service.py` import order.
**A6** — retention and query limits configurable and documented in
`docs/OPERATIONS.md`.

**WS-G:** **G1** is already implemented in Wave 0 T4 (headers, cap, jitter,
fail-fast); only the live 15-agents-from-one-IP evidence is missing (**P5**).
Then **G3** (device secret out of `argv` — security first), **G2** (recovery
after a hard kill), **G6** (host telemetry survives a Brain outage), **G4**
(sensor mode in heartbeat, the boundary with WS-S), **G5** (update path honesty),
**G7** (router profile, lab scope), **G8** (one binary, honest matrix).
**Acceptance:** `bash scripts/ws_check.sh g` ok, `go test ./...` in
`aegis-agent/`, plus one recorded live run per G task.

## 7. Phase 4 — flow visibility (R2–R8)

`R2` conntrack first with AF_PACKET fallback; `R3` Windows ETW reuse (no second
stack); `R4` DNS qname only where cheap; `R5` the bounded capture (≤300 s,
≤64 MB, ≤100 000 packets, first cap wins, audited); `R6` the high-volume host
budget; `R7` Linux applier (`nftables`); `R8` Windows applier (`advfirewall`).
The device applies, the Brain decides (Decision 7). **R7/R8 are the wire that
Wave 2's WS-H containment uses** — they must be merged, not designed.
**Acceptance:** `bash scripts/ws_check.sh r` ok; `docs/benchmarks/5.0/flow-capture.md`
has one row per claim with the command.

## 8. Leaving Wave 1 — the checklist, with the commands

- [ ] `bash scripts/ws_check.sh l` → `link-refs 0`, `legacy-refs 0`, exit 0.
- [ ] `bash scripts/ws_check.sh s` and `... a` and `... g` and `... r` → exit 0.
- [ ] `rg "schema: frozen" docs/PLAN_5.0/STATUS.md` → the WS-S block, with hash.
- [ ] `docs/EVENT_SCHEMA_V2.md` exists; `docs/archive/` copy is no longer the only one.
- [ ] `pytest aegis-brain/tests -q` and `(cd aegis-agent && go test ./...)` → green.
- [ ] `docs/HA.md` states shared vs per-process per component, each with its test.
- [ ] `scripts/ha_failure_drill.sh` output and `pilot_soak.py` before/after rows in `docs/benchmarks/5.0/`.
- [ ] 20 green `Compose E2E Gate` dispatches recorded in `docs/RELEASES.md` (3 so far: `46465645143`, `46681520737`, `46691858412`).
- [ ] `.trivyignore` reviewed again before **2026-12-31** (the `python:3.12-slim` groups expire that day).
- [ ] `docs/PLAN_5.0/STATUS.md`: one block per task, `check:` with real exit status, `state:` done or blocked with the input named.

## 9. What will go wrong

| Risk | Guard |
|---|---|
| L7 deletes `aegis-link` before A7 lands → the syslog path is gone with no replacement | A7 merges first; L2/L3/L7 open only after its test is green |
| The schema freeze happens before R1 → `NETWORK_FLOW` added after `schema: frozen` | Freeze is the **last** act of Phase 2 and the checklist greps for `schema: frozen` |
| A1 "fixes" a cache that was deliberately per-process | The closed list in `shared-state.md` is the only work list; anything outside it is added to the evidence file first |
| A3 changes the queue and breaks at-least-once | C5: the claim stays exactly as documented; the new test asserts the caller signal, not a delivery guarantee |
| A1's soak is taken only after the change | Wave 0 already records that trap: two rows per metric, with the commit of each |
| The 2026-12-31 trivy expiry is discovered on the 31st | It is on this checklist with the date, and the review is a scan + re-date, not a guess |
| A day is blocked on P4/P5/P6/P7 | WS-G is the fallback: no stack, no operator, pure Go tests |
| The 19 dispatches are left to the end | They are dispatched daily from day 1; they are clock, not work |

## 10. The first ninety minutes

```bash
git checkout -b 5.0/w1-removal
bash scripts/ws_check.sh l                    # link-refs 42 lines in 24 files
git ls-files aegis-guard | wc -l              # 64 (re-check the brief's number)
git ls-files NodeTrace  | wc -l               # 30
rg SyslogEvent aegis-brain/app                # readers only: A7 has no writer yet
gh workflow run ci.yml --ref 5.0/w1-removal   # dispatch #4 of the 20
```

The last line is the point: the wave gate is already running while the first
line of code is being written, because it is the only item that cannot be
compressed.
