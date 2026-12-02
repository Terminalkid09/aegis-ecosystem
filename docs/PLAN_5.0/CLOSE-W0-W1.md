# Closing Wave 0 and Wave 1 — execution plan

`W0-action-plan.md` and `W1-action-plan.md` say what the waves contain. This file
says what still separates the tree from *declaring them closed*, in what order one
serial agent does it, which command proves each step, and which proof is refused
because it would be a simulation of the product instead of the product.

Written 2026-12-02 on `5.0/w1-removal`. Every count below was produced by a
command in this file, not estimated from a brief.

---

## 0. Decisions taken in this revision

**D1 — no legacy answer is written by hand.** The `410 Gone` stub on
`POST /api/v1/discovery/deploy` was deleted together with `AutoDeployRequest`.
The removed NodeTrace routes were never stubbed. A path that no longer exists
returns the router's own `404`; that `404` is not a contract to maintain, it is
what FastAPI answers for an unknown URL, and there is nothing left to keep in
sync. Tests now assert the absence and the fact that a removed path does not
answer `401` to an anonymous caller — they do not assert a compatibility message.

Consequence: `grep -rn "status_code=410" aegis-brain/app aegis-brain/tests`
returns nothing. The legacy surface loses its last hand-written response.

**D2 — CI runs on every branch.** `.github/workflows/ci.yml` now uses
`push: branches: ["**"]`. An author knows whether the change passes before
opening the pull request. `pull_request` stays for forks, where a `push` event
never reaches this repository. Cost: one 13-job run per push (~40 min).

**D3 — evidence is the real product.** No mock of our own API, no in-memory
substitute for Postgres or Redis, no fabricated number. A unit test may exist,
but it is never the only proof of a task: every task in this plan ends with a run
against the real stack, a real agent binary, or a real release bundle.

**D4 — two installation shapes must both be proven**: the already-built state
(the running stack, upgraded in place) and the cold start (fresh machine, fresh
volumes, only the release bundle and the README).

**D6 — the operator's answers of 2026-12-02 are binding.** P4, P5, P6 and P7
are available, so no item is closed with a waiver. The gate counts manually
dispatched runs only. Benchmarks draw on all four data sources. The cold start
runs on all three targets, and every target is torn down with its volumes at the
end, so the exercise leaves no lab state behind.

**D5 — scale means measured, not simulated.** Benchmarks run on the lab host
with the real parsers, the real database and real agent processes, and every
number carries date, commit, image digest, host, command, raw output and a
`does not prove` line.

---

## 1. Where the two waves are (measured 2026-12-02)

| Wave | Closed | Partial | Blocked | Open |
|---|---|---|---|---|
| W0 | T6, T1, T2, T4, T7 | T3 (two drills), T8 (three rows) | T5 (P4 keys) | the 20-dispatch gate |
| W1 | A7, A7b, L1, L2, L3, L3b | — | — | L4–L7, R0–R8, S1–S7, A1–A6, G1–G8 |

Numbers behind the table:

- `bash scripts/ws_check.sh l` → `link-refs 40 lines in 24 files`,
  `legacy-refs 280 lines in 63 files` (target 0 for both).
- `pytest aegis-brain/tests -q` locally: one failure,
  `test_deception_api.py::test_sso_token_requires_the_dedicated_secret`, caused by
  an uncommitted change to `deception.py` that is not part of these branches.
- The E2E dispatch series: rows 5–8 green, row 9 red on an external `429`,
  series restarted at row 10 = **1 of 20**.

---

## 2. Definition of done

### Wave 0 is closed when

- [ ] `bash scripts/ws_check.sh w0` → exit 0.
- [ ] T5's positive path ran with real signing material (P4), or the operator
      signed a written waiver recorded in `STATUS.md` — a fake signature is not
      an alternative.
- [ ] T3's two missing drills ran against a second Redis replica (P6):
      same `event_id` on two workers stored once, and replica loss loses no
      accepted event. Both outputs under `docs/benchmarks/5.0/raw/`.
- [ ] T8 has no `not measured` row without a named missing input, and every
      measured row has its command and raw output.
- [ ] 20 green gate runs counted by the rule in §4.
- [ ] `STATUS.md` block per task with `check:` and the real exit status.

### Wave 1 is closed when

- [ ] `bash scripts/ws_check.sh l` → `link-refs 0`, `legacy-refs 0`, exit 0.
- [ ] `bash scripts/ws_check.sh s`, `a`, `g`, `r` → exit 0.
- [ ] `rg "schema: frozen" docs/PLAN_5.0/STATUS.md` → the WS-S block with its
      commit hash; `docs/EVENT_SCHEMA_V2.md` exists and matches what the agent
      emits.
- [ ] `docs/HA.md` classifies every component shared or per-process, each with
      the test that proves it.
- [ ] `scripts/ha_failure_drill.sh` output and `pilot_soak.py` before/after rows
      under `docs/benchmarks/5.0/`.
- [ ] `.trivyignore` reviewed before **2026-12-31** (the `python:3.12-slim`
      groups expire that day).
- [ ] 20 green gate runs counted by the rule in §4.

---

## 3. Phases, in the order one agent executes them

### Phase A — finish the removal (L4 → L5 → L6 → L7)

Files: `scripts/pack-artifacts.py`, `release-smoke.py`, `release-bundle.py`,
`gen_sbom.py`, `install-agents-autostart.ps1`, `setup.py`, `pilot.py`,
`audit_report.py`, root `aegis.bat` and `build.bat`, `scripts/dev_preflight.py`,
`hard_battery.py`, `live_battery.py`, `bench_ingest.py`, `test-installers.ps1`,
`aegis-agent/internal/config/config.go` (L5), `STATUS.md` (L6 handover), then
`git rm -r aegis-guard NodeTrace aegis-link`.

Acceptance: the four compose files pass `config -q`; the built server package
contains no jar and no `aegis-link` unit; `ws_check.sh l` → 0/0; `ws_check.sh p`
green; the syslog datagram test from A7 still green **after** L7, on an image
built from the L7 commit.

Risk that decides the order: deleting `aegis-link` before A7 was wired would
have removed the only syslog listener. A7b closed that; this phase re-proves it
on the L7 image, not on an older one.

### Phase B — the contract window (R0 → R1 → S1..S5, S7, S6)

R1 defines and emits `NETWORK_FLOW` (metadata only: 5-tuple, direction,
counters, state, optional DNS qname/owner). S1–S4 measure before improving.
S5 promotes `docs/archive/EVENT_SCHEMA_V2.md` to `docs/EVENT_SCHEMA_V2.md`,
reconciles it with what the agent emits, then appends `schema: frozen` + hash.
S7 reserves `DECOY_ACCESS` before the freeze; S6 records the volume budget.

Acceptance: `ws_check.sh s` green; the frozen marker exists with a hash that
`git cat-file -t` resolves; `pytest aegis-brain/tests -q` green; a real agent
binary emits `NETWORK_FLOW` into a real Brain and the row is readable through
the API.

### Phase C — backend (A1 → A6)

A1 moves the retention purge behind a Redis `SET NX EX` lease with a metric, and
documents every remaining per-process cache in `docs/HA.md`. A2 exercises
`docker-compose.ha.yml` with two replicas and a drill that exits non-zero on
loss. A3 finds the real drop point in `command_queue.py` before designing the
overflow signal. A4 replaces the `arp -a` f-string with an argument vector and a
parser tested against captured output. A5 guards the `ai_service.py` import
order. A6 makes retention and query limits configurable and documented.

Acceptance: `ws_check.sh a` green; soak at ≥200 rps before and after, two rows
with their commits; drill output committed; `docs/HA.md` has no unknown row.

### Phase D — agent (G1 → G3 → G2 → G6 → G4 → G5 → G7 → G8)

G3 (device secret out of `argv`) is security and goes first among equals. G2 is
recovery after a hard kill, measured on the real binary. G6 is host telemetry
surviving a Brain outage — proven by stopping the Brain, not by a fake server.
G1's live 15-agents-from-one-IP run needs P5. G4 puts sensor mode in the
heartbeat; G5 makes the update path honest; G7 sets the router profile scope;
G8 ships one binary with an honest capability matrix.

Acceptance: `ws_check.sh g` green; `go test ./...` in `aegis-agent/`; one
recorded live run per task in `docs/benchmarks/5.0/`.

### Phase E — flow visibility (R2 → R8)

R2 conntrack with AF_PACKET fallback; R3 Windows ETW reuse; R4 cheap DNS qname;
R5 bounded capture (≤300 s, ≤64 MB, ≤100 000 packets, first cap wins, audited);
R6 the high-volume host budget; R7 `nftables` applier; R8 `advfirewall` applier.
The device applies, the Brain decides.

Acceptance: `ws_check.sh r` green; `docs/benchmarks/5.0/flow-capture.md` has one
row per claim with the command; R7/R8 proven on a real interface and a real
Windows host (P5) or recorded `not executed` with the missing device named.

### Phase F — the two installation shapes

**F1 — in place, already built.** The running stack is upgraded to the phase's
commit image: rebuild Brain, `up -d --no-deps --force-recreate`, wait for
health, then `scripts/api_smoke.py`, a real syslog datagram, a real agent enroll
and one detection.

**F2 — cold start from the bundle.** Build the bundle exactly as CI does
(`scripts/release-bundle.py --require-agent`), then on a separate compose project
(`-p aegis-cold`) with fresh volumes: follow `README.md` literally, migrations
from zero, bootstrap admin, `api_smoke.py`, syslog datagram, Playwright suite.
The same procedure runs on the clean Windows VM (MSI, service, `-check`,
uninstall) and on a clean Linux host (deb plus compose). Every deviation from the
README is a documentation bug fixed in this phase. Each target is destroyed at the
end of its run — `docker compose -p aegis-cold down -v`, the VM reverted, the deb
host purged — so nothing from the exercise survives in the lab.

**F3 — upgrade.** From the previous published release to the new one, data in
place, service healthy. If the 4.3.0 assets are not reachable, the row says
`not executed` and names the missing artefact; a hand-built old package is not a
4.3.0 upgrade.

### Phase G — benchmarks at scale, and how they are made real

Protocol, applied to every number:

| Element | Rule |
|---|---|
| Load generator | real agent processes (`aegis-agent`) and `scripts/bench_ingest.py` / `scripts/pilot_soak.py`; no fake Brain, no `route.fulfill` |
| Data | four sources: the committed parser corpus (real format samples), events generated by the agent's own encoder, captured lab traffic (`tcpdump` → Zeek), and one public dataset downloaded once with its licence and checksum recorded next to the raw output |
| Environment | the lab host, specs recorded (`lscpu`, memory, disk) in every file |
| Volumes | 1 M events ingested; 200 rps sustained 30 min; 1 000 rps burst 60 s; 10 k syslog events/s over UDP; 10 M rows for search latency; 50 k alerts in the UI |
| Metrics | p50/p95/p99 ingest latency, throughput, dropped/dedup counters, queue depth, DB growth, CPU/RSS per service, error rate |
| Artifacts | `docs/benchmarks/5.0/raw/<name>.json` + one `.md` row with date, commit, digest, host, command, result, `does not prove` |
| Cadence | baseline at the end of Phase A, post-change at the end of Phase C, final before the tag, 7-day soak (Q1) after that |

A number produced on the lab's 8 vCPU is a lab number: the file says so, and no
claim about a customer fleet is made from it. The value of the exercise is the
reproducible command and the honest boundary, not the absolute figure.

### Phase H — documentation, diagrams, configuration

- `docs/ARCHITECTURE.md` does not exist (verified): create it from
  `docs/ARCH_REVIEW.md`, with the component and data-flow diagrams.
- `python scripts/generate_diagrams.py` → the four draw.io sources under
  `docs/diagrams/`, `VERSION`/`DATE` bumped, `--render` output committed where
  the README links it.
- `README.md`: every verification command in it executed literally on a clean
  checkout; what fails is fixed.
- `CHANGELOG.md`: `Unreleased` with the user-visible changes of the wave
  (removal, syslog, flow, metrics).
- `.gitignore`: audit against the tree (`release/` currently holds a stale
  `aegis-guard.jar`; the file is ignored but the name still ships in a bundle).
- Config inventory: `.env.example` vs `docker-compose*.yml` vs
  `app/core/config.py`, one table, no variable without a reader.
- Runbooks: `docs/OPERATIONS.md`, `docs/HA.md`, `docs/PILOT_RUNBOOK.md`,
  `docs/RELEASE_CHECKLIST_5.0.md` (P6) updated in place.

### Phase I — the gate series, running from day 1

Dispatched daily while the other phases proceed; see §4. It is wall clock, not
work, and it is the only item that cannot be compressed.

---

## 4. Counting the 20 green runs

The gate counts **manually dispatched runs, one per day**:
`gh workflow run ci.yml --ref <branch>`. A push run is what a PR author reads and
it still has to be green, but it does not add a row: the series measures the same
pipeline on a branch nobody is changing at that moment. A row records run id,
commit and the conclusion of `Compose E2E Gate`. A run that only passed on a
retry is flaky, not green; a red with a code cause restarts the count.

Rows go in `docs/RELEASES.md` with run id, commit, trigger and the conclusion of
`Compose E2E Gate`. A red caused by an external registry `429` is recorded and
does not reset the series only if the reproducibility is stated (same commit,
clean rerun, no code change); any red with a code cause resets it.

---

## 5. Prerequisites

All four are available as of 2026-12-02 (operator confirmation). Each is verified
before use, not assumed: `python scripts/signing_preflight.py --profile all` for
P4, the agent's own `-check` and a live ingest for P5, `docker compose -f
docker-compose.ha.yml ps` with a real failover for P6, and
`SHOW shared_preload_libraries` for P7.

| id | Input | Closes | If missing |
|---|---|---|---|
| P4 | Authenticode PFX + password, GPG key + id, cosign identity | T5 positive path, P2 acceptance | T5 stays `blocked`, Wave 0 cannot be closed |
| P5 | A Windows host that can run the agent | T4 live run, T8 agent RSS, G2 hard kill, R8 | rows say `not executed` with the device named |
| P6 | A second Redis replica and/or a second Brain host | T3 drills, A2 HA drill | Wave 1's HA item stays open |
| P7 | `pg_stat_statements` in `shared_preload_libraries` | T8 slow queries, A6 budget | row says `not measured`, A6 uses the query log |
| P8 | Wall clock | the 20 runs | cannot be compressed |

A blocked item is a `state: blocked` block naming the input. It is never a
fabricated value.

---

## 6. Risks

| Risk | Guard |
|---|---|
| L7 deleted before A7 is wired → syslog ingest dies silently | A7b closed it; Phase A re-proves the datagram on the L7 image |
| Cold start "works" because the host had cached images | separate project name, fresh volumes, images from the bundle only |
| Benchmarks measured on a host with a warm cache and no other load | host specs + command in every row, `does not prove` line |
| The 20 runs are counted from retries | §4 records trigger and retry status per row |
| The doc set is updated at the end and drifts | Phase H edits files in place, in the same commit as the behaviour change |
| A red gate is "fixed" by a retry | a code-cause red resets the series |

---

## 7. First day

```bash
bash scripts/ws_check.sh l                       # 40 / 282, the burn-down start
python scripts/generate_diagrams.py --render     # diagrams reflect the tree
gh workflow run ci.yml --ref 5.0/w1-removal      # gate run of the day
# Phase A, in order: L4 scripts → L5 config compat → L6 handover list → L7 trees
git rm -r aegis-guard NodeTrace aegis-link
bash scripts/ws_check.sh l                       # must reach 0 / 0
```
