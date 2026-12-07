# 5.0 — action plan for the waves still open

Written 2026-12-07 on `dev` at `6864462`, after Wave 0 and Wave 1 landed. This
file answers three questions only: what is already merged, what is left before
`5.0.0`, and in what order one serial agent closes it. `PLAN_5.0.md` remains the
scope and the budget; the briefs remain the per-task detail. This is the
execution order and the measured starting point.

Every number below comes from a command run on this commit, not from a brief.

---

## 1. Where the tree actually is

Merged on 2026-12-07, all green on `dev` (`Aegis CI/CD Pipeline` 47784447106,
`Endpoint Packaging` 47784447063):

| PR | Branch | What it closed |
|---|---|---|
| #32 | `5.0/remember-me` | remember-me trust across tabs, expirations and the login form |
| #31 | `5.0/release-tour` | tag-gated release tour, measured on the live stack |
| #29 | `5.0/w0-evidence` | Wave 0: metrics at N workers, shared state, retry, preflight, baseline |
| #30 | `5.0/w1-removal` | Wave 1 legacy removal, syslog in the Brain, agent on the 5.0 contract |

Measured state:

| Probe | Command | Result |
|---|---|---|
| Legacy references | `bash scripts/ws_check.sh l` | `legacy-refs 4 lines in 2 files`, `link-refs 0` |
| Are those real? | `git grep -niE 'aegis-guard\|nodetrace'` | 1 comment in `internal/config/config.go`, 3 lines of an Ed25519 interop vector in `internal/update/manager_test.go` — fixtures, not code |
| Brain suite | `pytest aegis-brain/tests -q` | `935 passed, 4 skipped` (the one red is the uncommitted `deception.py` in the operator's tree) |
| Live stack | `python scripts/api_smoke.py` | `ALL PASS`, 13 parsers, Sigma 20/20, correlation 6/6, MITRE alert, RBAC |
| Agent | `bash scripts/ws_check.sh g` | `go vet` + `go test` ok |
| Schema freeze | `grep 'schema: frozen' docs/PLAN_5.0/STATUS.md` | **not frozen** — the Wave 1 exit criterion is still open |
| Evidence files | `ls docs/benchmarks/5.0/` | baseline, agent-idle-cpu, shared-state, metrics-multiprocess, legacy-references |
| Flow packages | `ls aegis-agent/internal/flow` | **missing** — WS-R has not started |
| Policy / bait | `ls aegis-brain/app/services/policy`, `.../honeytoken` | **missing** — WS-N and WS-H have not started |
| Architecture doc | `ls docs/ARCHITECTURE.md` | **missing** — WS-D task |
| Gate series | `docs/RELEASES.md` §5 | **1 of 20** consecutive green dispatches (row 10) |

---

## 2. What is open, stream by stream

Counts are the numbered tasks in each brief; "open" is what the probe above
proves is not there yet.

| Stream | Wave | Tasks | Open | Effort left (PD) | Blocking risk |
|---|---|---|---|---|---|
| WS-S | 1 | 7 | S1–S7 (schema additions, parity, volume, freeze) | 10–12 | critical path: freezes C2 |
| WS-A | 1 | 7 | A1–A6 (A7 and A7b landed) | 9–11 | HA and ingestion claims |
| WS-G | 1 | 8 | remainder of G1–G8 (outbox/spool/platform/commands exist; `-check` matrix not proven) | 8–12 | fleet-wide |
| WS-R | 1 | 9 | R0–R8, all of them | 24–30 | largest stream of the cycle |
| WS-U | 2 | 6 | all: 25 pages exist, none rebuilt on the frozen schema | 12–15 | it is the product |
| WS-DT | 2 | 6 | all: no FP/FN baseline file yet | 8–10 | detection claim |
| WS-N | 2 | 9 | all: no `services/policy`, no rule store | 10–13 | touches the operator's network |
| WS-H | 2 | 6 | all, and only after N7/N8 | 10–12 | needs WS-N's wire |
| WS-K | 2 | 7 | all (Kraken runs, but as 4.x) | 8–10 | independent |
| WS-D | 0–3 | 7 | ARCHITECTURE, diagrams, README pass, config inventory, runbooks | 6–8 | continuous |
| WS-SA / WS-SK | 3 | appraisal | all | 8 | published vulnerability |
| WS-P | 3 | 7 | MSI/deb/ipk matrix from one commit, install/uninstall | 7–8 | blocks the tag |
| WS-C | 3 | 5 | all | 3 | low |
| WS-Q | 0–3 | 7 | 7-day soak, corpus request, final evidence | continuous | claims rest on it |

**Remaining effort: ~123–152 PD**, i.e. the roster's 138–171 minus W0 (4–5),
WS-L (4–5) and the WS-A/WS-G tasks already merged.

---

## 3. Wave 1 — close the contract or nothing else starts

Order is fixed by the schema rule: C2 opens once and closes once, and the UI
cannot start before the freeze is recorded.

### Phase 1.1 — schema window (WS-S, serial, 10–12 PD)

1. **S1–S4**: measure the eight sensor packages before changing them
   (`bash scripts/ws_check.sh s`, one row per package in
   `docs/benchmarks/5.0/sensors.md`).
2. **S5**: promote `docs/archive/EVENT_SCHEMA_V2.md` to `docs/EVENT_SCHEMA_V2.md`,
   reconcile it with what `aegis-agent` actually emits, then write
   `schema: frozen` plus the commit hash into `STATUS.md`.
3. **S7**: reserve `DECOY_ACCESS` before the freeze (WS-H implements it later).
4. **S6**: record the volume budget for the high-volume kinds.

Acceptance: `bash scripts/ws_check.sh s` exit 0; the frozen marker contains a
hash that `git cat-file -t` resolves; `pytest aegis-brain/tests -q` green; a real
agent binary emits one event of each new kind into the real Brain and the row is
readable through the API.

### Phase 1.2 — flow visibility starts (WS-R, 24–30 PD)

R0 inventory → R1 `NETWORK_FLOW` (metadata only) → R2 conntrack/AF_PACKET →
R3 Windows ETW reuse → R4 DNS qname → R5 bounded capture (≤300 s, ≤64 MB, ≤100k
packets, audited) → R6 host budget → R7 `nftables` applier → R8 `advfirewall`
applier.

Acceptance: `bash scripts/ws_check.sh r` exit 0; one row per claim in
`docs/benchmarks/5.0/flow-capture.md`; R7 and R8 proven on a real interface and a
real Windows host, or `not executed` with the missing device named (P5).

### Phase 1.3 — backend and agent in parallel with WS-R (WS-A, WS-G)

WS-A: A1 retention behind a Redis `SET NX EX` lease with a metric; A2 HA drill
with two replicas; A3 the real drop point in `command_queue.py`; A4 argument
vector instead of the `arp -a` f-string; A5 import order in `ai_service.py`; A6
configurable retention and page caps documented in `docs/HA.md` and `.env.example`.

WS-G: G3 (secret out of `argv`) first, then G2 (recovery after hard kill), G6
(Brain down 10 minutes, nothing lost), G1 (15 agents from one IP, P5), G4, G5,
G7 (router scope, hard floor: honest `not executed`), G8 (one binary, four OS
families, `-check` output).

Acceptance: `bash scripts/ws_check.sh a`, `g`, `r` exit 0; `go test ./...` in
`aegis-agent/`; one recorded live run per task.

### Phase 1.4 — the gate series, running from day one (P8)

19 consecutive green `Compose E2E Gate` **dispatches** remain, one per day:

```bash
gh workflow run ci.yml --ref dev
gh run list --event workflow_dispatch --limit 1   # record id, commit, conclusion
```

`docs/RELEASES.md` §5 takes one row per day; a red with a code cause restarts the
count, an external registry `429` is recorded as such and does not.

**Wave 1 is closed when**: `ws_check.sh l` 0 real references, `s`/`a`/`g`/`r`
green, `schema: frozen` recorded, `docs/HA.md` with no unknown row, and the
dispatch series green.

---

## 4. Wave 2 — the product on the frozen schema (54–68 PD, 4 streams)

Order matters three times, not once:

1. **WS-U first among equals**, because every screen is rebuilt on C2 and doing
   it earlier means doing it twice. Six tasks, 12–15 PD.
2. **WS-DT** records the FP/FN baseline on the labelled corpus **before** tuning.
   A tuning claim without the baseline is unfalsifiable.
3. **WS-N before WS-H**: the bait's containment is N7/N8's device wire, not a
   second implementation.
4. **WS-K** is independent and can run from day one (8–10 PD).
5. **WS-D** edits `README.md`, `docs/ARCHITECTURE.md` (new), the diagrams and the
   runbooks in the same commit as the behaviour change.

Wave 2 gate: every screen in the audit's ranked list rebuilt or explicitly
deleted; FP/FN baseline recorded; one firewall rule dry-run and one rule applied
on a real device; one bait file read on real Windows **and** real Linux produced
a `DECOY_ACCESS` alert.

---

## 5. Wave 3 — freeze, audit, ship (18–19 PD + 7 calendar days)

1. **WS-SA + WS-SK** audits, read-only and parallel, on the frozen tree.
2. Fixes for every Critical, serial; anything accepted carries an owner and a
   date in `STATUS.md`.
3. **WS-P**: MSI + deb + ipk from one commit, the install/uninstall matrix, the
   4.3.0 → 5.0.0 upgrade path with data in place.
4. **WS-C**: build output, stale `release/` artefacts, config inventory.
5. **RC freeze**: `5.0.0-rc`, nothing merges.
6. **Formal 7-day soak** on the RC, recorded in `docs/benchmarks/5.0/soak-7d.md`.
   It is never compressed: if the date slips, the artefact stays `-rc`.
7. Tag run green on the **first attempt**, then the release bundle and the
   tour, which is generated only on a tag.

---

## 6. Calendar and kill criteria

The roster's calendar is 16–19 weeks with four streams in flight. Two items are
wall clock and cannot be compressed: the 19 remaining daily dispatches and the
7-day soak. The plan's own kill criteria still apply unchanged
(`PLAN_5.0.md` §"Kill criteria"), in particular:

- schema not closed by day 34 → drop the lowest-value WS-S task and freeze anyway;
- capture above the CPU budget by day 61 → metadata-only flows, R5 to 5.1;
- R7/R8 not surviving a reboot by day 81 → dry-run only, DoD item stays unticked;
- bait not proven on a real host by day 74 → detection-only, mechanism named;
- soak never compressed, only renamed.

---

## 7. Prerequisites and what blocks what

| id | Input | State on this commit | Blocks |
|---|---|---|---|
| P4 | signing keys | `scripts/generate_signing_keys.py --verify` exists; production keys are the operator's | WS-P, tag |
| P5 | Windows host able to run the agent | available per the 2026-12-02 decision | T4/G1/G2/R8/H evidence |
| P6 | second Redis replica | `docker-compose.ha.yml` + `scripts/redis_ha_drill.py` exist and pass | A2 |
| P7 | `pg_stat_statements` | not loaded (`SHOW shared_preload_libraries` empty) | T8 slow queries, A6 budget |
| P8 | wall clock | 1 of 20 dispatches recorded | Wave 0 and Wave 1 exit gate |

A blocked row is a `blocked` block in `STATUS.md` naming the missing input. It is
never a fabricated number.

---

## 8. How one PR is done, every time

1. Branch from `dev`: `5.0/<stream>-<slug>`.
2. Read `docs/PLAN_5.0/CONTRACTS.md` and the brief before the first commit.
3. One logical change per commit, English, no attribution trailers.
4. The verification named in the brief runs **before** the PR, and its output is
   the `check:` line in `STATUS.md`.
5. Documentation that the change made untrue is edited in the same PR.
6. PR, full CI green, merge commit into `dev`, `STATUS.md` block updated.
7. If the change is measurable, one row in `docs/benchmarks/5.0/` with date,
   commit, host, command and a `does not prove` line.

---

## 9. Next five actions

```bash
bash scripts/ws_check.sh s && bash scripts/ws_check.sh a      # the Wave 1 entry point
gh workflow run ci.yml --ref dev                              # gate row for today
# WS-S S1..S4 measurements, then S5 promotes and freezes the schema
# WS-A A1: Redis SET NX EX lease around the retention purge
# WS-R R0/R1: the flow inventory and the metadata-only event
```
