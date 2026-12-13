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

WS-R runs inside the agent. Its job is to see traffic and to enforce rules on the
device where the traffic passes. Two separate parts of the same stream:

**Part A — see the traffic (R0–R6):**

- **R0** design (no code): data source per OS, flow state machine, exact event
  field list as literal JSON, every cap with a number, capture session lifecycle,
  retention, volume budget per host profile.
- **R1** `NETWORK_FLOW` event enters C2 before the freeze. Fields: 5-tuple,
  direction, counters, state, optional DNS qname, optional owning process,
  sensor tag. Parity test on Linux and Windows in the existing `contract` CI job.
- **R2** Linux source: **conntrack events over netlink** as primary (no packet
  copy), and **AF_PACKET** as the fallback when the conntrack module is missing.
  Bounded flow table with counted LRU eviction; one event per closed flow,
  never one per packet; per-protocol timeouts.
- **R3** Windows source: reuse the existing **ETW** `Microsoft-Windows-Kernel-Network`
  stream (`aegis_etw.c` already emits TcpIp 12), complete the local leg from
  `GetExtendedTcpTable`. No Npcap, no driver, no new service.
- **R4** DNS: read **qnames only**. On a managed resolver, read the
  `dnsmasq`/`Unbound` query source. On an endpoint, parse the DNS header and
  question section on UDP/53 only. No answers, no payload.
- **R5** packet capture, the only place packets are copied, and only inside a
  session: operator asks for one host and one duration, the agent writes a pcap
  ring buffer, uploads it once, then deletes it. Caps, whichever is first:
  duration ≤ 300 s, size ≤ 64 MB, packets ≤ 100 000, plus a storage watermark
  refusal, audit row, and deletion at expiry (default 7 days). Never decrypted,
  never content-inspected.
- **R6** host budget: up to 2 000 new flows/s and 10 000 concurrent per host at
  ≤ 5% CPU, with counted drops and 1:N sampling above the ceiling, never an
  unbounded queue.

**Part B — enforce on the device (R7–R8):**

- **R7** Linux applier: receives a policy command, validates it against the closed
  schema, runs `nft -c -f` (check) before apply, applies into the fixed table
  `inet aegis` with the `policy_id` in a rule comment so removal is surgical.
  Reports back the applied ruleset hash. Re-applies after a reboot or reconnect
  before declaring healthy. At boot with the Brain unreachable the operator ruleset
  stays and a counter says `policy_pending` (fail-open, counted, never silent).
- **R8** Windows applier: one rule per `policy_id` inside the group named `Aegis`,
  built from arguments never a shell string, verified with
  `Get-NetFirewallRule`. **WFP is the better API and is NOT implemented in 5.0**;
  it needs a callout driver, a different release with a different threat model.

Acceptance: `bash scripts/ws_check.sh r` exit 0; one row per claim in
`docs/benchmarks/5.0/flow-capture.md`; R7 and R8 proven on a real interface and a
real Windows host, or `not executed` with the missing device named (P5);
R5 stops at each cap in three tests; R6 leaves the agent alive at 2x ceiling
with flat RSS and Brain ingest p95 no worse than the Wave 0 baseline.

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
3. **WS-N (firewall + DNS policy) (10–13 PD):** the Brain-side half of the
   enforcement described in R7/R8. WS-N owns the rule store, the approval step,
   expiry and the provider connectors; WS-R owns the code that runs on the
   device. Tasks in order:
   - **N0 design first** (no code): rule model, state machine, approval step, TTL
     bound, control-plane allowlist, shared-infrastructure refusal, and the exact
     dry-run output for each provider, written to
     `docs/benchmarks/5.0/network-policy.md`.
   - **N1** store and model: migration, validation against the invariants, expiry
     job that rolls expired rules back and confirms provider state, metrics.
     Invariants: nothing applies without approval and a TTL (60..604800 s); dry-run
     is the default and `apply` is an explicit separate call; every apply has a
     one-call rollback token; the Brain's control-plane allowlist can never be
     blocked by a rule; shared infrastructure (CDN, major resolvers, public mail)
     is refused unless an explicit logged `force_shared_ip=true` is set; every
     state transition is audited.
   - **N2** provider `nftables`/`ipset` on the Brain's own Linux host: small audited
     command builder, never a shell string, fixed table and chain names. This is
     one provider only; router and laptop traffic does not pass through the Brain's
     host (N7/N8 cover that).
   - **N3** providers `pfsense` and `aws_sg`: HTTP API connectors, credentials kept
     out of argv and out of logs, a timeout leaves the rule `failed` with a valid
     rollback token, never half-applied.
   - **N4** DNS sinkhole: only where the resolver is managed (`dnsmasq`/`Unbound`
     snippet at a fixed include path, one file per rule for surgical removal,
     `A`/`AAAA` to a sinkhole address, `domain_suffix` for wildcards, syntax check
     before reload). RPZ is documented as the enterprise alternative.
   - **N5** API and contract: `/api/v1/policy/rules` (list, create,
     propose/approve, dry-run, apply, rollback) plus a per-device status endpoint
     returning `pending | applied | failed | pending_rollback | expired` with the
     applied ruleset hash. Published to WS-U early so the triage screen can offer
     "contain this address" with the approval step visible and show that the rule
     reached device A and not device B.
   - **N6** evidence per provider: what actually ran against what; a mocked
     connector is labelled "mocked"; one subsection per device provider (device,
     OS version, applied ruleset hash).
   - **N7** provider `aegis_agent` on Linux (the brain-side half of decision 7):
     deliver over the authenticated command channel (wire C11), never by opening a
     port on the device and never by holding SSH credentials for it. The device
     replies with the applied ruleset hash and the literal rule; a mismatch is
     `failed`, not "probably fine". An offline device shows `failed` or
     `pending_rollback` and is never counted as applied. Dry-run prints the exact
     `nft` invocation.
   - **N8** provider `aegis_agent` on Windows: one rule per policy id in the `Aegis`
     group, `remoteip`/`localport`/`protocol`/direction from the rule, verified
     with `Get-NetFirewallRule`, removal by policy id only. WFP documented, not
     implemented in 5.0.

   WS-N consumes `NETWORK_FLOW` events from WS-R; it must not grow a second
   collector.
4. **WS-H after WS-N**: the bait's containment is N7/N8's device wire, not a
   second implementation.
4. **WS-K** is independent and can run from day one (8–10 PD).
5. **WS-D** edits `README.md`, `docs/ARCHITECTURE.md` (new), the diagrams and the
   runbooks in the same commit as the behaviour change.

Wave 2 gate: every screen in the audit's ranked list rebuilt or explicitly
deleted; FP/FN baseline recorded; one firewall rule dry-run and one rule applied
on a real device; one bait file read on real Windows **and** real Linux produced
a `DECOY_ACCESS` alert.

### Firewall + DNS + packet capture — what this actually builds

These three parts fit together and span two streams:

| Part | Who | What | Wire/contract |
|---|---|---|---|
| Firewall rule store | WS-N (N0–N6) | rule model, approval step, TTL (60..604800 s), dry-run by default, one-call rollback token, control-plane allowlist, shared-IP refusal, full audit | `/api/v1/policy/rules` |
| Firewall providers | WS-N (N2, N3, N7, N8) | `nftables` on the Brain host; `pfsense` and `aws_sg` HTTP API connectors; `aegis_agent` delivered to the device on Linux and Windows | **C11** (authenticated command channel; no device port, no SSH credentials held) |
| On-device applier | WS-R (R7, R8) | the agent runs the rule where the traffic passes: `inet aegis` table on Linux, `Aegis` group on Windows; reports back the applied ruleset hash; re-applies after reboot | **C11** |
| DNS sinkhole | WS-N (N4) | only where the resolver is managed (`dnsmasq`/`Unbound` snippet, one file per rule); `A`/`AAAA` to a sinkhole address, `domain_suffix` for wildcards, syntax check before reload; RPZ documented, not built blind | — |
| DNS qnames | WS-R (R4) | qname only, from the managed resolver source or from UDP/53 header parsing on endpoints; no answers stored; correlated to the flow by 5-tuple | `NETWORK_FLOW.dns_qname` |
| Packet capture | WS-R (R5) | the only place packets are copied, and only in a session: one host, one duration, caps 300 s / 64 MB / 100 000 packets (first cap wins), audit row, ring buffer in the spool, storage-watermark refusal, one upload then delete at expiry (default 7 days) | session lifecycle on the Brain |
| Flow source | WS-R (R2, R3) | continuous capture is metadata only: conntrack netlink primary + AF_PACKET fallback on Linux; ETW reuse on Windows (no Npcap, no driver) | `NETWORK_FLOW` in **C2** |
| Volume budget | WS-R (R6) | 2 000 new flows/s and 10 000 concurrent per host at ≤ 5% CPU, adaptive sampling with drops counted | `flow-capture.md` |

Explicitly out of scope for 5.0: continuous full-packet capture, TLS decryption,
payload storage, a WFP callout driver, an Npcap dependency, NetFlow/IPFIX
collector ingestion (the agent sees what the host sees), kernel DPI, and any rule
type beyond `block | allow | sinkhole`.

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
