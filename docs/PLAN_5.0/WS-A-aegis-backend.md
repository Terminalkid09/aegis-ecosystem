# WS-A — Aegis backend (feature and fix)

Role: backend agent. Branch prefix `5.0/ws-a-`. Wave 1. Contributes to the HA
and ingestion claims.

Owns: `aegis-brain/**`. `aegis-link/**` is gone: WS-L deletes it in this same
wave (decision 5) and **A7** below is the task that replaces the only part of it
with a future.
Must not touch: `frontend/**`, `services/kraken/**`, `.github/workflows/**`,
`docker-compose*.yml` (gatekeeper), `CHANGELOG.md` (gatekeeper adds the line),
the legacy-removal edits inside `aegis-brain/**` while WS-L L3 is open — **WS-L
runs first in Wave 1, open your tasks after it merges** — and the registration
lines in `app/main.py` / `app/api/v1/router.py` (gatekeeper, per C9).

Read `docs/PLAN_5.0/CONTRACTS.md` before the first commit. C1, C2, C3, C4 and C8
are the ones this stream breaks by accident.

---

## A1 — Close the shared-state claim

Wave 0 delivered the inventory, committed as
`docs/benchmarks/5.0/shared-state.md`. This task delivers the rest of it and
makes `docs/HA.md` describe what is proven instead of what is intended. Work from
that closed list; a cache you find outside it is added to the evidence file in
the same PR, not silently moved.

- Every remaining in-process cache is either moved to Redis (bounded TTL,
  explicit degradation when Redis is unavailable) or documented in `docs/HA.md`
  as deliberately per-process with the reason.
- Degradation must be visible: a cache that silently stops working and returns a
  plausible wrong answer is worse than an error.
- Ingestion latency is measured before and after with `scripts/pilot_soak.py`.
  The 200 rps gate is the floor; a change that drops below it does not merge.

Acceptance: `docs/HA.md` states, per component, shared or per-process, with the
test that proves it. No cache is left in the "unknown" column.

Verify: `scripts/ws_check.sh a`; the drill output under `docs/benchmarks/5.0/`.

## A2 — Make the HA topology real, not aspirational

`docker-compose.ha.yml` exists and has never been exercised with real replicas
behind Caddy.

- Two Brain replicas ingest concurrently; no accepted event is lost when one is
  killed.
- The documented drill in `docs/HA.md` runs from a single script and prints
  recovery time.
- WebSocket fan-out across replicas: either proven, or explicitly declared
  single-replica in the docs and in the compose comment.

Acceptance: the drill script exits non-zero when loss is detected; the evidence
file records recovery time and the topology used.

Verify: `scripts/ha_failure_drill.sh`, output kept verbatim.

## A3 — Command queue must not drop the oldest entry silently

Tracked as `AEGIS-LOGIC-003`, already surfaced by
`aegis_commands_dropped_total`. The counter proves it happens; the queue keeps
the newest and discards the oldest without a caller-visible signal.

- Overflow policy is declared: reject with an explicit error, or backpressure —
  not silent eviction.
- At-least-once semantics stay exactly as documented. This is not a chance to
  introduce exactly-once; C5 forbids the claim.
- The counter's label set follows C3.

Acceptance: a full queue test shows the caller receiving the declared signal and
the counter moving exactly once per rejected command.

Verify: `pytest aegis-brain/tests -q -k command`, plus the specific new test.

## A4 — `arp -a` and other shell-outs

Tracked as `AEGIS-OPS-006`. Any subprocess built from a formatted string is a
command-injection candidate even when today's inputs look safe. Replace with
an argument vector; if the parsing depends on command output, keep a fixture of
real output and test the parser against it.

Acceptance: no `shell=True`, no f-string command line in `aegis-brain/app/`; the
grep that proves it is in the PR description.

Verify: `scripts/ws_check.sh a`.

## A5 — Keep the Wave 0 fix for `ai_service.py` in place

The `json` f-string reference in `generate_threat_report` (`F823`, latent
`NameError`) is fixed in Wave 0 T6, together with its regression test. This
task is only the guard: any change to that function keeps the import order and
keeps the test green.

Verify: `pytest aegis-brain/tests -q -k threat_report`.

## A6 — Retention and query limits

`app/services/retention.py` deletes on a schedule; the query paths that back the
timeline have implicit limits. Make both explicit, configurable and documented
in `docs/OPERATIONS.md`: what is retained, for how long, what a deep query costs.
No new metric family without C3.

Acceptance: retention is enforced by the job (a test asserts a row older than the
window is gone after the run), and the API documents its maximum page size.

Verify: `scripts/ws_check.sh a`.

## A7 — Syslog ingestion, moved out of `aegis-link`

Decision 5 deletes the Java gateway. Its UDP receiver is the one function with a
future, and the Brain is the right home: the RFC5424/RFC3164 parser already
exists behind `/ingest/{source}`, retention already covers `syslog_events`, and
an appliance keeps one destination instead of two.

The defect you are also fixing: **nothing writes `syslog_events` today.**
`app/api/v1/syslog.py` is read-only, no code in `aegis-brain/` inserts into that
table, and `aegis-link` never fed it — it put the raw line in a field named
`fileHash`. The Syslog page has been empty by construction, not because nobody
sends syslog.

- An `asyncio` datagram endpoint (`create_datagram_endpoint`) started from the
  lifespan and **off unless `SYSLOG_ENABLED=true`**: `SYSLOG_BIND` and
  `SYSLOG_PORT` (1514), both documented in `.env.example` in the same PR (C8).
- **The binding is part of the bug, not a detail.** `docker-compose.yml` publishes
  `127.0.0.1:1514:1514/udp` (`:203`), so an appliance on another host could not
  reach the receiver even while Link was running. Default `SYSLOG_BIND` to
  loopback, and make `0.0.0.0` an explicit opt-in with its threat-model line —
  never a silent widening of the bind.
  The compose port mapping moves from the Link service to this one, and the line
  in `app/main.py`'s lifespan that starts the listener is **the gatekeeper's edit
  (C9)** — request both in the PR description, do not merge them yourself.
- Parse with the existing parser. The **message** goes in `message`; `hostname`,
  `facility`, `severity`, `app_name`, `timestamp` go in their columns. A line
  that does not parse is stored verbatim with a counter, never dropped silently.
- A bounded queue between the socket and the writer, with a declared maximum and
  a declared drop policy. **No unbounded buffer**: this shares one CPU and one
  gigabyte with the ingest API, and a flood must not become an OOM kill.
- One rate limit per source IP; counters named per C3
  (`aegis_syslog_received_total`, `_dropped_total`, `_parse_errors_total`); drop
  logs aggregated per interval, never one line per packet.
- It is a **new network surface**: no payload in logs, no payload in error
  responses, and the threat-model entry is WS-SA's in Wave 3 — name it in your
  STATUS block so the audit finds it.

Acceptance: a synthetic run of 500 packets per second for 60 s against the
compose stack is either persisted or counted, with the real number recorded; a
test drives parser plus writer and then reads the row back through
`GET /api/v1/syslog`; `docker compose config -q` passes.

Verify: `scripts/ws_check.sh a`; the run written to
`docs/benchmarks/5.0/syslog.md` (your single file in WS-Q's directory).

## Report

Append one block per task to `docs/PLAN_5.0/STATUS.md`, then run
`scripts/ws_check.sh a` and copy the real exit status into the block.

## Out of scope

Kraken code, the firewall engine (WS-N, and it registers its own route),
frontend changes, workflow edits, dependency additions beyond what Wave 0
already approved, and any translation of Italian comments.
