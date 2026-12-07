# WS-K — Kraken backend and the configurable lab

Role: backend agent comfortable with protocols as well as application code.
Branch prefix `5.0/ws-k-`. Wave 2 (moved from Wave 1 in revision 4: Wave 1 gained
WS-R and the four-stream limit is a review limit, not a preference).

Owns: `services/kraken/**`.
Must not touch: `frontend/**`, `aegis-brain/**`, `.github/workflows/**`,
`docker-compose*.yml` (gatekeeper).

Two consoles exist and they are not the same thing: the analyst-facing page is
`frontend/src/components/pages/Kraken.tsx` and belongs to **WS-U**; this stream
owns Kraken's own standalone dashboard under `services/kraken/templates/**`,
which consumes WS-U's token file (U5) so both look like one product. In the
ticket tracker, AP-131 (`UI Kraken base`) is the WS-U page and AP-132
(`UI Kraken operativa estesa`) is the API and data work here plus that page's
extended views — neither ticket is unowned.

Read `docs/PLAN_5.0/CONTRACTS.md` — C2 (event schema), C6 (scenario file) and
C8.

---

## Why configurability is the right goal, and where it stops

A honeypot earns its keep by producing **comparable** observations: the same
scenario run twice must produce the same expected events, or the data is an
anecdote. Configurability serves that purpose in exactly three places:

1. **Scenarios** — declare what is exposed, for how long, and what must happen.
2. **Profiles** — a named, fixed combination of services and ports that matches
   a real estate (SMB/AD host, web/API host, small office appliance).
3. **Assertions** — a scenario without an assertion is a demo, not a lab.

It stops at the point where the product becomes a generic network simulator.
Arbitrary knobs multiply untested combinations and dilute protocol fidelity,
which is the one thing an attacker notices immediately. So: a small closed core,
versioned, with three profiles, not an open-ended scripting engine.

## K1 — Scenario file and runner (`scenario_version: 1`)

Implement the schema in C6 and a runner that loads a file, starts exactly the
declared sensors, waits `duration_s`, compares observed events with `expect[]`,
and exits non-zero on a miss.

- Closed schema: unknown keys fail validation. A typo that silently does nothing
  is worse than a load error.
- The runner prints a diff on a miss: expected vs observed counts, by kind.
- `duration_s` is bounded (a scenario that runs for a week is a config error).
- Three profiles ship in the repo: `profiles/smb-ad.yaml`, `profiles/web-api.yaml`,
  `profiles/office-appliance.yaml`. Profiles are data, not code.

Acceptance: `pytest services/kraken/tests` covers the schema (valid, unknown key,
missing assertion) and one end-to-end scenario in CI with a short duration.

Verify: `scripts/ws_check.sh k`.

## K2 — Sensor profiles instead of hard-coded listeners

Today the listeners and ports are implicit in `app/` and in the compose overlay.
Make the profile the only source: a profile declares services, ports and
protocol settings, and the app refuses to start a service the profile does not
declare. Internal unprivileged ports (`4445`/`33890` for SMB/RDP) stay as they
are, with the mapping documented.

Acceptance: starting with a profile that omits a service leaves that port closed;
a test asserts it.

## K3 — Source IP preserved on Linux

The event's source address must be the real peer on Linux, not the Docker
gateway. Prove it end to end and state the limitation on other platforms in the
docs, where the operator reads it, not in a code comment.

Acceptance: an event produced by a connection from a known host carries that
host's address; the test asserts it against a captured payload.

## K4 — Retention enforced by a job (KRAKEN-OPS-003)

Sample retention is manual today. Make it a scheduled job with a declared
window, bounded by disk pressure as well as by age. It must log what it deleted
and never delete the evidence a scenario assertion still needs.

Acceptance: a row older than the window is gone after the job runs, and a row
inside it survives — both asserted by test.

## K5 — Bounded label cardinality (KRAKEN-OPS-001/002)

`sha256_prefix` and `country` are unbounded label values. Truncate `sha256_prefix`
to a fixed length, map `country` to a closed set with `unknown` as the fallback,
and prove the bound with a test that feeds random input.

Acceptance: the number of distinct values for each label is bounded by
construction and the test fails if a value escapes the set.

## K6 — Declared pagination (KRAKEN-OPS-004)

The list endpoints stop at 200 rows without saying so. Declare the limit in the
response (total, page, page size) and document it in the API reference. Follow
C1: additive fields only.

## K7 — Lifting the lab to multiple hosts — design only

Multi-host orchestration is Wave 3+ and needs at least two hosts, which do not
exist yet. Write the design (shared scenario across decoys, cross-host
assertions, addressing) into `docs/benchmarks/5.0/kraken-lab.md` as a section
titled "not implemented", and do not build it.

## Report

One block per task in `docs/PLAN_5.0/STATUS.md`, then `scripts/ws_check.sh k`.

## Out of scope

Cowrie integration, TLS termination for the HTTP sensor, an open scripting
engine, the Aegis frontend's Kraken page (WS-U — your own templates stay yours,
on WS-U's tokens), and any change that makes a decoy reachable from the internet
by default.
