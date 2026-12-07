# WS-S — Sensors (telemetry, process, kernel, network scan)

Role: systems agent, Go, comfortable with Windows ETW and Linux eBPF. Branch
prefix `5.0/ws-s-`. Wave 1. **This stream owns the schema freeze**: at the end of
this wave, C2 closes and the UI is built on what you leave behind.

Owns:
`aegis-agent/internal/telemetry/`, `internal/kernel/`, `internal/networkscan/`,
`internal/event/`, `internal/guard/{etw,fim,monitor,yara}/`, `aegis-ebpf/`,
and the C2 additions in `docs/EVENT_SCHEMA_V2.md`.

Must not touch: `internal/agent/`, `transport/`, `identity/`, `update/`,
`guard/{actions,commands,outbox,platform,spool}/` (WS-G); `aegis-brain/**`
(WS-A/WS-DT); packaging (WS-P); `.github/workflows/**` (gatekeeper after WS-L).

Read `CONTRACTS.md` C2 before writing a line: **additive only** — optional
fields with a documented default, no removed field, no changed meaning, no new
severity without a UI mapping and a rule-engine mapping in the same PR.

---

## S1 — Measure before improving

Produce `docs/benchmarks/5.0/sensor-inventory.md` — WS-Q creates the directory in
Q0, and this one file inside it is yours (C9). For every collector in the four
owned packages: file, event kind emitted, fields, cadence, bytes per event,
events per host per minute at a realistic workload, what it structurally cannot
see, and where it silently produces nothing.

- Numbers are measured on a real host (and a real Windows host if one exists),
  not estimated. An estimate is labelled as an estimate and is not used in a
  claim.
- The parity table Windows / Linux is part of this document: same event kind,
  same fields where the OS allows, and an explicit gap list where it does not.
- Anything in the inventory marked "never fires" is either explained or it is a
  bug to file in S2–S5.

Acceptance: every non-test `.go` file in the owned packages appears in the table
with a measured volume or an explicit "not measured, reason". No number is
copied from a previous document without re-running it.

## S2 — Process telemetry that survives triage

The question an analyst asks is "what started this, and did it do anything
before it died". Today the answer is partial.

- `process_provenance`: complete parent chain with pids reused correctly, the
  user and session, and the executable path before the process exits.
- Command line normalisation: strip quoting noise, keep the original in a
  second field, cap the length with a declared rule.
- Signed-binary information where the OS provides it; "unknown" is a value, not
  an omission.
- De-duplicate: the same process must not produce two identities for one pid
  across a snapshot boundary. A test proves it.
- A short-lived process (started and exited inside one collection interval) must
  still appear in the stream, or the inventory states that it cannot and why.

Acceptance: a scripted burst of 50 short-lived processes is fully recoverable
from the emitted events, on both OSes, with the count measured.

## S3 — Kernel: explicit, not silent

- A failed eBPF load is a **warning plus a metric plus a `sensor_mode` value**
  (`ebpf | fallback | none`), never a healthy sensor with zero events. You expose
  the value; the heartbeat field that carries it is WS-G's payload (C5), and it
  is not an event field. (This was task G4 in revision 1 and moved here with the
  code.)
- Module list diffing event: added/removed, with the load path where available.
- `kernel_profile` fields are documented in `docs/KERNEL_AND_DRIVERS.md`,
  including what is unavailable on an unsupported kernel.
- eBPF and the fallback collector must produce the *same* event for the same
  observable action — a parity test, not an argument. Where they cannot be
  identical, the difference is documented.

Acceptance: a simulated load failure produces exactly one warning and one
metric; the parity test exists and runs in CI.

## S4 — Network: observation, not interception, and a clean seam with WS-R

Revision 3 said "no packet capture, no payload, no content hashing" and treated
the question as closed. Revision 4 (decision 6) reopens it in one direction
only: flows are metadata, and packets exist solely inside a bounded, audited,
expiring session that belongs to **WS-R**. The seam is a file boundary, not a
paragraph.

- **S4 keeps**: scan results normalised into one event shape with ports and
  state, bounded in size (a scan of a /16 must not become a 60 MB event), and
  name-resolution observations where they are cheap on both OSes.
- **S4 still refuses**: payload in any event, content hashing, decrypted TLS, and
  packet content in the sensor path. Flows carry 5-tuple, direction, byte counts
  and the owning process where the OS exposes it; missing owner is `unknown`.
- **The seam**: `NETWORK_FLOW` is WS-R's event (R1) and the capture packages are
  WS-R's (`internal/flow/`, `internal/capture/`). If a sensor needs a flow field
  R1 does not emit, that is a C2 conversation with WS-R **before** the freeze —
  not a second flow producer. Two producers of one event kind is how a schema
  rots.
- Enforcement is not here: WS-N owns the decision and WS-R R7/R8 the device
  applier. A sensor emits and never enforces.

Acceptance: a scan against a lab host produces a bounded event with the ports
actually open; the size cap is asserted by test; and the flow source exists
exactly once — imported from `internal/flow/`, never copied.

## S5 — Close the schema

- **First: the document does not exist where the contract says it does.** The
  only copy is `docs/archive/EVENT_SCHEMA_V2.md`. Promote it to
  `docs/EVENT_SCHEMA_V2.md`, reconcile it with what the collectors really emit
  (S1's inventory is the evidence), and delete the archived copy in the same PR
  so there is one schema and not two.
- `aegis-ebpf/check-contract.py` already enforces the contract in the `contract`
  CI job. Keep it green and extend it rather than writing a second validator:
  two validators that disagree is how a schema rots.
- Every new field is optional, documented with its default in
  `docs/EVENT_SCHEMA_V2.md`, and consumed by at least one test.
- The consumers are listed in the contract: Brain ingest, rules engine,
  frontend timeline, Kraken→Aegis ingest, exporters.
- At the end of the wave, append a block to `STATUS.md` with the single line
  **`schema: frozen`** and the commit hash. Do not add another field after that
  without a contract change PR.
- If a field that exists today must change *meaning*, stop and raise it: that is
  a C2 change, and it needs WS-DT and WS-U in the same PR.

Acceptance: `docs/EVENT_SCHEMA_V2.md` diff contains additions only; a schema
validation test rejects an unknown top-level field.

## S7 — Reserve the decoy event kind (decision 9)

One task, and it exists because of the freeze: WS-H implements bait files in
Wave 2, but its event kind has to be inside the Wave 1 window or the timeline is
built twice.

- Add `DECOY_ACCESS` to `docs/EVENT_SCHEMA_V2.md` with `canary_id`,
  `decoy_path`, `access_mechanism` (`audit-4663 | etw-file | open-inotify`) and
  `access_process`, all optional and with documented defaults. The kind is
  reserved, not produced: no collector in this stream emits it.
- Declare the mechanism in the heartbeat's `sensor_mode` companion field that
  WS-G ships (C5) as a closed set including `none`, so a host that cannot see
  reads says so instead of looking healthy.

Acceptance: `aegis-ebpf/check-contract.py` passes with the kind reserved, a
test asserts the field set and the closed enum, and nothing in the stream emits
`DECOY_ACCESS` yet — the reservation is visible in the schema diff and in the
`STATUS.md` freeze block.

## S6 — Volume budget

Declare and enforce a per-host budget (events/minute and bytes/minute). When a
collector exceeds it, the behaviour is **declared sampling with a metric and a
log line**, never a silent drop. The budget number goes in the inventory
document and in `docs/OPERATIONS.md` via WS-D.

Acceptance: a workload that exceeds the budget produces the sampling metric and
a visible log, and the event stream stays parseable.

## Verify

`scripts/ws_check.sh s` — `go vet` and `go test` on **all eight owned packages**
(the four collectors plus `guard/{etw,fim,monitor,yara}`) plus the schema document
presence. A missing `go` toolchain is reported as SKIP, never as ok.

## Report

One block per task in `docs/PLAN_5.0/STATUS.md`, each with the real exit status,
and the final `schema: frozen` block.

## Out of scope

Payload in any event and continuous packet capture: flows are metadata here and
the bounded capture session is **WS-R**'s (decision 6). Also out: new collectors
not in S1's inventory, kernel modules, Windows kernel callbacks outside ETW, and
any change to the enrollment rate limit.
