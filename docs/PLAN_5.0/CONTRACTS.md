# 5.0 — frozen contracts

Anything in this file is an **interface**, not an implementation detail. A
workstream may not change one inside a feature PR. A change is its own PR,
announced to the gatekeeper, with every consumer updated in the same commit and
a `Changed` line in `CHANGELOG.md`.

The reason is mechanical: parallel workstreams cannot see each other's reasoning,
only the repository. A silent contract change is a merge that compiles and ships
a broken consumer.

---

## C1. HTTP API, `/api/v1`

- Additive only: no field removed, renamed, or retyped. New optional fields are
  allowed; new required fields are a change under this contract.
- New endpoints live under `/api/v1/`. No new version prefix in 5.0.
- Error shape stays `{"detail": ...}` with the status codes already used.
- Auth: `Authorization: Bearer <token>` for the API, the existing OIDC path is
  unchanged (`docs/OIDC.md`).

Consumers: `frontend/src/services/`, `aegis-agent/`, `services/kraken/`,
`scripts/api_smoke.py`, `ak` CLI, MDM one-liner.

## C2. Event schema

The event schema is frozen. The only copy today is
`docs/archive/EVENT_SCHEMA_V2.md`: WS-S's first schema task promotes it to a
live `docs/EVENT_SCHEMA_V2.md` and reconciles it with what the agent actually
emits — a contract that points at an archived file is a contract nobody can
check. New fields are optional with a documented
default; no field is removed or changes meaning. Severity values stay
`info | low | medium | high | critical` — a new value needs a UI mapping and a
rule-engine mapping in the same change.

**Wave 1 is the only window in 5.0 for additive schema change** (WS-S, plus
Kraken's ingest needs, plus the `NETWORK_FLOW` kind that WS-R R1 defines, plus
the `KERNEL_MODULE_CHANGE` host event that WS-S S3 adds for `/proc/modules`
diffing, plus the `DECOY_ACCESS` kind that decision 9 reserves and WS-H
implements in Wave 2). `DECOY_ACCESS` carries `canary_id`, `decoy_path`,
`access_mechanism` (`audit-4663 | etw-file | open-inotify`) and
`access_process`, all optional with documented defaults. `KERNEL_MODULE_CHANGE`
carries `module_name` and `module_action` (`added | removed`) plus the optional
`module_load_path`, `module_count` and `provenance`; it deliberately has **no
`pid`**, because `/proc/modules` does not expose the loader. Its rule-engine and
timeline mappings ship in the same change. It closes when WS-S appends
`schema: frozen` to `STATUS.md`. After that, the UI is built on a contract that
no longer moves: a later addition needs WS-S, WS-A, WS-DT and WS-U in the same
PR, with the schema document and the frontend types updated together.

**Amendment (2026-12-13, WS-NF):** the `NETWORK_FLOW` collector stream adds
`netflow` to the `flow_sensor` closed set and one optional field
`flow_exporter` (exporter host/IP, absent for agent flows). Operator
decision recorded before the freeze (A1/B1/C1/D1) and designed in R0 §8;
the implementing change updates the schema document, the Go envelope, the
JSON schema, the contract validator and the Brain ingest model together.
No other field moves.

Consumers: Brain ingest, Kraken→Aegis ingest, frontend timeline, rules engine,
exporters.

## C3. Metrics

- After Wave 0 the exposition is owned by `prometheus_client`. Metric **names**
  and **label names** are frozen; adding a label to an existing family is a
  contract change.
- `<histogram>_avg` does not exist. Consumers use `rate(_sum) / rate(_count)`.
  This is already a declared `Changed` item.
- Gauges that represent a state (`aegis_sensor_state`) aggregate by `max`;
  counters and sums aggregate by `livesum`. New gauges must declare which.
- Dashboards and alerts in `infra/prometheus/` are consumers, not decoration: a
  PR that changes a series updates them in the same commit.

## C4. Database migrations

- One migration per PR, linear. Never edit a revision that is already on `dev`.
- Two workstreams may not both add a head in the same wave without the
gatekeeper assigning the order.
- Every migration must be reversible or carry a written reason why it is not.
- **Legacy tables are history, not debris.** WS-L removes routes and code; it
  adds no migration to drop a table. A drop is a destructive change with its own
  announced PR and an operator-facing note.

## C5. Agent wire contract

Paths, payloads and semantics for enroll, heartbeat, telemetry, command
claim/ack and update stay as implemented in `v4.3.0`. `429` semantics are part
of the contract: `Retry-After` (seconds) and `X-RateLimit-Reset` (epoch) are
authoritative when present. The enrollment limit — **10 requests per minute per
source IP** — is an invariant, not a tunable: no workstream may raise it,
disable it, or make a test depend on a higher value.

The heartbeat payload gains one field in 5.0: `sensor_mode`, closed set
`ebpf | fallback | etw | none`. WS-S makes the value honest, WS-G puts it in the
payload and sends it on every beat. A host reporting `none` is a distinct fleet
state, not a healthy host with zero events. This is a wire field (this section),
not an event field (C2) — the two were confused in revision 1.

## C6. Kraken scenario file, `scenario_version: 1`

Closed schema, not open-ended. Top-level keys: `name`, `scenario_version`,
`profile`, `duration_s`, `sensors[]`, `faults[]`, `expect[]`. Unknown keys are a
validation error, not a warning — a typo that silently does nothing is worse
than a failed load. `expect[]` entries name an event kind and a minimum count.

Consumers: the scenario runner, CI, the lab docs.

## C7. Packaging and release assets

- Package **names** are frozen: `ak update` resolves by name, and
  `release-smoke.py` allowlists them.
- An asset is removed only when its documented consumer is removed first.
- Sidecar files (`sha256`, `asc`, `signing.json`) are part of every package, not
  optional decoration.
- Test signing is never attached to a public release; the fail-closed default
  stays fail-closed.

## C8. Configuration and environment

- New environment variables are additive and documented in `.env.example` (and
  in the server env generation for packages) in the same PR.
- No variable is renamed without a compatibility read of the old name for one
  cycle.
- Secrets never appear in `argv`, in a URL query string, or in a log line.

## C9. File areas inside shared trees

Two trees look like one owner each and are not. These carve-outs are binding:

| Tree | Owner | Carve-out |
|---|---|---|
| `aegis-brain/**` | WS-A | `app/rules/**` and `app/services/{heuristic_engine,anomaly_engine,correlation,incident_grouping,suppressions,detection_context}.py` are **WS-DT**; `app/services/policy/**`, `app/api/v1/policy.py` and `app/models/policy*.py` are **WS-N**; `app/services/honeytoken/**`, `app/api/v1/honeytoken.py` and `app/models/honeytoken*.py` are **WS-H**; the legacy-removal edits listed in `WS-L` L3 are **WS-L**'s, and WS-L runs before WS-A starts in Wave 1 |
| `aegis-agent/**` | WS-G | `internal/{telemetry,kernel,networkscan,event}/` and `internal/guard/{etw,fim,monitor,yara}/` are **WS-S**; `internal/{flow,capture,policyapply}/` are **WS-R**; `internal/guard/honeytoken/` is **WS-H**; `internal/config/config.go` is by appointment during WS-L |
| `docs/**` | WS-D | `docs/PLAN_5.0/**` is the gatekeeper, `docs/benchmarks/5.0/**` is **WS-Q** — which creates it in Q0 and owns `README.md` and `index.md`; another stream writes only the single file its brief names there, and WS-Q reviews the numbers before they are cited. `docs/diagrams/**` is WS-D but the `.drawio` sources are regenerated, never hand-patched |

The owning workstream of a shared tree keeps the responsibility for its
registration points (`cmd/aegis-agent`, its own module wiring): a new module
appears in the tree and in the wiring in the same PR, or it is dead code that
compiles. The two exceptions are `aegis-brain/app/main.py` and
`aegis-brain/app/api/v1/router.py`, where the registration line is the
**gatekeeper's** edit, requested in the PR description — two streams editing the
same wiring lines in the same wave is exactly the conflict this rule prevents.

## C10. Repository layout

- New backend module paths: `aegis-brain/app/services/<area>/` for logic,
  `aegis-brain/app/models/<area>*.py` for tables, `aegis-brain/app/api/v1/<area>.py`
  for routes, registered in `main.py` by the gatekeeper.
- New frontend code: `frontend/src/{components,hooks,lib,services,store}/`,
  matching the existing convention exactly — no new top-level directory.
- Docs: `docs/` for operator-facing, `docs/PLAN_5.0/` for this cycle,
  `docs/benchmarks/5.0/` for evidence. No new documentation root.

## C11. Policy command wire (the brain decides, the device applies)

Decision 7 splits enforcement across two processes, so the message between them
is a contract.

- Transport: the existing authenticated command channel (C5 claim/ack). **No new
  inbound port on the device**, no SSH, and no per-device secret beyond the
  enrolment identity that already exists.
- Shape, closed schema (unknown keys are a validation error, same rule as C6 — a
  typo that silently does nothing is worse than a refusal):

  ```
  request:  op            apply | rollback | state
            policy_id     opaque, assigned by the brain
            action        block | allow | sinkhole
            match         src_cidr, dst_cidr, proto, dst_ports, src_ports, process
            ttl_s         authoritative, the device never extends it
            dry_run       boolean, required on every request
            nonce         idempotency key
  reply:    policy_id, state (applied | failed | pending), ruleset_hash, detail
  ```

- `ruleset_hash` is **required** on `applied`. A reply without it is a failure,
  not "probably fine": an operator who believes a block is live when it is not
  is worse off than one who knows it is not.
- At-least-once and idempotent by `(policy_id, nonce)`: a replayed apply produces
  the same single rule, never a duplicate. No exactly-once claim.
- Offline at boot: the device applies nothing, leaves the operator's ruleset
  untouched, reports `pending` and counts it. It never fails closed against the
  operator's own access.

Consumers: WS-N N7/N8 (brain side), WS-R R7/R8 (device side), WS-SA (audit),
WS-U (the applied state the triage screen shows).
