# Kraken lab — multi-host orchestration (design only)

Status: **not implemented**. Multi-host orchestration is Wave 3+ work and needs
at least two hosts, which do not exist in this lab. This file records the
design only; no code, schema or profile for it ships in 5.0.

## not implemented

### Goal

Lift the single-host Kraken lab (one profile, one scenario runner, one event
store) to a lab with several decoy hosts that run one shared scenario and are
asserted together, without turning the closed `scenario_version: 1` schema into
an open scripting engine.

### Addressing

- Each decoy host has a stable `host_id` (operator-assigned label, for example
  `web-01`, `smb-01`) and a management address on the lab network. The
  observation address (the IP a simulated attacker connects to) is declared
  separately from the management address.
- A scenario gains an optional `targets` map only in a future
  `scenario_version: 2`; version 1 remains closed and unchanged. In v2 a
  target maps a logical name to `{host_id, service, address}`. Addresses come
  from an operator-supplied inventory file, never from DNS at runtime.
- Host identity and management authentication reuse the existing per-node
  credential model (`SensorNode`, signed desired config); no shared password
  or global admin key is distributed to decoy hosts.
- Source-IP attribution keeps the K3 rule: assertions use the real peer
  address. On hosts behind NAT or Docker Desktop the scenario marks
  attribution as unavailable rather than recording a gateway address.

### Shared scenario across decoys

- One orchestrator on the lab controller holds the authoritative scenario file
  and scenario clock. It validates the closed file once, then sends each host
  only the slice it needs (declared sensors, ports, duration, local faults).
- Every host starts its slice at a synchronized start time with a bounded
  clock-skew tolerance. A host reports readiness; the orchestrator does not
  start the observation window until all declared hosts are ready or a
  declared start timeout expires (which is itself a scenario failure).
- Faults are scoped per host (`host_id`, sensor, kind, `at_s`) and must refer
  to a sensor that host's profile declares. Faults on an undeclared sensor or
  host fail validation before start.
- Each host writes events to its local Kraken store and tags them with
  `run_id`, `scenario_id` and `host_id` as additive fields. Events are
  forwarded to the controller through the existing signed ingest path; the
  orchestrator never reaches into a host database.

### Cross-host assertions

- `expect[]` entries gain optional `scope` and `target` selectors in v2:
  `host` (one named host), `any-host` (at least one matching host) and
  `total` (sum across declared hosts). Per-sensor counts remain the default so
  v1 files keep their meaning.
- A cross-host assertion can require an ordered relationship, for example an
  SSH login event on `web-01` followed by an SMB event on `smb-01` within a
  bounded window, using the shared scenario clock with per-host clock skew
  bounded and reported.
- Evidence for each assertion is pinned by `run_id` and event ids/session ids
  in the lab-run record, so retention keeps it; a missing host or missing
  event is a diff line with expected vs observed counts by host and kind, and
  the run exits non-zero.
- Assertions stay declarative and closed. There is no arbitrary probe or
  shell step on decoy hosts; stimulus continues to come from an external
  operator or lab attacker.

### Preconditions before implementation

- At least two dedicated lab hosts (or VMs) with Linux source-IP preservation
  proven per K3.
- A lab controller able to reach each host's management address, with a
  signed ingest path back to the controller.
- Clock synchronization (NTP) measured across hosts, and a decision on the
  clock-skew bound for ordered assertions.
- Gatekeeper approval for the additive `scenario_version: 2` schema and its
  documentation in `CONTRACTS.md`; v1 remains accepted.
