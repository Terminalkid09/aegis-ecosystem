# ADR 0001 — Kraken lab backend: native lightweight simulation by default

> **Storico / superseded 2026-12-30.** Il backend native Lab descritto qui è
> stato rimosso (`/api/v1/lab/*` → 404, `lab_runtime.py`/`lab_topology.py`/
> `lab.py` cancellati; K4b fuori GA). Restano solo record storici
> `/ops/lab-runs`. Il runtime Deception high-interaction ora è VM QEMU/KVM
> opt-in (`docs/KRAKEN_VM_RUNTIME.md`); non è un ritorno del Lab. Questa ADR
> si conserva per storia delle decisioni 2026-12-22.

- Status: superseded (2026-12-30)
- Date: 2026-12-22
- Scope: Wave 7 K0–K5 (Kraken ultra-configurable honeypot and lab)

## Context

Wave 7 needs multiple virtual hosts, virtual networks, custom services on
non-standard ports (for example SSH on 2017), per-host banners and credentials
policy, assertions, isolation and an explicit off-by-default activation model.
Two backends were considered:

1. **Native in-process simulation** — asyncio listeners owned by the Kraken
   app, virtual networks/hosts as validated metadata, loopback bind aliases.
2. **Docker-network backend** — one container or network per host/profile,
   started on demand through the existing activation controller.

## Spike measurements (native, 2026-12-22)

Host: Windows 11 dev laptop, Python 3.15, single process, template
`enterprise-dmz` (3 hosts, 2 networks, 5 listeners: HTTP 8080, SSH 2017,
SSH 2222, FTP 2121, Telnet 2323). Command and raw JSON:
`services/kraken/scripts/measure_native_lab.py`, recorded in
`docs/benchmarks/5.0/kraken-lab.md`.

| Metric | Native result |
|---|---|
| Start (validate already done, bind 5 listeners) | 2.0 ms |
| Stop (close listeners, cancel handlers) | 0.8 ms |
| Process RSS before → running | 33,140,736 → 33,280,000 B (+139,264 B) |
| Bind addresses | 127.77.0.1, 127.77.0.2, 127.77.0.3 only |

Existing Docker sensor measurements (Wave 4, `docs/benchmarks/5.0/consumption.md`)
remain the reference for the optional container path: Kraken off 317.66 MiB,
sensors 397.99 MiB, lab 443.57 MiB, plus the control controller around
41.5 MiB. A separate Docker-network-per-host backend was not built, so no
comparative Docker-lab startup/RAM claim is made here.

## Decision

- **Default:** the native lab backend (`app/services/lab_topology.py`,
  `app/services/lab_runtime.py`) is the default and only new Wave 7 lab engine.
- **Isolation:** listeners bind unique loopback aliases `127.77.0.x`; virtual
  subnets are metadata; the runtime never routes, never forwards, never opens
  outbound connections, and rejects public/loopback/link-local subnets and
  overlapping subnets at validation. Lab is off at startup and changes state
  only through admin `POST /api/v1/lab/start` / `stop` (Kraken dashboard panel).
- **Protocols in v1:** SSH, HTTP, Telnet, FTP with configurable banner and
  per-service credentials policy (`accept_any` or `deny`). SMB and RDP remain
  on the optional container sensor profiles; they are not simulated natively.
- **Docker backend:** remains optional and opt-in at the container level
  (Wave 4 activation model: sensors/lab containers), not a mandatory runtime
  and not required to start the native lab. A per-host Docker-network backend
  would be added only if a later fidelity test requires full protocol emulation
  that the native listeners cannot provide.
- **Caps:** at most 4 networks, 8 hosts, 4 services per host, 16 listeners and
  500 captured events per run; each host name/IP/service/port is validated and
  the run fails cleanly with full cleanup if any bind fails.
- **Red-team checkpoints and evidence:** assertions can require specific
  captured actions (`actions`), not just any connection; each connection has a
  `session_id` and real peer port. On admin stop, captured sessions become
  LAB-tagged `AttackEvent` rows and `context=lab` outbox entries (shadow
  sessions in Aegis when ingest is enabled).

## Consequences

- Positive: near-zero idle cost when off, millisecond start/stop, no extra
  runtime, simple isolation tests, standalone Kraken package works without
  Docker socket access for the native lab.
- Negative: native listeners are protocol-level simulations, not full
  stateful protocol servers; an operator needing full SMB/RDP emulation uses
  the existing optional container sensors. Evidence is bounded in-memory per
  run and exported through `/api/v1/lab/evidence`; no packet capture is added
  by the lab runtime. Persistence to `AttackEvent`/outbox runs at admin stop,
  so an abrupt process exit loses that run's in-memory evidence and ingest.
