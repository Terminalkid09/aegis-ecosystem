# Aegis Ecosystem — architecture reference

Status: 2026-12-16, WS-D D2/D5. This is the stable reference promoted from the
dated review in [`archive/ARCH_REVIEW.md`](archive/ARCH_REVIEW.md) and the
workspace description in
[`archive/ARCHITECTURE_AEGIS_KRAKEN.md`](archive/ARCHITECTURE_AEGIS_KRAKEN.md).
The archive files remain history; this document is the current map and links
each claim to its evidence.

## 1. Shape of the system

Aegis is a **modular monolith** (`aegis-brain`, FastAPI) with a separate Go
endpoint agent (`aegis-agent`), a React console (`frontend`) and an optional
deception service (`services/kraken`). The Brain owns identity, ingest,
detection, alerts, incidents, commands and policy; Kraken owns its own
database, Redis, sensors and sandbox broker. The only Kraken → Aegis channel
is the HMAC-signed HTTP outbox; the only Aegis → Kraken channel is delegated
SSO/UI, not a shared database.

The 4.3 `aegis-link` gateway is legacy: 5.0 removes it (WS-L, PR #36 on the
5.0 plan) and moves syslog ingestion into the Brain. Until that PR merges,
`dev` still contains the Link module; the diagrams below show the 5.0 target
where the generator already removed it.

Why the Brain stays a modular monolith: the measured pilot load is below
10 ev/s peak with in-process detection replay at 5–6k ev/s and <0.1 ms
latency (`docs/BENCHMARK.md`), so splitting into services would add
distributed transactions and deployment cost without a measured bottleneck.
The split triggers (Postgres ingest, detection CPU, Redis memory, OTA
signing) are listed in the archived review and are not claimed as current
limits.

## 2. Components and trust boundaries

| Component | Responsibility | State / boundary |
|---|---|---|
| `aegis-agent` (Go) | One binary, profiles `full`, `sensor`, `endpoint`, `router`; process/ETW/eBPF/FIM/YARA telemetry; bounded flow events; policy applier (`nftables` on Linux, `netsh advfirewall` on Windows) | One identity per host; mTLS/device certificate; local spool bounded (50 MiB default, 8 MiB router); never a firewall replacement |
| `aegis-brain` (FastAPI) | Auth, ingest, Sigma/correlation detection, alerts/incidents, command queue, policy store/approval/expiry, retention, PKI | Postgres + Redis; no Docker socket; no untrusted sample execution |
| `frontend` (React) | Operator console: fleet, timeline, triage, policy visibility, Kraken wrapper | Consumes Brain API; design tokens shared with Kraken via `frontend/src/lib/design-tokens.json` |
| `services/kraken` | Deception sensors, campaigns, lab, file analysis, sandbox broker | Own DB/Redis/object store; sensors internal by default; honeypot overlay is explicit lab-only exposure |
| `aegis-link` (legacy) | 4.3 HTTP/syslog gateway with durable spool | Removed in 5.0 by WS-L; not part of the target architecture |

Trust boundaries: the Brain never receives the Docker socket; Kraken samples
are never executed by the Brain web process; policy rules are applied by the
device that owns the traffic (decision 7) over the authenticated command
channel, with approval, TTL, dry-run and rollback.

## 3. Diagrams

The editable source is `docs/diagrams/*.drawio`; exports are generated with
`python scripts/generate_diagrams.py --render`. SVG is embedded here; PNG is
kept only as a 2× raster fallback for tools that cannot render SVG.

### Diagram 1 — Aegis + Kraken end-to-end flow

![Aegis + Kraken end-to-end flow](diagrams/01-aegis-kraken.svg)

**Question:** which components exist in the two deployable services and which
single channel connects Kraken to Aegis?

**Deliberately not shown:** internal Brain modules, individual API routes,
network ports, authentication handshakes, deployment topology (single host vs
HA) and the legacy Link path removed in 5.0.

Source: [`diagrams/01-aegis-kraken.drawio`](diagrams/01-aegis-kraken.drawio).

### Diagram 2 — Kraken standalone file analysis

![Kraken standalone file analysis](diagrams/02-kraken-standalone.svg)

**Question:** how does a sample move from upload to a static or detonated
report without Aegis?

**Deliberately not shown:** sensor protocols, campaign scheduling, the
multi-host lab (design only), storage backend choices (local vs S3-compatible)
and retention timers.

Source: [`diagrams/02-kraken-standalone.drawio`](diagrams/02-kraken-standalone.drawio).

### Diagram 3 — Kraken → Aegis signed event sequence

![Kraken to Aegis event sequence](diagrams/03-kraken-to-aegis.svg)

**Question:** how does a Kraken attack event reach an Aegis alert/incident
without losing events when the Brain is down?

**Deliberately not shown:** exact HMAC canonicalisation, retry backoff
schedule, database schema and the fallback alert rule details.

Source: [`diagrams/03-kraken-to-aegis.drawio`](diagrams/03-kraken-to-aegis.drawio).

### Diagram 4 — At-least-once command queue

![At-least-once command queue](diagrams/04-command-queue.svg)

**Question:** what happens to a command between enqueue and ack, including a
crash before ack?

**Deliberately not shown:** Redis key naming beyond the queue prefix, Lua
script internals, DLQ inspection commands and per-command idempotency rules.

Source: [`diagrams/04-command-queue.drawio`](diagrams/04-command-queue.drawio).

## 4. Data and event contracts

- Event schema: [`EVENT_SCHEMA_V2.md`](EVENT_SCHEMA_V2.md) (frozen; additions
  only; `NETWORK_FLOW` fields and `KERNEL_MODULE_CHANGE` are in the contract).
- Flow capture design and limits:
  [`benchmarks/5.0/flow-capture.md`](benchmarks/5.0/flow-capture.md).
- Shared vs per-process state and HA boundary: [`HA.md`](HA.md) and
  [`benchmarks/5.0/shared-state.md`](benchmarks/5.0/shared-state.md).
- Network policy design and provider evidence:
  `docs/benchmarks/5.0/network-policy.md` (lands with WS-N PR #37; mocked
  providers are labelled as mocked there).

## 5. Deployment boundary

Compose is the supported deployment for lab and pilot. The production overlay
adds strict secrets, log rotation and encrypted backups; the HA overlay adds
Brain replicas and a Redis replica for the drilled same-host topology. True
multi-host PostgreSQL/Redis failover is **not** proven by the repository
harness; it requires managed services and an external failover trigger (see
[`HA.md`](HA.md) and [`PRODUCTION_VALIDATION.md`](PRODUCTION_VALIDATION.md)).
Kubernetes is not implemented; the split/scale triggers remain decisions for a
later cycle.

## 6. What this reference does not claim

No "exactly-once" command delivery (the path is at-least-once; duplicates are
possible), no production detection rate without a labelled corpus checksum, no
"HA proven" beyond the drilled topology, no "network containment certified",
no deep packet inspection or TLS decryption, and no forensic-grade capture
(see `docs/PLAN_5.0.md` §"What 5.0 will not claim").
