# Aegis Ecosystem — architecture reference

Status: 2026-12-21 (5.0 packaging update: monitoring, Kubernetes chart, CAPEv2 and file-analysis boundaries). This is the stable reference promoted from the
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

The 4.3 `aegis-link` gateway is legacy: 5.0 removed it (WS-L) and moved
syslog ingestion into the Brain. It is not part of the target architecture and
the diagrams below no longer draw it.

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
| `aegis-agent` (Go) | One binary, profiles `full`, `sensor`, `endpoint`, `router`; process/ETW/eBPF/FIM/YARA telemetry; bounded flow events; policy applier (`nftables` on Linux, `netsh advfirewall` on Windows) | One identity per host; mTLS/device certificate; local spool bounded (50 MiB default, 8 MiB router); never a firewall replacement; Brain URL pinned, moved only through signed two-person re-point ([AGENT_REPOINT.md](AGENT_REPOINT.md)) |
| `aegis-brain` (FastAPI) | Auth, ingest, Sigma/correlation detection, alerts/incidents, command queue, policy store/approval/expiry, retention, PKI | Postgres + Redis; no Docker socket; no untrusted sample execution |
| `frontend` (React) | Operator console: fleet, timeline, triage, policy visibility, Kraken wrapper | Consumes Brain API; design tokens shared with Kraken via `frontend/src/lib/design-tokens.json` |
| `services/kraken` | Deception sensors, campaigns, lab, file analysis, sandbox broker | Own DB/Redis/object store; sensors internal by default; honeypot overlay is explicit lab-only exposure |
| `monitoring` (`aegis-suite`) | Shared Prometheus, Grafana and Alertmanager stack; Prometheus scrapes Brain and Kraken `/metrics` over `aegis_shared` | Single-node operational stack; binds loopback by default; configurable bind/URL via `aegisctl configure monitoring`; not an HA observability platform |
| CAPEv2 (external, optional) | Self-hosted malware sandbox on a dedicated KVM host; Kraken calls its API when `DETONATION_PROVIDER=cape` | Outside the Aegis/Kraken/suite bundles; separate `aegis-cape` bundle; isolated lab network |
| `aegis-link` (legacy) | 4.3 HTTP/syslog gateway with durable spool | Removed in 5.0 by WS-L; not part of the target architecture |

Trust boundaries: the Brain never receives the Docker socket; Kraken samples
are never executed by the Brain web process; policy rules are applied by the
device that owns the traffic (decision 7) over the authenticated command
channel, with approval, TTL, dry-run and rollback. Go agents send telemetry to
Brain, not metrics to Prometheus; Prometheus scrapes Brain and Kraken inside
the Docker network. The monitoring ports bind `127.0.0.1` by default; an
operator who binds them to a VPN interface or `0.0.0.0` must restrict access
with VPN/firewall or an authenticated TLS reverse proxy. The monitoring env
file is private (`0600` or Administrators/SYSTEM ACL). CAPEv2 runs on a separate
isolated host and is reachable from Kraken only over the operator's lab
network with an API token.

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
HA), the legacy Link path removed in 5.0, and the flow-capture/device-applier
and policy modules.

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

### Diagram 5 — Deployment, monitoring and external connections

![Deployment, monitoring and external connections](diagrams/05-deployment-monitoring.svg)

**Question:** where do agents, Aegis, Kraken, the shared monitoring stack,
the company network/VPN and the optional CAPEv2 host connect, and which URL is
configured for each path?

**Deliberately not shown:** individual firewall rules, TLS certificate
issuance/reverse-proxy configuration, exact Docker bridge addresses, the
Kubernetes pod network, and alert receiver credentials.

Source: [`diagrams/05-deployment-monitoring.drawio`](diagrams/05-deployment-monitoring.drawio).

### Diagram 6 — Firewall and DNS policy

![Firewall and DNS policy](diagrams/06-firewall-dns-policy.svg)

**Question:** how does a firewall or DNS rule move from proposal to approval,
delivery, device acknowledgement and TTL rollback, and which providers are
directly configured by Brain?

**Deliberately not shown:** provider HTTP payloads, every state transition,
provider credentials, the full nftables ruleset and the Kubernetes pod network.

Source: [`diagrams/06-firewall-dns-policy.drawio`](diagrams/06-firewall-dns-policy.drawio).

### Diagram 7 — AI Chat context, providers and citations

![AI Chat context and citations](diagrams/07-ai-chat-context.svg)

**Question:** what read-only data can the assistant see, which provider gets
it, when is cloud opt-in required, what does partial redaction cover and how
are citations stored?

**Deliberately not shown:** exact SQL queries, provider API keys, full prompt
bodies and every redaction regex detail. See [AI.md](AI.md) for the rules.

Source: [`diagrams/07-ai-chat-context.drawio`](diagrams/07-ai-chat-context.drawio).

### Diagram 8 — Go agent re-point

![Signed Go agent re-point](diagrams/08-agent-repoint.svg)

**Question:** how does an enrolled Go agent move to a new Brain with a
two-person signed command and a host-bound re-enrollment token?

**Deliberately not shown:** the full canonical payload text, MDM delivery ACLs,
local rollback file internals and per-agent fleet automation scripts. See
[AGENT_REPOINT.md](AGENT_REPOINT.md) for the runbook.

Source: [`diagrams/08-agent-repoint.drawio`](diagrams/08-agent-repoint.drawio).

## 4. Data and event contracts

- Event schema: [`EVENT_SCHEMA_V2.md`](EVENT_SCHEMA_V2.md) (frozen; additions
  only; `NETWORK_FLOW` fields and `KERNEL_MODULE_CHANGE` are in the contract).
- Flow capture design and limits:
  [`benchmarks/5.0/flow-capture.md`](benchmarks/5.0/flow-capture.md).
- Shared vs per-process state and HA boundary: [`HA.md`](HA.md) and
  [`benchmarks/5.0/shared-state.md`](benchmarks/5.0/shared-state.md).
- Network policy design and provider evidence:
  [`benchmarks/5.0/network-policy.md`](benchmarks/5.0/network-policy.md)
  (mocked providers are labelled as mocked there; diagram 06 shows the path).

## 5. File analysis and detonation path

Two upload paths exist today. Neither one accepts a local directory or local
process handle from an operator workstation, and there is no automatic
"scan this directory/process, then detonate it" command in `aegisctl`:

- **Aegis Total (Brain, static only, service/API).** Brain keeps
  `POST /api/v1/total/upload` (`accept_disclaimer=true`) and
  `GET /api/v1/total/reports/{sha256}` for the internal Aegis deep-static
  engine. The Aegis console no longer exposes a separate Total page. Brain
  identifies PE/ELF/Mach-O/OLE/OOXML/RTF/PDF/ZIP/TAR content, extracts hashes,
  strings and indicators, runs YARA and optional disassembly with capstone, and
  stores the report keyed by SHA-256. The uploaded binary is not executed and
  the report is `static-only`. Kraken authenticates as a service with the
  shared `KRAKEN_INGEST_KEY` in `X-Api-Key` (or an operator JWT); Brain never
  calls Kraken automatically.
- **Kraken analysis job (selectable engines).** An authenticated operator uses
  Kraken's **File Analysis** page, which calls
  `GET /api/v1/ops/analysis-capabilities` and submits a file with
  `POST /api/v1/ops/analysis-jobs` and the comma-separated `engines` form field
  (the same API is available to scripts). Kraken streams the sample into
  private object storage, creates an asynchronous job (`202` + job id) and runs
  the worker:
  - `kraken` (required base): local bounded static analysis (strings, IOC,
    ZIP manifest, candidate Sigma);
  - `aegis` (optional, only when `AEGIS_TOTAL_URL` and `AEGIS_TOTAL_KEY` are
    set): calls Brain `/api/v1/total/upload`, normalizes findings, parsers,
    YARA matches, disassembly metadata and deep IOCs; a failure of this engine
    is recorded in the report and does not discard the Kraken static result;
  - `detonation` (optional, only when `KRAKEN_DETONATION_ENABLED=true` with the
    `http` or `cape` provider): sends the sample to the isolated detonator or
    CAPEv2 and merges the normalized behavior, process-tree and IOC fields.
  The selected engines are stored in `AnalysisJob.report["requested_engines"]`
  (no schema migration). Reports show provenance `static-only`,
  `static+aegis-static`, `static+detonation:<provider>:<id>`,
  `static+aegis-static+detonation:<provider>:<id>` or `detonation:<provider>:<id>`.
  Without a configured detonator the report keeps the static result and states
  that detonation is disabled or not requested.

The Go endpoint agent does not expose a "submit this process/directory"
workflow. Endpoint process and file telemetry flows to Brain as events, and
the desktop/triage flow is separate from the file-analysis APIs. A
single-click local directory/process collection and an automatic static →
CAPEv2 handoff would be a new orchestration feature, not an existing one; see
[`KRAKEN_DETONATION.md`](KRAKEN_DETONATION.md).

## 6. Deployment boundary

Compose is the supported deployment for lab and pilot. The production overlay
adds strict secrets, log rotation and encrypted backups; the HA overlay adds
Brain replicas and a Redis replica for the drilled same-host topology. True
multi-host PostgreSQL/Redis failover is **not** proven by the repository
harness; it requires managed services and an external failover trigger (see
[`HA.md`](HA.md) and [`PRODUCTION_VALIDATION.md`](PRODUCTION_VALIDATION.md)).

Kubernetes is **optional and partial**: the Helm chart in `charts/aegis/`
(`values-ha.yaml` and `scripts/demo/helm-ha-kind.sh`) deploys Aegis Brain and
frontend Deployments, Services, PDBs, optional HPA and an optional Ingress.
Kraken is not in the chart; it stays on Compose because its database, Redis,
broker and sensor/RDP containers need host-level port publication and a
Docker socket. The 3-node kind failover demo is included but was not executed
on the constrained workstation that produced this update. See
[`KUBERNETES_HA.md`](KUBERNETES_HA.md).

The shared monitoring stack installed by `aegis-suite` is a single-node
prometheus/grafana/alertmanager stack; its bind address, public Grafana URL,
ports and retention are configurable with `aegisctl configure monitoring`.
Company-wide monitoring can scrape its Prometheus/federate or receive remote
write, and Kubernetes clusters use their own ServiceMonitor/PodMonitor. See
[`MONITORING.md`](MONITORING.md). The optional CAPEv2 bundle is separate from
all Aegis/Kraken packages; see [`KRAKEN_DETONATION.md`](KRAKEN_DETONATION.md).

## 7. What this reference does not claim

No "exactly-once" command delivery (the path is at-least-once; duplicates are
possible), no production detection rate without a labelled corpus checksum, no
"HA proven" beyond the drilled topology, no "network containment certified",
no deep packet inspection or TLS decryption, no forensic-grade capture, no
production certification of CAPEv2, and no automatic local directory/process
collection-to-detonation pipeline (see `docs/PLAN_5.0.md` §"What 5.0 will not
claim").
