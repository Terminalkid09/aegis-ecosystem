<p align="center">
  <img src="docs/assets/brand/aegis-mark.svg" width="88" height="88" alt="Aegis mark" />
</p>

<h1 align="center">Aegis Ecosystem</h1>
<p align="center">
  <strong>Open-source SOC-in-a-box</strong><br/>
  Endpoint detection, multi-source SIEM, deterministic detection, SOAR and deception — in one local-first stack.
</p>

<p align="center">
  <a href="https://github.com/Terminalkid09/aegis-ecosystem/actions/workflows/ci.yml"><img src="https://github.com/Terminalkid09/aegis-ecosystem/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/python-3.15-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.15" />
  <img src="https://img.shields.io/badge/go-1.27-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27" />
  <img src="https://img.shields.io/badge/react-19-61dafb?style=flat-square&logo=react&logoColor=white" alt="React 19" />
  <img src="https://img.shields.io/badge/postgres-16-4169E1?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL 16" />
  <img src="https://img.shields.io/badge/docker-compose-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Compose" />
</p>

<p align="center">
  <a href="https://gitdiagram.com/terminalkid09/aegis-ecosystem?utm_source=readme&utm_medium=badge">
    <img src="https://gitdiagram.com/diagram-badge.svg" alt="AI-generated architecture overview (non-authoritative)" />
  </a>
</p>
<p align="center"><sub>GitDiagram overview generated from <code>main</code>; it is AI-generated and non-authoritative. Versioned diagrams in this repository are canonical.</sub></p>

<p align="center">
  <a href="#overview">Overview</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#platform-support">Platforms</a> •
  <a href="#security-identity--secrets">Security</a> •
  <a href="#documentation">Docs</a> •
  <a href="#verification">Verification</a>
</p>

---

## Overview

Aegis is a local-first XDR/SIEM platform for security labs, controlled pilots and small teams. A single stack combines endpoint telemetry, log ingestion, Sigma/correlation detection, incident triage, response playbooks, static analysis and a deception service.

The design goal is **honest operation**: deterministic detections, explicit degradation when a kernel source is unavailable, no silent fallback to a fake success, and no secret with a public default.

> **Scope.** 4.3.0 is the last published controlled-pilot release, not production GA; 5.0.0 is in development on the 5.0 plan (`docs/PLAN_5.0.md`). Detection is deterministic (rules, Sigma, correlation and heuristics; no ML). Single-node Compose is the supported deployment; the HA overlay is documented separately and is proven only for the drilled same-host topology (`docs/HA.md`).

## Capabilities

| Area | What is included |
|---|---|
| **Endpoint** | One unified Go agent with explicit `full`, `sensor` and `endpoint` modes; process lineage, persistence, masquerading and security-control tampering detection; signed update metadata is verified, while remote package apply is fail-closed and not implemented. The mode selects capabilities, not a second agent. |
| **Kernel telemetry** | eBPF on Linux (`sched_process_exec`, `do_exit`, TCP state) and ETW kernel providers on Windows; no kernel driver and no Windows driver signing. |
| **SIEM** | Syslog, Windows Event Log, Zeek, Suricata, nginx/Squid, pfSense/iptables; normalised events and source-health visibility. |
| **Detection** | Static rules, custom AND/OR rules, Sigma with fail-loud exclusions, threshold/sequence correlation and MITRE ATT&CK mapping. |
| **SOC Workbench** | Correlation rules and matches with bounded dry-run/run, scheduled hunts with manual/run-due execution, detection proposals with governed lifecycle/backtest transitions (no `CustomRule` auto-activation) and log-source ingest health, SLOs and explicit history in Log Sources. |
| **SOAR** | Playbook triggers, 12 action types, bounded command queue with ack, visibility timeout and DLQ. |
| **Analysis** | Kraken File Analysis with three selectable engines: Kraken static (always on), Aegis deep static (Brain parsers, YARA and disassembly, static only) and CAPEv2/HTTP sandbox detonation when configured. |
| **Deception** | Optional Kraken profile: deception sensors, campaigns, Lab, read-only Aegis view and delegated SSO. The base profile keeps sensors internal; the honeypot overlay is an explicit lab-only exposure. |

YARA is optional and fail-soft: the engine is present only when the platform has
a `yara-python` wheel, and the API reports the missing engine instead of silently
skipping it. Its value depends on the SOC's rules, not on the dependency alone.
Signed feeds are opt-in and fail-closed: rules are imported only from a bundled
Ed25519-signed manifest with a configured public key, and feed-managed rules
cannot overwrite local rules. The Aegis deep-static engine (Brain `/api/v1/total`,
used by Kraken) exposes match provenance, severity and a confidence signal
instead of a flat boolean. See [YARA feeds](docs/YARA_FEEDS.md).

## Quick Start

Requirements: **Docker Desktop running** and **Python 3.15+**. Endpoint agents are installed separately from the dashboard.

The agent MSI and agent deb install only the endpoint. A customer server install
uses `aegis`, `kraken`, or `aegis-suite` on Linux/Windows: the Windows matrix is
`aegis-server`, `kraken-server` and `aegis-suite`, all self-contained and using
Docker Desktop; see [Packaging](docs/PACKAGING.md). The server packages expose
`aegisctl` for `start`, `stop`, `status`, `logs`, `doctor`, `configure` and `update`;
the Windows MSIs put `aegisctl` on the machine `PATH`. Try `aegisctl --help` after install.
The full reference is [the `aegisctl` CLI](docs/AEGISCTL_CLI.md). The `setup.py` path below
remains the developer/source-tree workflow.

```bash
git clone https://github.com/Terminalkid09/aegis-ecosystem.git
cd aegis-ecosystem
python scripts/setup.py
```

`setup.py` generates a `.env` with random secrets, starts the stack, waits for readiness, initializes the CA/manifest key (PKI), bootstraps the first admin and runs the API smoke test. The admin password is printed **once** and is not written back to `.env`.

Update without touching the database volume:

```bash
python scripts/setup.py update
```

### Live demo: the release tour

Tagged releases ship a self-playing walkthrough of the console (**Release Tour**
in the sidebar). It is not a screen recording and it has no mock data: on the
tag, `scripts/demo.py` drives the real stack with the same SIEM corpus the tests
use, records what the API actually answered, and the brain image serves that
JSON at `/api/v1/demo/tour`. A working-tree build has no tour by design, so the
page appears only when a release produced one — and a new tag produces a new
tour with that release's numbers.

```bash
# HEAD must be the release tag; needs a running stack and AEGIS_API_KEY
python scripts/demo.py --tag v5.0.0 --dry-run   # plan only
python scripts/demo.py --tag v5.0.0             # measure and write the tour
```

| Profile | Command | Notes |
|---|---|---|
| **Lab** | `docker compose up -d --build` | Internal TLS, localhost ports, local login. |
| **Pilot** | `docker compose -f docker-compose.yml -f docker-compose.prod.yml -f docker-compose.mtls.yml up -d --build` | mTLS, real secrets and `BACKUP_PASSPHRASE`. |
| **Observability** | `docker compose -f docker-compose.yml -f docker-compose.observability.yml --profile observability up -d --build` | Lab-only Prometheus and Grafana; the packaged `aegis-suite` installs the shared `monitoring` component (Prometheus/Grafana/Alertmanager) configurable with `aegisctl configure monitoring`; see [docs/MONITORING.md](docs/MONITORING.md). |
| **Kraken** | `docker compose --profile kraken up -d --build` | Deception stack with sensors internal by default. For an isolated honeypot lab, add `-f docker-compose.kraken-honeypot.yml` and set `KRAKEN_HONEYPOT_BIND_IP=0.0.0.0`; the signed Brain ingest path remains opt-in with `KRAKEN_INGEST_ENABLED=true`. |

### Live walkthrough (GIF)

![Aegis 5.0 live walkthrough](docs/assets/demo/aegis-5.0-demo.gif)

Live capture on the running `aegis-w3` stack: dashboard, SentinelX, ATT&CK
Coverage, Firewall, DNS, Log Search filters, Packet Capture/Syslog/Log Sources
filters, Kraken wrapper and Kraken SSO dashboard/events/analysis, back to
dashboard. The retired native lab is not shown. Real login, real backend, no
synthetic numbers. GitHub does not play WebM inline; the WebM source is
`docs/assets/demo/aegis-5.0-demo.webm`.

| Light theme | Mobile 390x844 | Kraken events |
|---|---|---|
| <img src="docs/assets/demo/20-light-dashboard.png" alt="Light theme dashboard" width="360"> | <img src="docs/assets/demo/21-mobile-dashboard.png" alt="Mobile dashboard" width="170"> | <img src="docs/assets/demo/19b-kraken-events.png" alt="Kraken events with filters and totals" width="360"> |

More screenshots and recapture commands: [docs/assets/demo/README.md](docs/assets/demo/README.md).

### Public domain and TLS

Caddy reads `AEGIS_DOMAIN` and `ACME_EMAIL` from `.env`. The default
`AEGIS_DOMAIN=aegis.local` uses Caddy's internal CA and is lab-only. For a real
deployment set the public FQDN (DNS A/AAAA to the host, ports 80/443 reachable),
a real ACME email, and keep `ALLOWED_ORIGINS`/`PUBLIC_BASE_URL` on the same host:
Caddy obtains and renews a Let's Encrypt certificate automatically. No domain or
certificate is hardcoded in the repository.

The default dashboard is `http://localhost:3000`; set `AEGIS_UI_PORT` to change it, and the server package falls back to the first free port in `3000-3099` if it is occupied. The Brain API is `http://localhost:8000`. Never expose the lab stack directly to the Internet.

Caddy is the production TLS/reverse-proxy edge when it runs with a real FQDN,
ACME and the mTLS overlay; it is not a complete HA or monitoring solution. The
`aegis-suite` package adds one shared single-node monitoring stack (see
[docs/MONITORING.md](docs/MONITORING.md)); it is not an HA observability
platform. Run at least two replicas behind an external load balancer for
availability, and monitor certificate renewal and upstream health separately.

## Platform Support

| Platform | Kernel telemetry | Status |
|---|---|---|
| **Windows 11 22H2+** | ETW `Kernel-Process` 1/2 and `Kernel-Network` TcpIp event 12 | **Live validated elevated** on this host: 95 events (45 created, 47 exited, 3 connections). The helper has a `requireAdministrator` manifest and a runtime admin check; non-admin execution exits 2 without starting. |
| **Windows Server 2022/2025** | Same ETW consumer | Code-compatible; live Server validation remains a lab task. |
| **Linux** | eBPF CO-RE probes with ring buffer | **WSL2 Ubuntu and Kali validated**. Bare-metal Ubuntu/Debian/RHEL validation remains pending. Requires kernel >= 5.8, BTF and `CAP_BPF`/`CAP_PERFMON`. |
| **macOS** | None in the unified 4.3 agent; legacy Guard polling is not in the bundle | **Not supported for endpoint telemetry.** No EndpointSecurity entitlement or System Extension. Darwin builds/tests are in CI; no live Mac hardware is available. |

The kernel source is not a driver. Linux eBPF and Windows ETW are user-mode-orchestrated kernel telemetry; a Windows kernel driver would add signing, WHQL and crash-support costs. See [Kernel and driver feasibility](docs/KERNEL_AND_DRIVERS.md) and [OS compatibility](docs/OS_COMPATIBILITY.md).

## Security: Identity & Secrets

- **Login:** HttpOnly cookie session, CSRF origin check, per-account throttling, remember-me with opaque rotated tokens.
- **Users & Roles:** admin-only UI and API; server-side last-admin guard (409); local break-glass admin is preserved.
- **OIDC / SSO:** Authorization Code + PKCE, signed state/nonce, JWKS verification, group-to-role mapping, auto-provisioning and email verification. The SPA probes `/auth/me` on load, so an HttpOnly session created by the IdP callback is visible immediately.
- **Secrets:** `NAME_FILE`, `AEGIS_SECRETS_DIR`, or HashiCorp Vault KV v2; files win over plain env values and Vault only fills missing values. Missing, empty or unreadable secrets fail closed.
- **No public defaults:** production startup rejects short secrets and known placeholder markers. Compose requires the core secrets instead of defaulting to a known password.

Details: [Secrets](docs/SECRETS.md) · [OIDC](docs/OIDC.md) · [Threat model](docs/THREAT_MODEL.md) · [Operations](docs/OPERATIONS.md).

## Verification

Every number below has an evidence file; the 4.3 release gate is kept as
history in [Release gate 4.3](docs/RELEASE_GATE_4.3.md). The 5.0 evidence index
is [`docs/benchmarks/5.0/index.md`](docs/benchmarks/5.0/index.md).

| Check | Result | Evidence |
|---|---|---|
| Baseline sizes, bundle and rows not measured | measured on the lab stack; open rows named | [`benchmarks/5.0/baseline.md`](docs/benchmarks/5.0/baseline.md) |
| Shared state and Redis replica drill | same `event_id` stored once; replica loss lost no accepted event | [`benchmarks/5.0/shared-state.md`](docs/benchmarks/5.0/shared-state.md) |
| Sensor inventory and ETW burst | per-file costs; elevated ETW burst 50/50 created and exited | [`benchmarks/5.0/sensor-inventory.md`](docs/benchmarks/5.0/sensor-inventory.md), [`benchmarks/5.0/s2-windows-etw-burst.md`](docs/benchmarks/5.0/s2-windows-etw-burst.md) |
| Flow capture design and limits | frozen `NETWORK_FLOW` fields, caps and sampling; producer/device live runs named open | [`benchmarks/5.0/flow-capture.md`](docs/benchmarks/5.0/flow-capture.md) |
| Router profile | cross-build matrix; hardware runs named open | [`benchmarks/5.0/router.md`](docs/benchmarks/5.0/router.md) |
| Agent idle CPU | before/after measured on the lab Windows host | [`benchmarks/5.0/agent-idle-cpu.md`](docs/benchmarks/5.0/agent-idle-cpu.md) |
| UI audit, tokens, bundle and first paint | raw-hex gate 0; contrast 38 pairs WCAG AA; largest gzip chunk 114.33 kB; FCP 344 ms -> 76 ms (local lab) | [`benchmarks/5.0/ui-audit.md`](docs/benchmarks/5.0/ui-audit.md) |
| Persistence contracts (static) | `scripts/persistence_check.py` PASS; live reboot remains a gate | `scripts/persistence_check.py` |
| Network policy | rule lifecycle API and Firewall & DNS console page; provider evidence (live Linux/Windows device apply, pfSense/AWS mocked) | [`benchmarks/5.0/network-policy.md`](docs/benchmarks/5.0/network-policy.md) |
| Kraken UI and deception | separate managed VM profiles, events/analysis filters and totals, SSO cockpit and doc handoff; Kraken GA not claimed | [`KRAKEN_5.0_ACTION_PLAN.md`](docs/KRAKEN_5.0_ACTION_PLAN.md), [`KRAKEN_UI_VERIFICATION_FE.md`](docs/KRAKEN_UI_VERIFICATION_FE.md) |
| UEBA | Redis-backed baseline, exporter/evaluator, LANL diagnostic and synthetic live probe; no production rate claim | [`benchmarks/5.0/ueba.md`](docs/benchmarks/5.0/ueba.md) |

Not verified locally: hosted CI/tag workflow, bare-metal Linux, Windows Server
live, macOS live, multi-host PostgreSQL/Redis failover, live pfSense/AWS policy
endpoints, and a packet-level Windows policy drop from a second physical host.
These are release gates or operator inputs, not claims. See
[Production validation](docs/PRODUCTION_VALIDATION.md) and
[Release policy](docs/RELEASE_POLICY.md).

## Documentation

| Document | Purpose |
|---|---|
| [Docs map](docs/DOCS_MAP.md) | Every document, audience, question, verification date and D2 single-source decisions. |
| [Architecture](docs/ARCHITECTURE.md) | Current component map, trust boundaries and diagram captions (promoted from the dated review). |
| [Brain README](aegis-brain/README.md) | Brain responsibilities, trust boundaries, layout, API groups and test entrypoint. |
| [Console README](frontend/README.md) | React console pages, API/session model, development, E2E and Kraken UI access. |
| [Kraken README](services/kraken/README.md) | Kraken layout, sensors, exposure model, sandbox, access and screenshots. |
| [AI Chat](docs/AI.md) | Local/cloud providers, read-only context, citations, RBAC and cloud opt-in. |
| [5.0 plan](docs/PLAN_5.0.md) | 5.0 scope, waves, gates and the not-allowed claims list. |
| [Event schema v2](docs/EVENT_SCHEMA_V2.md) | Frozen event contract and additive fields. |
| [HA](docs/HA.md) | Shared vs per-process state, proven topology and failure drill boundary. |
| [5.0 evidence index](docs/benchmarks/5.0/index.md) | Measured evidence files behind every 5.0 number. |
| [OS compatibility](docs/OS_COMPATIBILITY.md) | Supported versions, sensors, fallbacks and live evidence. |
| [Kernel and driver feasibility](docs/KERNEL_AND_DRIVERS.md) | Why eBPF/ETW are not universal, and the real cost of a signed driver. |
| [Secrets](docs/SECRETS.md) | File, Docker/Kubernetes and Vault configuration. |
| [OIDC](docs/OIDC.md) | SSO configuration, role mapping and break-glass. |
| [Operations](docs/OPERATIONS.md) | Install, upgrade, backup/restore and PKI. |
| [Packaging](docs/PACKAGING.md) | Endpoint vs server packages, contents and customer install. |
| [Release policy](docs/RELEASE_POLICY.md) | Supported lines, artifact retention, update and downgrade rules. |
| [`aegisctl` CLI](docs/AEGISCTL_CLI.md) | Server commands, privileges, updates, port/URL configuration and exit codes. |
| [Pilot runbook](docs/PILOT_RUNBOOK.md) | Pilot deployment and acceptance. |
| [Release gate](docs/RELEASE_GATE_4.3.md) | What is green, what remains, and allowed claims. |
| [Production validation](docs/PRODUCTION_VALIDATION.md) | Internal test harnesses (soak, DR, HA, AP-126/127), with external inputs and limits. |
| [Persistence](docs/PERSISTENCE.md) | What restarts after a reboot, what does not, and the Docker daemon prerequisite. |
| [Threat model](docs/THREAT_MODEL.md) | Assets, trust boundaries and mitigations. |
| [Benchmarks](docs/BENCHMARK.md) | Load methodology and measured numbers. |
| [Demo](docs/DEMO.md) | Isolated test tenant and the tag-only release tour. |
| [YARA feeds](docs/YARA_FEEDS.md) | Signed rule bundles, key rotation and fail-closed import. |

## Development

```bash
# Brain tests (disposable database and Redis required)
# conftest derives AEGIS_TEST_REDIS_URL (DB 15, same auth) from REDIS_URL so
# queue tests never flush the application's DB 0.
cd aegis-brain
python -m pytest tests/ -q

# Frontend
cd frontend && npm ci && npm run build && npm run lint

# Playwright (live stack, admin credentials from env)
E2E_NO_SERVER=1 E2E_BASE_URL=http://localhost:3000 \
E2E_EMAIL=... E2E_PASSWORD=... npx playwright test

# Go agent
cd aegis-agent && go test -count=1 ./...
```

The repository is a monorepo: `aegis-brain` (FastAPI), `aegis-agent` (Go), `aegis-ebpf` (eBPF/ETW), `frontend` (React), `services/kraken` (deception) and the deployment/packaging charts (`charts/aegis/`, `packaging/`). 5.0 removed the legacy `aegis-guard`, `aegis-link` and `NodeTrace` components. CI runs lint, secret scan, tests, Trivy, SBOM and the Compose E2E gate; the release is cut only after the hosted tag workflow is green.

## License

Aegis Ecosystem is licensed under **AGPL-3.0-only** (the root is not Apache). See [LICENSE](LICENSE) and [NOTICE](NOTICE). **Kraken** is a separately licensed **MIT** component: see [services/kraken/LICENSE](services/kraken/LICENSE) and its [README](services/kraken/README.md#license). The MIT component is distributed inside the AGPL bundle and keeps its own notice; it does not relicense the rest of the repository. The name and logo are governed by [TRADEMARK.md](TRADEMARK.md). Security reports: [SECURITY.md](SECURITY.md).

<p align="center"><strong>Authorized use only.</strong> Aegis is a defensive platform for systems you own or have explicit written permission to monitor.</p>
