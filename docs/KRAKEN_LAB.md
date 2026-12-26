# Kraken native multi-host lab (Wave 7)

The native lab lets an operator or red team build isolated virtual networks and
hosts with custom services, non-standard ports, banners, credentials policy and
scenario assertions. It is **off by default** and starts only from the Kraken
dashboard (**Native Multi-Host Lab** panel, admin only) or the admin API. See
`docs/adr/0001-kraken-lab-backend.md` for the backend decision.

The native lab is an **in-process simulation**, not a guest VM, container
sandbox or cyber-range. Its containment boundaries are listed below; it must
not be presented as a substitute for the VM-backed high-interaction profile.

## Topology schema v2

Closed schema; unknown keys fail validation. File or API payload:

```yaml
topology_version: 2
name: redteam-range
description: Red-team range with non-standard ports
networks:
  - name: range-net
    subnet: 192.168.77.0/24
hosts:
  - name: target-a
    network: range-net
    ip: 192.168.77.11
    os: windows-server-2022
    roles: [target]
    services:
      - name: ssh
        port: 2017
        banner: OpenSSH_for_Windows_8.6
        credentials_policy: deny
assertions:
  - host: target-a
    service: ssh
    min_events: 1
    actions: [ssh_client_banner]
```

Rules enforced by `app/services/lab_topology.py`:

- Subnets are RFC1918 IPv4 only (`10/8`, `172.16/12`, `192.168/16`), prefix
  /16–/29, no overlap between networks; host IP inside its network and not
  network/broadcast; unique host names and IPs.
- Services: `ssh`, `http`, `telnet`, `ftp`; port 1024–65535; unique service name
  and port per host; banner printable, max 256 chars; `credentials_policy`
  `accept_any` (default) or `deny`.
- Limits: 4 networks, 8 hosts, 4 services per host, 16 listeners total,
  16 assertions; assertions must reference an existing host/service.
- Assertions accept an optional `actions` list (max 8, unique) to require a
  specific captured action instead of any connection. Allowed values:
  `service_connect`, `tcp_probe`, `http_request`, `ssh_client_banner`,
  `login_attempt`, `telnet_command`, `ftp_command`. Without `actions`, the
  assertion counts every event for that host/service as before.
- Built-in templates in `services/kraken/lab_topologies/`:
  `enterprise-dmz`, `redteam-range` and `redteam-assault` (4 hosts, 2 networks,
  11 listeners, action-level checkpoints across DMZ and internal hosts).
- Template names are validated with `^[a-z0-9][a-z0-9-]{0,63}$` before
  `TEMPLATES_DIR` is joined; `../`, absolute paths and path separators are
  rejected (negative test in `test_lab_wave7.py`).

## Containment boundaries (audit 2026-12-26)

| Surface | Actual behavior | Not provided |
|---|---|---|
| Bind / network | One loopback alias per host (`127.77.0.x`, max 8 hosts) and one listener per service; start binds all listeners atomically or closes them all (`409`). Same port on different aliases is allowed. | No public interface bind, no virtual switch, no routing, no packet forwarding, no network namespace isolation. Any process on the same host can connect to the loopback aliases. |
| Egress | Runtime is pure asyncio string I/O; AST test forbids outbound/connect/process primitives and restricts imports to stdlib `asyncio/html/uuid/collections/datetime/typing` plus `loguru`/`app`. No DNS, HTTP client, socket client or subprocess is used by the runtime. | No guest-originated traffic exists to police; outbound policy for VM guests is **not verified** because no VM runtime exists. |
| Filesystem | Runtime has no file open/write calls (AST test also forbids `open`, `eval`, `exec`, `compile`); only `load_template` reads a validated YAML from `lab_topologies/`. | No guest filesystem, upload/download, persistence or snapshot; host filesystem is not exposed through lab protocol handlers. |
| Host processes | Handlers simulate banners, request lines, login attempts and command-not-found replies; no `subprocess`, `os`, `socket`, `Popen`, shell or command execution. | No guest OS processes and no host command execution. |
| Resources | Max 64 concurrent connections overall and 16 per listener, 16 listeners, 8 hosts, 4 networks, 10 commands per connection, 512-byte line, 8 KiB HTTP head, 3 s total HTTP head budget, 500 events, TTL 900 s watchdog. Per-connection SSH/telnet/FTP reads are bounded by 0.5–3 s timeouts and command caps. | **No CPU, RAM, storage quota or cgroup**, no process isolation; the runtime shares the Kraken API process/event loop and port space. TTL is fixed at 900 s (not an env setting). |
| Reset | `stop` closes listeners, cancels client tasks, clears active connection counts and keeps bounded evidence in memory for LabRun persistence/reconciliation. Restart on the same port is verified. | No guest snapshot/reset or filesystem rollback; abrupt process stop loses in-memory evidence (no ingest). |

Explicit declarations exposed by `/api/v1/lab/templates`, `/lab/start` and
`/lab/status` (also while running):
`outbound=false`, `routing=false`, `process_isolation=false`,
`guest_isolation=false`, `network_namespace_isolation=false`,
`filesystem_isolation=false`, `host_process_access=false`,
`shared_host_loopback=true`, `cpu_ram_storage_limits=false`, `lab_default=off`
and a `reset` description. `warning` states that the lab is in-process, has no
guest isolation and is not a substitute for a VM-backed high-interaction
sandbox. The dashboard displays `warning` from `/lab/status`.

## Runtime behavior

- Each host maps to unique loopback alias `127.77.0.x`; each service listens on
  its declared port on that alias. Virtual IPs/subnets are metadata.
- Start validates and binds all listeners atomically: if any bind fails, all
  previous listeners are closed and the error is returned (`409`).
- Only one native lab run is active at a time. `stop` takes the runtime lock,
  invalidates pending callbacks, closes listeners and cancels handlers before
  building an internal snapshot of events/run id; app shutdown calls the same
  cleanup. The running panel polls `/api/v1/lab/events` every 2 seconds.
- **Connection limits**: excess connections are closed immediately, counted in
  `resource_usage.connections_active/connections_rejected` and per listener
  `active_connections/rejected_connections`; rejected connections are not
  recorded as captured events and cannot satisfy assertions.
- **HTTP head limit**: the whole HTTP head has a 3 s deadline
  (`HTTP_HEAD_TIMEOUT`, exposed as `max_http_head_seconds`), not a reset per
  read. An incomplete head (empty connection, trickle/slowloris or bytes without
  `\r\n\r\n`) is recorded as `tcp_probe` with detail `empty HTTP connection` or
  `incomplete HTTP head`, receives no HTTP response, and cannot satisfy an
  `http_request` assertion. Complete request lines are recorded as
  `http_request`; host `name`/`ip`/`os` are HTML-escaped in the response body.
- **TTL / auto-stop**: `MAX_RUN_SECONDS = 900` starts a watchdog at `start`.
  At expiry the runtime stops itself with `last_run.status=expired`, closes
  listeners and cancels handlers; `/lab/status` exposes `max_run_seconds` and
  `deadline` in `resource_usage`. The normal `/lab/stop` or the next
  `/lab/start` reconciles the `LabRun` row to `expired`, persists captured
  sessions once to LAB-tagged events/outbox, and marks evidence
  `reconciled=true`. A stale `running` row from a previous process becomes
  `aborted`. Repeated `/lab/stop` calls do not duplicate ingestion.
- **Bounded per connection**: 10 commands (`MAX_COMMANDS`), 8 KiB HTTP head
  (`MAX_HTTP_HEAD`), 3 s HTTP head deadline, 512-byte line (`MAX_LINE`), short
  read timeouts; events deque max 500 (`MAX_EVENTS`).
- Custom topology save/load is not implemented: `/lab/start` rejects
  `save_topology=true` with 422 instead of silently ignoring it. Run evidence is
  persisted on stop as a `LabRun`; abrupt process stop loses in-memory evidence.
- Built-in template assertions require real captures: `redteam-range` has
  `min_events: 1` for both SSH checkpoints.
- Captured actions are bounded to 500 events per run: connection, HTTP request
  line/Host, SSH client banner, Telnet login username + commands (passwords are
  never stored), FTP login username. Each event carries a per-connection
  `session_id` (`lab-…`) and the real peer port; passwords are not included in
  events or evidence export.
- `teardown`/stop evaluates assertions (`min_events` over captured events per
  host/service, filtered by `actions` when present) and writes a `LabRun` row
  with `mode=native` and summary evidence; full evidence is available from
  `/api/v1/lab/evidence`.
- On admin stop, each captured connection is also persisted as a Kraken
  `AttackEvent` with `threat_tags=lab` (visible in Events with a LAB badge) and
  `context=lab`; when `AEGIS_INGEST_ENABLED=true` the transactional outbox
  queues the signed wire events (`raw.context=lab`, `run_id`, `scenario_id`),
  so Aegis stores them as shadow deception sessions, not production attacks.
  Persistence happens only for a real stop (not when the lab was already
  stopped) and is bounded by the 500-event cap.

## High-interaction / VM gate: BLOCKED

Native lab TTL, connection caps and loopback-only binds are **not** guest
isolation. `guest_isolation=false` means the high-interaction profile is not
supported without a proven isolated VM: the VM-backed high-interaction
profile stays `not available` (`runtime_implemented=false`) on this host.
Closing that gate requires a dedicated Linux/KVM host, a clean guest image
with license/media where applicable, and disposable negative proof of
host/LAN/Internet/filesystem/process isolation, egress deny, CPU/RAM/storage
limits and snapshot reset. See `docs/KRAKEN_VM_RUNTIME.md` for the
requirement, the implementable inventory and the negative acceptance matrix.
No container-based substitute is claimed to satisfy the guest boundary.

**Regressioni 2026-12-26 (`f99df51`)**: `test_kvm_ready_host_still_blocks_managed_vm_profiles_without_runtime`
simula un host Linux con `/dev/kvm`, RAM e disco sufficienti e verifica che
`GET /ops/analysis-capabilities` esponga comunque `managed_vm_profiles`
`not available` (`runtime_implemented=false`, motivo esplicito, nessun
fallback) e che `POST /ops/analysis-jobs` con engine `kraken,detonation`
rifiuti con 400 `not configured` senza cadere nel lab in-process. Il test
non esegue VM né prova isolamento: il gate resta **BLOCKED**.

## API (prefix `/api/v1`)

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/lab/templates` | user | List templates, limits (events, connections, TTL, commands, buffers, HTTP head bytes/seconds, `assertion_actions`) and isolation declarations (`outbound=false`, `guest_isolation=false`, `process_isolation=false`, `network_namespace_isolation=false`, `filesystem_isolation=false`, `shared_host_loopback=true`, `cpu_ram_storage_limits=false`, `reset`) |
| GET | `/lab/templates/{name}` | user | Template definition (validated name allowlist) |
| POST | `/lab/validate` | user | Validate a topology payload (no side effects) |
| GET | `/lab/status` | user | Running state, topology, listeners, usage, warning, isolation declarations |
| POST | `/lab/start` | admin | Start `{template}` or `{topology}`; 422 invalid, unsupported `save_topology=true` or 409 busy/bind |
| POST | `/lab/stop` | admin | Stop listeners, finalize the `LabRun`, persist captured sessions and return `ingested_sessions` |
| GET | `/lab/events?limit=` | user | Bounded captured attacker actions |
| GET | `/lab/evidence` | user | Export current/last run evidence JSON |
| GET | `/lab/history` | user | Recent native `LabRun` rows |

## Verification

- Unit/integration: `services/kraken/tests/unit/test_lab_wave7.py` (24 tests):
  schema negatives including bad/duplicate assertion actions, 3 templates,
  multi-host same-port start, action-filtered checkpoints with session/peer
  metadata, SSH/HTTP/Telnet/FTP banners, credential policy without password
  capture, bind-failure cleanup, API auth/admin/start/stop/history, LAB-tagged
  event persistence and `context=lab` outbox rows; TTL auto-stop closing
  listeners, global/per-listener connection caps and recovery, actual bound
  sockets only on `127.77.0.x` with `127.0.0.1:<same port>` refused, AST check
  with no outbound/process/file primitives and restricted imports, API
  reconciliation of stale/expired rows with one ingest and no duplicate on
  repeated stop; plus 2026-12-26 containment tests: template path-traversal
  names rejected, HTTP trickle/slowloris blocked by total head timeout with
  `tcp_probe` and no `http_request` assertion, host OS HTML escaped, stop
  cancels active handlers and restart reuses the port, `/lab/templates` and
  `/lab/status` declare no guest isolation and managed-VM warning; full
  `ISOLATION` equality and the strengthened warning are asserted on
  `/lab/start` and on `/lab/status` while running (all isolation/resource
  flags false, `shared_host_loopback=true`).
- Boundary/VM lockout: `test_analysis_engines.py` (11 test) include
  `test_kvm_ready_host_still_blocks_managed_vm_profiles_without_runtime`
  (host KVM-ready simulato: profili gestiti ancora `not available`, nessun
  fallback al native lab, upload detonation rifiutato 400) e il lockout con
  detonation esterna `http`/`cape`; `test_vm_preflight_k3b.py` (6 test) copre
  preflight Windows/Linux senza KVM/RAM insufficiente/KVM simulato/read-only.
  Inventario e acceptance negative per il futuro host sono in
  `docs/KRAKEN_VM_RUNTIME.md`; nessuna prova su VM/guest reale è stata
eseguita.
- Raw output in `docs/benchmarks/5.0/kraken-lab.md` (historical live UI/bench
  run).
- Live UI: Kraken dashboard panel (`#native-lab-panel`) driven through the
  Aegis → Kraken SSO path; see the benchmark evidence file.
