# Kraken native multi-host lab (Wave 7)

The native lab lets an operator or red team build isolated virtual networks and
hosts with custom services, non-standard ports, banners, credentials policy and
scenario assertions. It is **off by default** and starts only from the Kraken
dashboard (**Native Multi-Host Lab** panel, admin only) or the admin API. See
`docs/adr/0001-kraken-lab-backend.md` for the backend decision.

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

## Runtime and isolation

- Each host maps to a unique loopback alias `127.77.0.x`; each service listens
  on its declared port on that alias. Same port can be used by different hosts
  (for example SSH 2017 on two hosts) because aliases differ.
- Virtual IPs/subnets are metadata. The runtime never creates routes, never
  forwards packets, never opens outbound connections and binds loopback only.
- Start validates and binds all listeners atomically: if any bind fails, all
  previous listeners are closed and the error is returned (`409`).
- Only one native lab run is active at a time. `stop` takes the runtime lock,
  invalidates pending callbacks, closes listeners and cancels handlers before
  building an internal snapshot of events/run id; app shutdown calls the same
  cleanup. The running panel polls `/api/v1/lab/events` every 2 seconds (no
  manual refresh control).
- **Connection limits (2026-12-26)**: at most 64 concurrent connections across
  the run (`MAX_CONCURRENT_CONNECTIONS`) and 16 per listener
  (`MAX_CONNECTIONS_PER_LISTENER`). Excess connections are closed immediately,
  counted in `resource_usage.connections_active/connections_rejected` and per
  listener `active_connections/rejected_connections`; rejected connections are
  not recorded as captured events and cannot satisfy assertions.
- **TTL / auto-stop**: `MAX_RUN_SECONDS = 900` starts a watchdog at `start`.
  At expiry the runtime stops itself with `last_run.status=expired`, closes
  listeners and cancels handlers; `/lab/status` exposes `max_run_seconds` and
  `deadline` in `resource_usage`. The normal `/lab/stop` or the next
  `/lab/start` reconciles the `LabRun` row to `expired`, persists captured
  sessions once to LAB-tagged events/outbox, and marks evidence
  `reconciled=true`. A stale `running` row from a previous process becomes
  `aborted`. Repeated `/lab/stop` calls do not duplicate ingestion.
- **Bounded per connection**: 10 commands (`MAX_COMMANDS`), 8 KiB HTTP head
  (`MAX_HTTP_HEAD`), 512-byte line (`MAX_LINE`), short read timeouts
  (0.5–3 s); events deque max 500 (`MAX_EVENTS`).
- **Not isolated at OS level**: the native lab is an in-process simulation
  sharing the API process; it has no CPU/RAM/storage quota, no per-host
  container/VM and no routing/egress (by construction). `/lab/templates`
  declares `process_isolation=false` and `cpu_ram_storage_limits=false`. Real
  isolation requires the VM/high-interaction runtime, which is not available
  (see `docs/KRAKEN_VM_RUNTIME.md`).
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
  stopped) and is bounded by the 500-event run cap. If the process stops
  abruptly, the in-memory evidence is lost and no ingest occurs.

## API (prefix `/api/v1`)

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/lab/templates` | user | List templates, limits (events, connections, TTL, commands, buffers, `assertion_actions`) and isolation declarations (`outbound=false`, `process_isolation=false`, `cpu_ram_storage_limits=false`) |
| GET | `/lab/templates/{name}` | user | Template definition |
| POST | `/lab/validate` | user | Validate a topology payload (no side effects) |
| GET | `/lab/status` | user | Running state, topology, listeners, usage, warning |
| POST | `/lab/start` | admin | Start `{template}` or `{topology}`; 422 invalid, unsupported `save_topology=true` or 409 busy/bind |
| POST | `/lab/stop` | admin | Stop listeners, finalize the `LabRun`, persist captured sessions and return `ingested_sessions` |
| GET | `/lab/events?limit=` | user | Bounded captured attacker actions |
| GET | `/lab/evidence` | user | Export current/last run evidence JSON |
| GET | `/lab/history` | user | Recent native `LabRun` rows |

## Verification

- Unit/integration: `services/kraken/tests/unit/test_lab_wave7.py` (18 tests:
  schema negatives including bad/duplicate assertion actions, 3 templates,
  multi-host same-port start, action-filtered checkpoints with session/peer
  metadata, SSH/HTTP/Telnet/FTP banners, credential policy without password
  capture, bind-failure cleanup, API auth/admin/start/stop/history, LAB-tagged
  event persistence and `context=lab` outbox rows; plus 2026-12-26: TTL
  auto-stop closing listeners, global connection cap followed by recovery,
  per-listener connection cap, actual bound sockets only on `127.77.0.x` with
  `127.0.0.1:<same port>` refused and AST check that the runtime imports/uses
  no outbound or connection primitives, API reconciliation of a stale running
  row to `aborted` and of a TTL-expired run to `expired` with exactly one
  ingested session, no duplicate on repeated `/lab/stop`). Raw output in
  `docs/benchmarks/5.0/kraken-lab.md`.
- Live UI: Kraken dashboard panel (`#native-lab-panel`) driven through the
  Aegis → Kraken SSO path; see the benchmark evidence file.
