<p align="center">
  <img src="../../docs/assets/brand/kraken-mark.svg" width="88" height="88" alt="Kraken mark" />
</p>

# Kraken — deception and file analysis

Kraken is the optional deception and file-analysis service in the Aegis
ecosystem. It is built for controlled environments and pilots, not for
exposing a default stack directly to the Internet. It has its own database,
Redis, users, session cookie scope and SSO assertion; the Brain receives only
signed events and a read-only view. Kraken 5.0 has two areas, Deception/Honeypot
and File Analysis; Lab/cyber-range is not a third product, not a navigation
area and not a GA claim (the native Lab backend was retired on 2026-12-30, see
[`docs/KRAKEN_LAB.md`](../../docs/KRAKEN_LAB.md)).

## Repository layout

| Path | Contents |
|---|---|
| `app/` | FastAPI application, API endpoints, Jinja templates and local static assets |
| `honeypot/` | Sensor runner, protocol listeners and the fallback shell |
| `socket_proxy/` | Allowlisted Docker API proxy; the only Kraken component with Docker socket access |
| `broker/` | Internal sandbox broker; talks to the Docker API proxy over the internal proxy network |
| `rdp/` | xrdp + XFCE decoy endpoint image and scripts |
| `activation/` | Optional activation controller for sensors/RDP/broker (legacy mode label `lab`) |
| `profiles/`, `scenarios/` | Closed YAML sensor profiles and scenario assertions |
| `alembic/`, `scripts/` | Schema migrations, admin/replay/seed helpers and backup scripts |
| `tests/` | Unit and integration suites (run separately) |
| `monitoring/`, `nginx/` | Optional observability and reverse-proxy assets |

## Documentation and screenshots

- [Architecture and trust boundaries](../../docs/ARCHITECTURE.md)
- [Diagram 01 — Aegis + Kraken flow](../../docs/diagrams/01-aegis-kraken.svg),
  [diagram 02 — standalone analysis](../../docs/diagrams/02-kraken-standalone.svg),
  [diagram 03 — signed outbox](../../docs/diagrams/03-kraken-to-aegis.svg),
  [diagram 05 — deployment/monitoring](../../docs/diagrams/05-deployment-monitoring.svg)
- [Demo screenshot index](../../docs/assets/demo/README.md), the
  [detonation guide](../../docs/KRAKEN_DETONATION.md) and the
  [native QEMU/KVM runtime guide](../../docs/KRAKEN_VM_RUNTIME.md)
- [Aegis server bundle README](../../packaging/server/kraken/README.md)

Captured from the live `aegis-w3` stack on 2026-12-21 (lab fixture data,
older login template than this working tree):

![Kraken dashboard](../../docs/assets/demo/14-kraken-dashboard.png)

![Kraken attack events](../../docs/assets/demo/15-kraken-events.png)

## What runs

| Component | Role |
|---|---|
| `aegis-kraken` | FastAPI application, own PostgreSQL/Redis, event/alert/incident API, reports, SSO. No Docker socket. |
| `aegis-kraken-socket-proxy` | Allowlisted Docker API proxy (fixed policy in `socket_proxy/server.py`). The only Kraken container that mounts the Docker socket. Internal proxy network only, non-root, read-only rootfs, `cap_drop: ALL`. |
| `aegis-kraken-control` | Activation controller. No Docker socket; calls the proxy through `DOCKER_HOST`. |
| `aegis-kraken-broker` | Creates ephemeral sandboxes with a fixed policy and talks to the Docker daemon only through the socket proxy. Internal-only, non-root, capability-dropped. |
| `aegis-kraken-sensors` | Six deception listeners. No Docker socket; asks the app/broker for a sandbox over the internal HTTP API. |
| `aegis-kraken-rdp` | xrdp + XFCE endpoint in a container (not a VM) with disposable weak decoy accounts. No host filesystem or Kraken secrets; internal honeypot network only. |
| `aegis-kraken-db` / `aegis-kraken-redis` | Private state; never published to the host. |

## Sensors and real engines

Every listener is internal-only on the `kraken_honeypot` network (`internal:
 true`), with no gateway, egress or host port bindings. The selected profile
(`profiles/*.yaml`) is the only source of services, ports and protocol
settings (K2). The default profile is `web-api` (SSH 2222, HTTP 8080); the
legacy `SENSOR_PROTOCOLS` environment variable is no longer read by
`honeypot/runner.py`. SMB and RDP use unprivileged container ports
(`4445`/`33890`) inside that network, so no privileged sensor process is
needed; there is no host mapping from 445/3389 in the base or overlay compose.

| Protocol | Engine | Behavior |
|---|---|---|
| SSH | `asyncssh` | OpenSSH-compatible banner, accepts credentials, interactive shell backed by the sandbox; deterministic realistic fallback if the broker is down. |
| HTTP | asyncio | Virtual hosts, portal/OWA/RDWeb pages, Apache-style 403/404, recon paths, method/path/header/body capture. |
| FTP | `pyftpdlib` | Real login, PASV, LIST/RETR/STOR/DELE/MKD, decoy filesystem, upload SHA-256. |
| Telnet | asyncio + sandbox | Ubuntu-style login and interactive shell; same fallback shell as SSH. |
| SMB | `impacket` | SMB2 share, authentication, list/read/write and NetNTLMv2 capture. Relay/signing attacks are not implemented by design. `KRAKEN_SMB_ENGINE=raw` keeps the old negotiation-only probe. |
| RDP | `xrdp` + XFCE | RDP session in a container (not a VM) with `administrator`, `admin` and `kraken` decoy accounts. `rdp/log_shipper.py` (started by `rdp/entrypoint.sh`) parses real `xrdp-sesman` `AUTHFAIL` and access-granted session logs and posts bounded metadata (never passwords) to Kraken's internal ingest endpoint. Live evidence 2026-12-30: `scripts/k3_rdp_live_probe.py` rerun **PASS exit 0** with rebuilt xrdp, disposable `xfreerdp3` client container, isolated API/DB and 5 event rows read back; real login proven, passwords absent, shared stack unchanged, cleanup clean (`images_removed=true`). The XFCE desktop is a disposable container on the internal honeypot network, not a guest VM, and has not been visually reviewed. The image ships without `sudo` or `netcat-openbsd` and runs with `cap_drop: ALL` plus a minimal `cap_add` allowlist. |

The SMB and RDP statements are deliberately narrower than “full enterprise
protocol implementation”: there is no SMB relay and no RDP credential relay.
Live xrdp telemetry was rerun on 2026-12-30 with `scripts/k3_rdp_live_probe.py`
(PASS, exit 0); desktop visual review remains open. High-interaction VM
isolation is implemented separately for the Deception profile (opt-in
QEMU/KVM runtime, live-proven on WSL/KVM) and is not provided by the RDP
container (see `docs/KRAKEN_VM_RUNTIME.md` and `docs/KRAKEN_CLAIM_MATRIX.md`).

Deception support levels are deliberately distinct:

- **Protocol emulators:** SSH/HTTP/FTP/Telnet/SMB handlers in the sensors;
  banners, credentials and decoy files are simulated, not a full host.
- **Containers:** the RDP/XFCE desktop and ephemeral sandbox containers on
  internal networks; container isolation is not VM isolation.
- **VM/high-interaction guest profile (Deception):** opt-in QEMU/KVM runtime
  implemented on 2026-12-30 (`app/services/deception_vm.py`, API
  `/api/v1/ops/deception/vm*`, provisioning
  `scripts/provision_deception_vm.py`). Available only when
  `DECEPTION_VM_ENABLED=true`, base qcow2/seed are configured and the host is
  Linux/KVM-ready; proven live on WSL Ubuntu/KVM (27/27 checks PASS) with
  disposable overlay, `restrict=on`, hostfwd loopback-only, serial one-way and
  clean reset/stop/TTL. Overhead benchmark on WSL2/KVM (22/22 checks PASS,
  1 vCPU/1024 MiB): start API ~0.14–0.21 s, boot to SSH banner ~8.5–9.0 s,
  idle RSS ~384–399 MiB, idle CPU ~0.5–0.75% of one core, reset API
  ~0.25–0.27 s, stop API ~0.07–0.09 s, TTL 10 s stopped in 10.165 s; see
  `docs/benchmarks/5.0/kraken-deception-vm.md`. Analysis `dynamic_analysis`
  remains not implemented/unavailable; no fallback to containers or the
  removed Lab.

The former native Lab (`/api/v1/lab/*`, `lab_*` services, topology templates
and in-process loopback simulation) was removed on 2026-12-30 as a product
decision: Kraken presents only Deception and Analysis, and K4b multi-host
cyber-range is out of GA scope. Only historical `LabRun` rows and
`GET /api/v1/ops/lab-runs` (`data:read`) remain for compatibility. The native
Lab UI was cleaned up in this lane (`dashboard.html`, `operations.html`,
`operations.js`, `activation.js`, `analysis.js`, deleted `static/js/lab.js`;
`test_ui_k5.py::test_retired_lab_ui_is_cleaned_up`). The frontend lane retired
`frontend/e2e/live-kraken-lab.spec.ts` on 2027-01-01 and rewrote
`frontend/scripts/capture-demo-walkthrough.mjs` without any Lab reference; see
`docs/KRAKEN_LAB.md` and `docs/KRAKEN_FRONTEND_HANDOFF.md`. Shared runtime
primitives (`vm_preflight.py`, `deception_vm.py`, `sandbox_policy.py`,
`docker_manager.py`, `activation.py`, `scenario.py` and the socket proxy)
remain internal infrastructure, not a Lab product.

## Exposure model

Both the base `docker-compose.yml` and `services/kraken/docker-compose.yml`
place `aegis-kraken-sensors`, `aegis-kraken-rdp` (root compose) and
`kraken_sensors` (standalone) only on an `internal: true` honeypot network.
They have no gateway, no egress and no published ports. Docker does not
activate port bindings on internal networks (verified with a disposable
nginx probe: no default route, gateway `invalid IP`, connection failed), and
attaching these containers to a non-internal network would give them egress.
`docker-compose.kraken-honeypot.yml` is kept as a valid no-op overlay and
intentionally publishes no ports. A normal pilot must not inherit exposed
ports.

Controlled lab exposure requires an operator-managed TCP forwarder / proxy on
an isolated disposable lab host, outside the sensor and RDP containers. Do not
re-add published ports to these containers and do not attach them to a
network with a gateway. The standalone dev compose publishes only the UI/TLS
reverse proxy on loopback (`KRAKEN_UI_PUBLISH_IP=127.0.0.1`; host ports
`KRAKEN_UI_HTTP_PORT`/`KRAKEN_UI_HTTPS_PORT`); keep host firewall and egress
filtering in front. Compose passes `SENSOR_PROFILE:
${KRAKEN_SENSOR_PROFILE:-web-api}` to `aegis-kraken-sensors`; only the
services in the selected profile listen. Use `office-appliance` for
FTP/Telnet or `smb-ad` for SMB/RDP. Legacy `SENSOR_PROTOCOLS` is ignored and
no longer passed by compose. See the 2026-12-29 note in
`docs/KRAKEN_SENSOR_TELEMETRY.md` for the disposable network evidence.

## Accessing the UI from Aegis and standalone

The Aegis console is the read-only correlation view; Kraken keeps its own
login and operational UI. Use the origin listed in `ALLOWED_ORIGINS` (the
development stack uses `http://localhost:13000`; `127.0.0.1` is accepted for
loopback CSRF/CORS after the Brain update, but both sides must use the same
scheme and port).

The **Open Kraken UI** button exchanges a one-minute, single-use SSO assertion
at `<origin>/kraken/sso`. Brain returns the SSO URL on the calling browser
origin when that origin is allowed by `ALLOWED_ORIGINS` (with the same
loopback `localhost`/`127.0.0.1` equivalence used for CORS/CSRF), otherwise it
falls back to `PUBLIC_BASE_URL`. The frontend nginx proxies `/kraken/` to
`http://aegis-kraken:8000` on the shared Docker network, so a console opened at
`http://localhost:13000` uses `http://localhost:13000/kraken/sso` and no
longer hits Caddy's internal CA. Rebuild/recreate the frontend and Brain
containers after updating for that behavior.

When the console is opened directly on the Caddy origin (or an older Brain
build returns the absolute `PUBLIC_BASE_URL`), the SSO URL is the Caddy
internal-CA origin (for example `https://aegis.local:18443/kraken/sso`): add the
hostname mapping from `custom_hosts.txt` and import the Caddy local root CA on
the workstation, or use a certificate the workstation already trusts. A
browser warning is expected until the internal CA is trusted. The direct
Kraken port (`http://127.0.0.1:18001/` in the development stack) has its own
login; an empty or "unauthorized" page there means no Kraken session, not a
broken Aegis SSO exchange.

## Sensor profiles and scenarios (K1/K2)

Profiles are closed YAML data under `profiles/`:

| Profile | Services (container ports) |
|---|---|
| `web-api` | SSH 2222, HTTP 8080 |
| `smb-ad` | SSH 2222, HTTP 8080, SMB 4445 (`impacket`, share and server name resolved from the active randomized estate), RDP 33890 |
| `office-appliance` | SSH 2222, HTTP 8080, FTP 2121 (PASV 30000-30009), Telnet 2323 |

The runner refuses any service not declared by the active profile and never
starts an undeclared listener. Run standalone with:

```bash
SENSOR_PROFILE=smb-ad python honeypot/runner.py
```

Scenarios use `scenario_version: 1`, a closed schema
(`name`, `scenario_version`, `profile`, `duration_s`, `sensors[]`, `faults[]`,
`expect[]`). Unknown keys, a missing/empty `expect[]`, a sensor not declared
by the profile, and `duration_s` outside 1-300 seconds fail validation. The
runner starts exactly the scenario sensors, waits `duration_s`, compares
observed event counts with `expect[]`, prints a per-kind diff, and exits
non-zero on a miss. `faults[]` supports `{"sensor": ..., "kind": "stop", "at_s": ...}`
to stop a declared sensor mid-scenario.

```bash
python -m app.services.scenario scenarios/web-api-smoke.yaml --bind-host 127.0.0.1
```

## API reference — list pagination (K6)

List endpoints keep returning a JSON array (C1: additive only); the limit and
position are declared in response headers: `X-Total-Count` (matching rows),
`X-Page-Size` (maximum rows in this response), `X-Page` (1-based page for
`offset`/`limit`). CORS exposes these headers to the browser.

| Endpoint | Query parameters | Default / max page size |
|---|---|---|
| `GET /api/v1/events/` | `skip`, `limit`, `sensor_type`, `attacker_ip` | 50 / 200 |
| `GET /api/v1/ops/analysis-jobs` | `offset`, `limit` | 200 / 200 |
| `GET /api/v1/ops/campaigns` | `offset`, `limit` | 200 / 200 |
| `GET /api/v1/ops/sensors` | `offset`, `limit` | 500 / 500 |
| `GET /api/v1/ops/topologies` | `offset`, `limit` | 200 / 200 |
| `GET /api/v1/ops/lab-runs` (historical rows only) | `offset`, `limit` | 200 / 200 |
| `GET /api/v1/ops/samples` | `limit`, `offset`, `sha256`, `sensor_type` | 100 / 500 |

Endpoint operativo read-only: `GET /api/v1/ops/backup-status` (permesso
`ops:read`, 401 senza auth) restituisce `state` (`ok|stale|never_run|failed|invalid`),
`alert`/`alert_reasons`, età dall'ultimo successo (`age_seconds`), target RPO,
`rpo_exceeded`, `coverage`, `last_success`, `last_attempt` e
`consecutive_failures`. Stato/età/alert derivano da `backup_status.py` e dallo
status JSON `0600` scritto da `backup.sh`; un file mancante o non valido produce
`never_run`/`invalid` con `alert=true`, mai `ok`. L'endpoint è un segnale di
allarme: non invia notifiche (nessun trasporto email/pager configurato).

## Scheduled retention (K2)

The FastAPI lifespan starts a retention worker that runs at startup and every
`RETENTION_INTERVAL_S` (default 3600). Each cycle runs independent areas and
one failing area does not stop the others:

- `attack_events` older than `EVENT_RETENTION_DAYS` (default 90) with their
  commands/credentials/sample rows. Rows referenced by a lab run's `evidence`
  JSON (`event_id`/`event_ids` or `session_id`/`session_ids`) and lab runs
  themselves are never deleted: a scenario assertion keeps its evidence;
- sample files under `MALWARE_DIR` using `MALWARE_RETENTION_DAYS` (30) and
  `MALWARE_MAX_TOTAL_BYTES` (5 GiB);
- file-analysis jobs and objects (local `FILE_ANALYSIS_STORAGE_DIR` or S3):
  age `FILE_ANALYSIS_RETENTION_DAYS` (90), quota
  `FILE_ANALYSIS_MAX_TOTAL_BYTES` (5 GiB). Deletion is verified; a storage
  error keeps the job and is retried on the next cycle. Recent queued/running
  jobs are skipped by the quota pass; stale running jobs are archived by age.
  Orphan objects with API analysis key shape (`analysis-<12hex>/<64hex>`) and
  older than `FILE_ANALYSIS_UPLOAD_STALE_HOURS` are deleted with verification
  (local and S3) before the quota pass, with audit and metric;
- stale `upload-*` partial files in the local storage root after
  `FILE_ANALYSIS_UPLOAD_STALE_HOURS` (24); on S3 the temporary upload file is
  deleted right after a successful transfer (`store_upload`) and on error or
  cancellation (`finally`), and a bucket lifecycle rule covers interrupted
  multipart uploads;
- report files and `index.json` entries after `REPORT_RETENTION_DAYS` (90),
  plus orphan report files by mtime. A corrupt index is reported and nothing is
  deleted.

Every deletion and error is recorded in `audit_logs` (`retention.*`) and in
Prometheus metrics (`kraken_samples_storage_bytes`, `kraken_samples_quota_bytes`,
`kraken_retention_deleted_total`, `kraken_retention_errors_total`,
`kraken_retention_last_run_timestamp_seconds`). `GET /api/v1/ops/storage`
(`ops:read`) exposes policy, usage, quota, next expiry, last cycle and errors;
job and report lists include `expires_at`, and delete responses include
`verified`. See `docs/KRAKEN_RETENTION.md` for the full policy, limits (SSD/CoW,
S3 versioning/lifecycle) and tests.

Analysis upload limits: `POST /api/v1/ops/analysis-jobs` accepts files up to
64 MiB (body limit aligned between API middleware and the dev nginx upload
location), is rate-limited at 60 requests/minute per client IP, and runs at
most `FILE_ANALYSIS_MAX_CONCURRENT` (default 2) concurrent analyses per
process. The multipart form is parsed only after authentication and the rate
limiter (`0454115`), nginx streams uploads with `proxy_request_buffering off`,
and the worker uses a bounded `ThreadPoolExecutor` so timed-out analyses
cannot exceed the limit (`a148853`). Conditional updates keep an admin delete
authoritative during analysis; Redis token-blacklist errors fail closed
(`ca1965a`); local storage paths reject out-of-root and cross-drive refs
(`00cc4e8`). The storage quota remains enforced by the hourly retention cycle.

Dynamic analysis uses the Kraken-native provider `DETONATION_PROVIDER=native`
(default in config, `.env.example`, Compose and packaging/CLI): `QemuKvmRuntime`
creates a disposable QEMU/KVM guest overlay from an approved read-only Linux
golden image with the Kraken reference agent, injects the sample and config as
read-only raw disks, starts QEMU with `-nic none`, collects bounded serial
evidence and verifies cleanup. The real Linux/KVM gates passed on 2026-12-30:
runtime v2 with guest agent `/2` (13/13 checks, 5.63 s), boundary/reset/
concurrency/TTL (35/35 checks, 18.13 s), and the provider gate inside the real
`aegis-kraken:local` image with QEMU and `/dev/kvm` (7.8 s); evidence is in
`docs/benchmarks/5.0/raw/`. The image now includes `qemu-system-x86` and
`qemu-utils`; `docker-compose.native-vm.yml` is the opt-in overlay that adds
only `/dev/kvm`, the KVM group, read-only golden mount, work volume and a
gate service, while the base compose stays fail-closed without `/dev/kvm`.
Without a Linux/KVM host, approved golden image/manifest and required mounts
the preflight reports `not_available`/`blocked` while static triage remains
available. Guest Windows, `high_interaction` (separate ownership), escape/
stress tests on a physical host and `docker compose run` of the gate (Compose
plugin absent in WSL) are **not proven** (see `docs/KRAKEN_VM_RUNTIME.md`);
CAPE/HTTP remain opt-in and are not removed.
The UI shows native states, preflight, isolation, cleanup residuals and
artifacts without green verdict badges for legacy `clean`/`benign` values.

## Sensor telemetry (K3)

The honeypot runner reports listener state/reason, connection counts, ingest
success/drops (including malformed-ingest 422 drops), peak ingest POST latency
and last error per sensor to `POST /api/v1/sensors/telemetry` (internal API
key) every `SENSOR_HEARTBEAT_INTERVAL_S` (default 30). Telemetry is stored in
`sensor_telemetry` (migration `0009`) and exposed read-only to `ops:read` at
`GET /api/v1/ops/sensors/telemetry`, with nodes marked `online` or `stale`
(`SENSOR_TELEMETRY_STALE_S`, default 90). A `stale` node downgrades its
enabled sensors to `status=stale` (raw `listener_up` is preserved and a
missing reason becomes `telemetry stale`), and sensors missing from the
profile are listed as `disabled`. A disabled/empty profile keeps the node
visible with six disabled rows; the bounded `unknown` telemetry bucket is persisted and
visible instead of rejecting the whole snapshot; removed sensors reset their
Prometheus gauges. Timeline items carry observed/inferred/not_observed
provenance, and command redaction covers Cookie/URL credentials and session
tokens; password and NTLM material never reach Telegram or the outbox.
Prometheus gauges: `kraken_sensor_listener_up`,
`kraken_sensor_events_ingested`, `kraken_sensor_events_dropped`,
`kraken_sensor_ingest_latency_seconds`,
`kraken_sensor_last_event_timestamp_seconds`,
`kraken_sensor_telemetry_last_report_timestamp_seconds`. Static triage for
C/C++ uses a bounded linear lexer, explicit time/byte/line limits, offset
provenance, full-sample SHA-256 and structured `error` reports. See
`docs/KRAKEN_SENSOR_TELEMETRY.md` and `docs/KRAKEN_STATIC_TRIAGE.md` for
measured fields, tests and open K3/K4 items (Deception high-interaction VM
runtime implemented and live-proven opt-in; Analysis `dynamic_analysis`
remains BLOCKED/not implemented; redaction remains best-effort).

## 5.0 operational scripts and evidence

Scripts that use isolated Docker resources (unique `kraken-*` token,
dedicated network/volume/loopback ports, cleanup verified) or local gates:

- `scripts/k2_real_integration.py` — PostgreSQL 16 + Redis 7 reali:
  migrazioni 0001→0009 e rollback, retention K2, blacklist/refresh/SSO;
- `scripts/k2_compose_lifecycle.py` — smoke lifecycle Compose standalone
  disposable (progetto/porta/directory temporanee): build API/broker dal
  worktree, migrazioni 0009, setup admin monouso, upload C++ con report
  strutturato, audit/storage, recreate API con persistenza e cleanup pulito;
  non sostituisce pacchetto `.deb`/`.msi`, upgrade versionato o join suite;
- `scripts/k2_s3_real_integration.py` — MinIO/S3 reale isolato: upload,
  analisi, delete verificato, retention e failure isolation;
- `scripts/k3_rdp_live_probe.py` — RDP live reale: xrdp ricostruito dal
  Dockerfile, client FreeRDP3 effimero, API/DB isolati, password assenti;
  rerun 2026-12-30 **exit 0** (5 righe evento, login reale, cleanup pulito);
- `scripts/provision_deception_vm.py` — provisioning guidato/idempotente della
  VM Deception high-interaction (immagine base Debian genericcloud con verifica
  SHA512SUMS o qcow2 operatore, chiave ed25519, seed cloud-init NoCloud,
  `deception-vm.env`) per host Linux/KVM con `/dev/kvm` accessibile;
- `scripts/benchmark_deception_vm.py` — benchmark riproducibile overhead
  Deception VM su Linux/KVM: start, boot al banner SSH, RSS/CPU idle, reset,
  stop, TTL automatico e cleanup; report JSON opzionale; prova 2026-12-30
  **22/22 check PASS exit 0** (`docs/benchmarks/5.0/kraken-deception-vm.md`);
- `scripts/k6_backup_restore_drill.py` — drill cross-host con due stack
  isolati: backup su stack A, distruzione completa di A, trasferimento di
  archivi e sidecar `.sha256` portabili (basename), restore su stack B fresco
  con rete/volumi/porte/credenziali diverse, verifica di
  conteggi/oggetti/config/health/oggetto S3, assenza di passphrase/password
  nei log, `backup_status.py check --verify-content` (`state=ok`/`alert=false`),
  failure-mode su stack B (checksum errato, DB non disponibile, SQL parziale
  con rollback `--single-transaction`, S3 non disponibile→0 oggetti→retry),
  RPO target ≤24 h (cron in `Dockerfile.backup`, età/alert osservabili; RPO
  produttivo non misurato) e RTO misurato; il compose di sviluppo passa
  `OBJECT_STORE_BACKEND` e le 7 `OBJECT_STORE_S3_*` anche a `kraken_backup`;
- `scripts/benchmark_kraken.py` — benchmark Kraken-on con sensori SSH/HTTP
  reali, job di analisi C++ e workload tier T0/T1 (5.000 eventi/s è target
  Aegis, non Kraken);
- `scripts/k5_browser_smoke.py` — browser smoke Edge headless su Kraken
  standalone isolato: 10 check (dashboard, timeline, report, errori pannello,
  tab da tastiera, skip link, Escape/focus, telemetry, viewer 403);
- `scripts/ci_check.sh`, `scripts/secret_scan.py`, `scripts/generate_sbom.py`
  — gate locali (incluso `ruff check app tests`), secret scan e SBOM CycloneDX
  con closure transitiva, grafo dipendenze e `unresolved_metadata` esplicito;
- `scripts/backup.sh` / `scripts/backup_status.py` / `scripts/restore.sh` —
  backup cifrato AES256 con staging e verifica checksum prima della
  pubblicazione, retry configurabili (`BACKUP_RETRY_ATTEMPTS`,
  `BACKUP_RETRY_DELAY_SECONDS`), stato atomico `0600`
  (`kraken-backup-status-v1`) con `last_attempt`, `last_success`, copertura
  DB/config/storage/S3, `consecutive_failures` e target RPO; l'helper
  `backup_status.py check` espone exit code 0/1/2/3/4 e `GET
  /api/v1/ops/backup-status` (`ops:read`) restituisce `state`/`alert`/età
  dall'ultimo successo. `restore.sh` esegue prima il pre-stage/decrittografia
  di tutti gli archivi e `object_store_backup.py validate` (manifest/checksum
  S3 senza client), poi ripristina il DB in una transazione singola
  (`psql --single-transaction`), copia i file e importa S3 dopo la
  validazione; DB, file e S3 non sono atomici tra loro. Supporto
  `BACKUP_DB_CONTAINER`/`RESTORE_DB_CONTAINER`, backup/restore di
  configurazione e storage esterno (`--files`) e, con
  `OBJECT_STORE_BACKEND=s3`, esportazione/import verificata degli oggetti
  sotto `OBJECT_STORE_S3_PREFIX` tramite `scripts/object_store_backup.py`
  (manifest con checksum, bucket/prefisso verificati; `Dockerfile.backup`
  include `python3`, `py3-boto3`, gli helper e il cron giornaliero 02:00). I
  sidecar `.sha256` registrano solo il basename dell'archivio per il
  trasferimento tra host; `restore.sh` verifica dalla directory dell'archivio
  con fallback legacy. Backup prefissato e non incrementale, senza
  versioning/object lock; il compose confezionato include ora
  `aegis-kraken-backup` con pass-through S3, mount read-only dello status in
  API (`BACKUP_STATUS_FILE_MODE=0640`/GID, fallback `0600`), passphrase
  generata da `postinst` (Linux) o `configure-server.ps1` (Windows);
  `Dockerfile.backup` è compatibile con il classic builder (cron via `printf`).
  L'RPO produttivo nel tempo non è misurato, clean install/upgrade e
  round-trip S3 sul pacchetto restano gate esterni e il segnale di allarme non
  include un trasporto email/pager.

Documenti: `docs/KRAKEN_REAL_INTEGRATION.md`, `docs/KRAKEN_BENCHMARK.md`,
`docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md`,
`docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_CI_RELEASE.md`,
`docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, `docs/KRAKEN_STATIC_TRIAGE.md`,
`docs/KRAKEN_SENSOR_TELEMETRY.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`.
Kraken non è GA-ready: restano aperti i gate elencati in
`docs/KRAKEN_CLAIM_MATRIX.md` (suite/clean install/join, VM/K3b/CAPE,
E2E suite/SSO/screen reader, K8s/HA, packaging condiviso, riconciliazione
Frontend e review indipendente). K4b cyber-range è fuori dalla GA e non viene
sviluppato; il backend Lab è stato rimosso. I report PDF sono generati in puro standard
library da `app/services/pdf_writer.py`; ReportLab e Pillow non sono più
dipendenze (audit `pip-audit -r requirements.txt` pulito). S3/MinIO, backup/restore con
MinIO (stato/RPO osservabili via CLI/API e failure-mode restore verificati su
stack isolati il 2026-12-26; RPO produttivo non misurato e notifiche alert non
configurate) restano evidenze locali; RDP live container rieseguito con
**PASS exit 0** il 2026-12-30 (5 righe evento, login reale, cleanup pulito;
desktop XFCE non revisionato visivamente). Il native lab è ritirato e non è un
sostituto VM. I due profili VM sono indipendenti: `dynamic_analysis` ha il
runtime QEMU/KVM (`qemu_vm_runtime.py`, gate WSL2/KVM PASS 2026-12-30,
`runtime_implemented=true` solo con golden image/manifest approvati) e
`high_interaction` ha il runtime Deception opt-in (`deception_vm.py`, prova
live WSL/KVM **27/27 PASS** e benchmark **22/22 PASS** il 2026-12-30, KVM-ready
da solo non avvia VM). Il preflight unico riporta i due profili separati e
nessuno abilita l'altro né ricade in-process; restano aperti guest Windows,
escape/stress hypervisor, overhead host completo, immagine RDP/Windows con
licenza operatore, KVM in WSL solo via root e review indipendente. Il broker ha
risolto la cattura tmpfs (sotto). Lariconciliazione di `feat/frontend` è in
`docs/KRAKEN_FRONTEND_HANDOFF.md` (nessun file Frontend copiato). Il diff integratore su
`feat/packaging-ci` (`0333aa0`/`28a92a9`) è stato rivisto: mapping S3 e
allowlist RDP coincidono con il codice, ma la verifica E2E sul pacchetto
ricostruito resta da completare (handoff in
`docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`).

## Sandbox

Sandboxes are created by the broker, not by the web process:

- `network_mode: none`;
- read-only root filesystem;
- non-root `sandbox` user;
- all capabilities dropped;
- bounded CPU/RAM/PIDs;
- ephemeral lifetime and explicit destroy.

The broker does not mount the Docker socket. It reaches the daemon through the
allowlisted `socket_proxy` over `kraken_docker_proxy` (`internal: true`) using
`DOCKER_HOST=tcp://...:2375`. The proxy is the only Kraken container with the
socket, mounts it read-write, runs non-root with a read-only rootfs,
`no-new-privileges` and `cap_drop: ALL`. It forwards only `_ping`, `version`,
filtered managed-sandbox listing, policy-validated sandbox create, managed
sandbox inspect/start/stop/delete/exec/changes/archive, fixed activation
container inspect/start/stop, and attached exec start for exec IDs it issued;
images, volumes, networks, build, arbitrary container exec and arbitrary
container delete are denied. The broker/control containers no longer need the
socket group; the proxy still needs it.

### Docker socket proxy boundary and threat model

- **Reachability and identity:** the proxy has no HTTP authentication; its
  boundary is the internal `kraken_docker_proxy` network. Only the proxy,
  control and broker services join that network in root Compose (proxy and
  broker in standalone Compose). No host port or `expose` is published; the
  proxy is not on the app/frontend/honeypot networks. Any container attached
  to that network could call the proxy, so network membership is part of the
  security boundary. The broker also enforces its own internal token; the
  control service authenticates to the controller with the internal API key.
- **Allowed broker operations:** fixed policy mirrored from
  `app/services/sandbox_policy.py` (exact image allowlist `SANDBOX_IMAGES`,
  exact memory/PIDs/CPU/tmpfs, `NetworkMode=none`, read-only rootfs,
  non-root `sandbox` user, `CapDrop=[ALL]`, no `CapAdd`, `SecurityOpt` exactly
  `no-new-privileges:true`, no Binds/Devices/PidMode/host Ipc/Userns/UTSMode).
  Exec is limited to managed sandboxes and exactly `["sh", "-c", cmd]` with a
  bounded NUL-free command; exec IDs are tracked and only those may be
  started/inspected. Archive capture is limited to managed sandbox paths under
  `/tmp/`, `/var/tmp/`, `/root/` or `/home/sandbox/` with traversal/backslash/
  NUL rejected. Activation controls are limited to the fixed container names.
  PUT/PATCH/OPTIONS and unsupported routes return 403.
- **Denied by negative tests:** arbitrary container exec, host bind/mount,
  privileges, host network/PID/IPC/UTS/userns, devices, extra capabilities,
  seccomp overrides, other images, arbitrary memory, image pull/list/build,
  volume/network/container update/logs/export, archive outside allowed
  prefixes or traversal, archive upload PUT, activation delete, and direct
  socket-path requests.
- **Verification:** `tests/unit/test_socket_proxy.py` (130+ tests including
  exact policy parity and dangerous-operation negatives) and
  `tests/unit/test_compose_exposure.py` (membership/socket/DOCKER_HOST/no-port
  exclusivity). A disposable live probe on 2026-12-30 (unique network,
  `kraken-proxyprobe:local` image, `kraken_sb_probe` client, no published
  ports, Python 3.11 + docker-py 7.2.0 from host venv, local Docker only)
  passed 38/38 checks: allowed create/start/inspect/exec and cleanup worked;
  every dangerous request was denied with 403 by the proxy; no host/LAN/
  Internet traffic was generated. The probe initially exposed a broker
  capture limitation for tmpfs files (`diff()` None and archive 404 on tmpfs
  `/tmp` and `/home/sandbox`). That limitation was fixed on 2026-12-30:
  `sandbox_policy.py` now mounts `/home/sandbox` as tmpfs uid 1000 mode 0700
  and `/tmp` mode 1777, and `broker/main.py` extracts regular files from both
  tmpfs paths via archive stream with explicit bounds (1 MiB per session),
  skipping symlinks/special files. Disposable proof
  (`broker_disposable_proof.py`, project/tag `aegis-par-kraken-deception`,
  `network=none`, read-only rootfs) exited **0**: `/tmp/probe.txt` and
  `/home/sandbox/note.txt` extracted with SHA-256, symlink
  `/tmp/link -> /etc/passwd` skipped, sandbox removed, cleanup clean (no
  containers/volumes/networks/images left). Unit coverage:
  `tests/unit/test_broker_capture.py`. This is container isolation, not VM
  isolation; arbitrary sample capture beyond bounded regular files in those
  tmpfs paths is still limited.

Residual risk: the proxy is a privileged boundary (socket access) and must be
treated as such. The allowlist reduces but does not eliminate the risk of a
compromised broker being able to exec in its own managed sandbox containers
or stop/start the fixed activation containers. The allowlist is also a
security control, not a sandbox for arbitrary code: `exec` inside a managed
sandbox is an intentional admin/broker feature circumscribed by network-none,
read-only rootfs, capability drop ALL and no-new-privileges. This is container
isolation, not VM isolation.

On Linux the socket is usually owned by a non-root `docker` group. Export its
GID before starting the profile, otherwise the non-root proxy cannot open it:

```bash
export DOCKER_GID=$(stat -c '%g' /var/run/docker.sock)
```

Docker Desktop may use GID 0. The CI derives the same value instead of
hard-coding it. The proxy must not be switched back to root just to bypass
this permission.

## Testing

```bash
# Focused unit suites on 2026-12-30 (Deception VM, preflight K3b, analysis
# engines lockout, RBAC, UI K5, broker capture, socket proxy, docker manager):
# 196 passed; expanded K3/security/compose/activation/health suite: 294 passed
pytest tests/unit/test_deception_vm.py tests/unit/test_vm_preflight_k3b.py \
  tests/unit/test_analysis_engines.py tests/unit/test_rbac.py \
  tests/unit/test_ui_k5.py tests/unit/test_broker_capture.py \
  tests/unit/test_socket_proxy.py tests/unit/test_docker_manager.py -q --no-cov

# Focused proxy/exposure/RBAC/analysis lockout/honesty/docker/security suite
# (2026-12-30, before the Deception VM tests were added): 193 passed
pytest tests/unit/test_socket_proxy.py tests/unit/test_compose_exposure.py \
  tests/unit/test_rbac.py tests/unit/test_analysis_engines.py \
  tests/unit/test_activation_status_honesty.py tests/unit/test_docker_manager.py \
  tests/unit/test_security.py -q --no-cov

# Historical full-unit baseline (2026-12-27): 386 passed, 2 skipped
pytest tests/unit -q --no-cov

# Integration tests (separate process): historical 55 passed (2026-12-27)
pytest tests/integration -q --no-cov

# Deception VM overhead benchmark (Linux/KVM host; from services/kraken)
# python scripts/benchmark_deception_vm.py --base-image <qcow2> --seed-iso <iso> \
#   --cycles 2 --idle-seconds 20 --ttl-seconds 10 --json-out /tmp/report.json

# Lint gate
ruff check app tests
```

Unit and integration must run in separate processes: together they share the
session-scoped SQLite fixture and produce false failures. CI runs them
separately. The production image uses Python 3.11; `test_metrics_runtime_compat.py`
protects annotation resolution so missing typing imports cannot be masked by
the newer local interpreter.

The live audit also verified 13 attack events, 13 deception alerts, 4
incidents, signed outbox delivery **1/1**, SSO exchange **200**, replay **401**
and all Kraken pages **200**.

## Source IP on Linux (K3)

On a Linux host running Docker Engine on Linux, published honeypot ports use
DNAT and each sensor reads the real peer address from the accepted socket; the
ingest event carries that host's address. The Linux-only test
`tests/unit/test_source_ip_linux.py` connects from a distinct loopback address
and asserts the captured payload carries it (ignoring `X-Forwarded-For`).

Limitation on other platforms: with Docker Desktop for Windows/macOS, or when
a userland proxy/reverse proxy stands in front of the listener, the peer
address collapses to the bridge gateway (for example `172.x.0.1`) or the proxy
address. Do not trust GeoIP or source attribution from those deployments;
run the sensor on a Linux host or preserve the real source address with Linux
DNAT before using attribution in a real lab.

## Roles, permissions and SSO governance (K1)

Kraken is single-tenant. Roles are `viewer`, `analyst` and `admin`; the API
enforces the matrix in `app/core/rbac.py` (full table in
`docs/KRAKEN_RBAC.md`). `is_admin` stays as a compatibility flag and is kept
in sync with `role`.

- `viewer` reads operational status and inventory only.
- `analyst` reads deployment data (events, reports, jobs, samples, exports);
  it has no Lab permission and cannot call removed `/lab/*` routes.
- `admin` performs every mutation, manages users and reads the audit trail.
  Historical `/ops/lab-runs` listing requires `data:read`; its legacy
  create/finish writes remain admin-only via the retained `lab:control`
  permission.

Admin endpoints: `GET/PATCH /api/v1/auth/users[/{username}]` and
`GET /api/v1/ops/audit`. A role or active-state change increments
`token_version`, so existing tokens stop working immediately. The last active
admin cannot be demoted or disabled (409). A failed parent of 403/404/422
writes no audit row.

SSO: the assertion is single-use (`jti`), and `iss`, `aud`, signature and
expiry are verified. A new `aegis:<username>` account starts as `viewer`; the
Brain `admin` claim does not promote it. A Kraken admin promotes the user
explicitly and the change is audited. `KRAKEN_SSO_TRUST_ADMIN_CLAIM=true`
opts into the legacy claim-driven role sync (audited); default is `false`.

Audit: sensitive mutations and auth events write one `audit_logs` row in the
same transaction. Sensitive keys in the detail are redacted; the raw sensor
key, container command text and plugin config values are never stored.

## Security notes

- Secrets are required; the app refuses placeholders and weak values.
- The app runs as `kraken`, not root.
- The broker is non-root and has no Docker socket; only the allowlisted socket
  proxy mounts it (non-root, read-only, `cap_drop: ALL`, `group_add` Docker
  GID).
- Sensors and the RDP decoy are internal-only on `kraken_honeypot`; they have
  no gateway/egress and no published ports. RDP runs with `cap_drop: ALL` plus
  a minimal allowlist and no `sudo`/`netcat`.
- The Docker socket proxy has no HTTP auth and is reachable only on the
  internal `kraken_docker_proxy` network by proxy/control/broker. Its exact
  allowlist and measured limits are in the Sandbox section; it denies host
  mounts, privileges, host network/PID/IPC/UTS/userns, devices, extra
  capabilities, arbitrary exec, images/build/volumes/networks and socket
  access.
- Source-IP attribution is Linux-only; see the limitation above for Docker
  Desktop and proxied deployments.

## License

Kraken is licensed under **MIT** (`services/kraken/LICENSE`). The Aegis
ecosystem root is **AGPL-3.0-only**; see the root `LICENSE`, `NOTICE` and
`THIRD_PARTY_NOTICES.md`. The two notices are intentionally separate and must
not be presented as one license.
