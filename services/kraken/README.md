# Kraken — deception and honeypot lab

Kraken is the optional deception service in the Aegis ecosystem. It is built for
controlled labs and pilots, not for exposing a default stack directly to the
Internet. It has its own database, Redis, users, session cookie scope and SSO
assertion; the Brain receives only signed events and a read-only view.

## Repository layout

| Path | Contents |
|---|---|
| `app/` | FastAPI application, API endpoints, Jinja templates and local static assets |
| `honeypot/` | Sensor runner, protocol listeners and the fallback shell |
| `broker/` | Internal sandbox broker; the only component with Docker socket access |
| `rdp/` | xrdp + XFCE decoy endpoint image and scripts |
| `activation/` | Optional activation controller for sensors/broker/lab |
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
- [Demo screenshot index](../../docs/assets/demo/README.md) and the
  [CAPEv2 detonation guide](../../docs/KRAKEN_DETONATION.md)
- [Aegis server bundle README](../../packaging/server/kraken/README.md)

Captured from the live `aegis-w3` stack on 2026-12-21 (lab fixture data,
older login template than this working tree):

![Kraken dashboard](../../docs/assets/demo/14-kraken-dashboard.png)

![Kraken attack events](../../docs/assets/demo/15-kraken-events.png)

## What runs

| Component | Role |
|---|---|
| `aegis-kraken` | FastAPI application, own PostgreSQL/Redis, event/alert/incident API, reports, SSO. No Docker socket. |
| `aegis-kraken-broker` | The only process that talks to the Docker daemon. Creates ephemeral sandboxes with a fixed policy. Internal-only, non-root, capability-dropped. |
| `aegis-kraken-sensors` | Six deception listeners. No Docker socket; asks the app/broker for a sandbox over the internal HTTP API. |
| `aegis-kraken-rdp` | Real xrdp + XFCE endpoint with disposable weak decoy accounts. No host filesystem or Kraken secrets. |
| `aegis-kraken-db` / `aegis-kraken-redis` | Private state; never published to the host. |

## Sensors and real engines

Every listener is internal by default; exposure is still an explicit overlay.
The selected profile (`profiles/*.yaml`) is the only source of services, ports
and protocol settings (K2). The default profile is `web-api` (SSH 2222, HTTP
8080); the legacy `SENSOR_PROTOCOLS` environment variable is no longer read by
`honeypot/runner.py`. SMB and RDP use unprivileged container ports
(`4445`/`33890`), mapped by the overlay from host 445/3389, so no privileged
sensor process is needed.

| Protocol | Engine | Behavior |
|---|---|---|
| SSH | `asyncssh` | OpenSSH-compatible banner, accepts credentials, interactive shell backed by the sandbox; deterministic realistic fallback if the broker is down. |
| HTTP | asyncio | Virtual hosts, portal/OWA/RDWeb pages, Apache-style 403/404, recon paths, method/path/header/body capture. |
| FTP | `pyftpdlib` | Real login, PASV, LIST/RETR/STOR/DELE/MKD, decoy filesystem, upload SHA-256. |
| Telnet | asyncio + sandbox | Ubuntu-style login and interactive shell; same fallback shell as SSH. |
| SMB | `impacket` | SMB2 share, authentication, list/read/write and NetNTLMv2 capture. Relay/signing attacks are not implemented by design. `KRAKEN_SMB_ENGINE=raw` keeps the old negotiation-only probe. |
| RDP | `xrdp` + XFCE | Real RDP session with `administrator`, `admin` and `kraken` decoy accounts. `rdp/log_shipper.py` (started by `rdp/entrypoint.sh`) parses real `xrdp-sesman` `AUTHFAIL` and access-granted session logs and posts bounded metadata (never passwords) to Kraken's internal ingest endpoint. Verified live on 2026-12-25 with a rebuilt xrdp image and a real FreeRDP3 client: failed and successful logins were stored and readable through the API, with the credential outcome in `CredentialAttempt.success` (`False`/`True`); the audit rerun also confirmed `credential_success=true` in storage. XFCE desktop remains a disposable, isolated-network decoy. |

The SMB and RDP statements are deliberately narrower than “full enterprise
protocol implementation”: there is no SMB relay and no RDP credential relay.
Live xrdp telemetry is covered by `scripts/k3_rdp_live_probe.py`; desktop
visual review and high-interaction VM isolation remain open (see
`docs/KRAKEN_CLAIM_MATRIX.md`).

The native lab (`docs/KRAKEN_LAB.md`) is off by default and admin-started. It
is an in-process loopback-only simulation: at most 64 concurrent connections
(16 per listener), 500 events and a 900 s TTL watchdog that auto-stops the run;
`/lab/templates` declares that there is no OS-level process/CPU/RAM/storage
isolation. On admin stop (or reconciliation of an expired run), captured
sessions are stored as LAB-tagged attack events and, when
`AEGIS_INGEST_ENABLED=true`, queued in the outbox with `context=lab` so Aegis
keeps them as shadow deception sessions. The built-in `redteam-assault`
template uses action-level assertion checkpoints across DMZ and internal hosts.

## Exposure model

The base `docker-compose.yml` keeps every sensor on the internal network. It
does **not** publish SSH, FTP, Telnet, SMB or RDP. This is intentional: a normal
pilot must not inherit six exposed ports.

For a disposable honeypot host, use the explicit overlay:

```bash
KRAKEN_HONEYPOT_BIND_IP=0.0.0.0 \
KRAKEN_SSH_PORT=22 KRAKEN_HTTP_PORT=80 KRAKEN_FTP_PORT=21 \
KRAKEN_TELNET_PORT=23 KRAKEN_SMB_PORT=445 KRAKEN_RDP_PORT=3389 \
KRAKEN_FTP_PASV_ADVERTISE_HOST=<host-ip> \
docker compose --profile kraken \
  -f docker-compose.yml -f docker-compose.kraken-honeypot.yml up -d
```

- The overlay binds to `127.0.0.1` unless `KRAKEN_HONEYPOT_BIND_IP=0.0.0.0` is
  set explicitly.
- The standalone dev compose also publishes the UI/TLS reverse proxy on
  loopback only (`KRAKEN_UI_PUBLISH_IP=127.0.0.1`, host ports
  `KRAKEN_UI_HTTP_PORT`/`KRAKEN_UI_HTTPS_PORT`). For remote access put a trusted
  reverse proxy or firewall in front and set the bind IP explicitly.
- Use a dedicated host/VLAN with no sensitive data and egress filtering.
- If a standard port is already in use, publish it on a different host port
  with `KRAKEN_*_PORT` rather than exposing an obvious high port.
- `KRAKEN_FTP_PASV_ADVERTISE_HOST` is the address the client can reach; the
  container's `172.x` address is not routable from the attacker. The passive
  range defaults to `30000-30009` and must match the published range.
- Compose passes `SENSOR_PROFILE: ${KRAKEN_SENSOR_PROFILE:-web-api}` to
  `aegis-kraken-sensors`; the default profile is `web-api` (SSH/HTTP). The
  explicit honeypot overlay publishes every port, but only the services in the
  selected profile listen. Set `KRAKEN_SENSOR_PROFILE=office-appliance` when
  publishing FTP/Telnet or `KRAKEN_SENSOR_PROFILE=smb-ad` when publishing
  SMB/RDP. Legacy `SENSOR_PROTOCOLS` is ignored and no longer passed by compose.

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
| `smb-ad` | SSH 2222, HTTP 8080, SMB 4445 (`impacket`, share `Finance$`, server `FILESERVER01`), RDP 33890 |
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
| `GET /api/v1/ops/lab-runs` | `offset`, `limit` | 200 / 200 |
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

## Sensor telemetry (K3)

The honeypot runner reports listener state/reason, connection counts, ingest
success/drops (including malformed-ingest 422 drops), peak ingest POST latency
and last error per sensor to `POST /api/v1/sensors/telemetry` (internal API
key) every `SENSOR_HEARTBEAT_INTERVAL_S` (default 30). Telemetry is stored in
`sensor_telemetry` (migration `0009`) and exposed read-only to `ops:read` at
`GET /api/v1/ops/sensors/telemetry`, with nodes marked `online` or `stale`
(`SENSOR_TELEMETRY_STALE_S`, default 90) and sensors missing from the profile
listed as `disabled`. A disabled/empty profile keeps the node visible with
six disabled rows; the bounded `unknown` telemetry bucket is persisted and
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
measured fields, tests and open K3/K4 items (high-interaction/guest isolation
remain BLOCKED; redaction remains best-effort).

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
  versioning/object lock; il compose confezionato attende il pass-through S3
  al servizio backup e il mount leggibile dello status file verso l'API
  dall'owner Packaging/CI; l'RPO produttivo nel tempo non è misurato e il
  segnale di allarme non include un trasporto email/pager.

Documenti: `docs/KRAKEN_REAL_INTEGRATION.md`, `docs/KRAKEN_BENCHMARK.md`,
`docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md`,
`docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_CI_RELEASE.md`,
`docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, `docs/KRAKEN_STATIC_TRIAGE.md`,
`docs/KRAKEN_SENSOR_TELEMETRY.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`.
Kraken non è GA-ready: restano aperti i gate elencati in
`docs/KRAKEN_CLAIM_MATRIX.md` (suite/clean install/join, VM/K3b/K4b/CAPE,
E2E suite/SSO/screen reader, K8s/HA, packaging condiviso, riconciliazione
Frontend e review indipendente). I report PDF sono generati in puro standard
library da `app/services/pdf_writer.py`; ReportLab e Pillow non sono più
dipendenze (audit `pip-audit -r requirements.txt` pulito). S3/MinIO, backup/restore con
MinIO (stato/RPO osservabili via CLI/API e failure-mode restore verificati su
stack isolati il 2026-12-26; RPO produttivo non misurato e notifiche alert non
configurate) e RDP live sono verificati (RDP rieseguito dopo il fix
`credential_success`); il
native lab dichiara `guest_isolation=false` e non è un sostituto VM; i profili
VM restano `not available` (`runtime_implemented=false`, gate BLOCKED) anche
con host KVM-ready simulato (`f99df51`). La
riconciliazione di `feat/frontend` è in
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

The broker needs the Docker socket to create these containers. It is not
published, and Compose applies CPU/RAM/PID limits, `no-new-privileges` and
`cap_drop: ALL`. This reduces, but does not eliminate, the risk of a
Docker-socket compromise; treat the broker as a high-privilege component.

On Linux the socket is usually owned by a non-root `docker` group. Export its
GID before starting the profile, otherwise the non-root broker cannot open it:

```bash
export DOCKER_GID=$(stat -c '%g' /var/run/docker.sock)
```

Docker Desktop may use GID 0. The CI derives the same value instead of
hard-coding it. The broker must not be switched back to root just to bypass
this permission.

## Testing

```bash
# Unit tests: 386 passed, 2 skipped (2026-12-27)
pytest tests/unit -q --no-cov

# Integration tests: 55 passed (2026-12-27), separate process
pytest tests/integration -q --no-cov

# Lint gate: All checks passed (2026-12-27)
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
- `analyst` reads deployment data (events, reports, jobs, samples, lab
  evidence, exports) and can validate a lab topology without side effects.
- `admin` performs every mutation, manages users and reads the audit trail.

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
- The broker is now non-root; the Docker socket group is added explicitly.
- Sensors do not receive the Docker socket.
- Honeypot ports are internal by default; exposure is an explicit overlay.
- Source-IP attribution is Linux-only; see the limitation above for Docker
  Desktop and proxied deployments.

## License

Kraken is licensed under **MIT** (`services/kraken/LICENSE`). The Aegis
ecosystem root is **AGPL-3.0-only**; see the root `LICENSE`, `NOTICE` and
`THIRD_PARTY_NOTICES.md`. The two notices are intentionally separate and must
not be presented as one license.
