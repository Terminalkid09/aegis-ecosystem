# Aegis — On-premise operations (M8 Phase 9)

Operator runbook: clean install, backup/restore, upgrade/rollback, PKI bootstrap
and retention. Commands use Docker Compose (the `backup` profile starts the
backup service). Never put secrets in the repository: use secret files, Vault or
the orchestrator (see `docs/SECRETS.md`); a local `.env` is for the lab only.

For incidents, use the dedicated runbooks in [`runbooks/`](runbooks/): compromised
agent, compromised Brain, compromised Kraken, malware escape, backup and restore.
They are operator runbooks. The executable DR, HA and AP-126/127 harnesses are
documented in [PRODUCTION_VALIDATION.md](PRODUCTION_VALIDATION.md). The soak in
that document is an internal test harness: it is not shipped, is not a product
component and is never a customer install step.

For a package-based customer install, see [PACKAGING.md](PACKAGING.md). The
MSI and the agent deb install only the endpoint; the complete server stacks use
the `aegis` and `kraken` debs. `aegis` includes the dashboard/frontend;
`aegis-suite` is the metapackage/bundle that installs both server stacks. The
agent remains an endpoint package and is not installed by the suite installer.

## 1. Clean install

```bash
cp .env.example .env   # fill every replace-with-* value
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
docker compose ps                    # all services healthy
curl -sk https://aegis.local/api/v1/health  # {"status":"ok"}
```

Prerequisites: Docker + Compose v2, Python 3.15+ for
`scripts/run_integration_tests.py`, and `POSTGRES_PORT`/`REDIS_PORT_EXTERNAL`
reachable on 127.0.0.1. A customer install does not run `setup.py` or this
manual command sequence; use the server packages documented in
[PACKAGING.md](PACKAGING.md). Compose restart policies only take effect if the Docker
daemon itself starts at boot; see [PERSISTENCE.md](PERSISTENCE.md) for the
Linux and Windows checks. See `scripts/run_integration_tests.py --help` and
`aegis-brain/tests/conftest.py` (`TEST_DATABASE_URL`/`REQUIRE_INTEGRATION=1` for
CI fail-closed mode).

Checks: `GET /health/live|ready|startup` on the Brain. For a real deployment set
`AEGIS_DOMAIN=<public-fqdn>` and `ACME_EMAIL=<real-address>` in `.env`, keep
`ALLOWED_ORIGINS` and `PUBLIC_BASE_URL` on the same host, point DNS at this host
and allow ports 80/443: Caddy obtains and renews a Let's Encrypt certificate.
The `aegis.local` default uses Caddy's internal CA and is lab-only. With the
Kraken profile, `docker compose ps` must show
`aegis-kraken-sensors` as `healthy`: its healthcheck uses a local
`127.0.0.1:8000` listener, not the honeypot ports, so it cannot create fake
attack events.

## 1a. Docker resource limits

Long-running services accept environment overrides with safe defaults in
`docker-compose.yml`:

```bash
AEGIS_BRAIN_MEM_LIMIT=750m
AEGIS_BRAIN_CPUS=0.75
AEGIS_BRAIN_PIDS=300          # Linux only
AEGIS_KRAKEN_SENSORS_MEM_LIMIT=384m
AEGIS_KRAKEN_SENSORS_CPUS=0.40
AEGIS_KRAKEN_RDP_MEM_LIMIT=896m
AEGIS_KRAKEN_CONTROL_MEM_LIMIT=128m
AEGIS_KRAKEN_CONTROL_CPUS=0.15
AEGIS_KRAKEN_CONTROL_PIDS=64
```

`scripts/check_compose_limits.py` verifies that the overrides reach the rendered
Compose model without starting a container. For a live load test, start the
stack, then run `scripts/load_limits.sh`: it wraps the existing
`scripts/pilot_soak.py` and captures `docker stats` before/after. `mem_limit` and
`cpus` are Compose v2 fields, not Swarm `deploy.resources`; `pids_limit` is
Linux-only. Size the Brain/Postgres pair together: lowering only the Brain limit
moves pressure to the DB and does not increase throughput.

## 1a-bis. Kraken activation (Wave 4)

Packaged Kraken starts **core + activation controller** only. The optional
containers (`aegis-kraken-sensors`, `aegis-kraken-rdp`,
`aegis-kraken-broker`) are created stopped by `kraken-up.sh` (which runs
`docker compose create`, then starts only `aegis-kraken` and
`aegis-kraken-control`). Windows `aegisctl start kraken` follows the same model.

An admin starts/stops them from the **Kraken Activation** card on the Kraken
dashboard:

- **Start sensors** starts sensors + RDP (lab stays off); **Stop** returns to
  off. **Start lab** opens a dialog with the declared resource cost (up to
  1536 MB / 1.5 CPU for sensors+RDP; 2048 MB / 2.0 CPU including broker; each
  sandbox up to 128 MB / 0.25 CPU, max 20) before starting the broker.
- API equivalent (admin JWT in the packaged path `/kraken/api/v1/activation`):

```bash
TOKEN=...  # Kraken admin access token
curl -s http://127.0.0.1:8001/api/v1/activation \
  -H "Authorization: Bearer $TOKEN"
curl -s -X POST http://127.0.0.1:8001/api/v1/activation \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"mode":"lab"}'
```

`mode` is `off`, `sensors` or `lab`. Any authenticated Kraken user can read
status; only an admin can POST. The controller itself is reachable only on
`kraken_internal` and requires `X-Internal-API-Key`; it only starts/stops the
three fixed container names and cannot create arbitrary containers. If a
container was never created, activation returns 409 with the missing names;
run `docker compose create` (or `kraken-up.sh`) first. Stopping frees the
optional containers while Kraken core, PostgreSQL and Redis keep running.

## 1b. First administrator (localhost and remote)

Self-service registration is disabled by default. There is no implicit admin on
`localhost`: the role is granted from the host shell, never from an HTTP request.
After the first start:

```bash
docker exec aegis-brain python -m app.admin list
docker exec aegis-brain python -m app.admin bootstrap admin@aegis.local '<strong-password>'
```

`bootstrap` creates the account if it does not exist and promotes it to admin;
if it already exists, it verifies the password and does not reset it. For a new
admin, use `create-user <username> <email> <password> --role admin`; to promote
an account whose password is known, use `set-role <email> admin`. Without at
least one admin, host isolation, deploy approval, rule/alert deletion and site
assignment return 403 by design.

Automatic bootstrap (`scripts/setup.py`) prints the password once and does not
store it in `.env`. For automated installation, use
`AEGIS_ADMIN_PASSWORD_FILE` (see `docs/SECRETS.md`). The **Users & Roles** page,
visible only to admins, manages account creation, roles, activation and password
reset with audit records.

### Role permissions

Roles are capability sets, not separate products. Every authenticated account
can read console pages and their API data; write and privileged endpoints are
gated by the permission matrix below. Source of truth:
`aegis-brain/app/core/deps.py` (`ROLE_PERMISSIONS`), mirrored in
`frontend/src/lib/permissions.ts`; the same table is shown to admins in
**Users & Roles**.

| Role | Permissions | What it can do |
|---|---|---|
| `viewer` | `read` | Read-only access to pages and API data. No audit, response, triage, deployment or rule actions. |
| `user` | `read` | Legacy read-only role, same permissions as `viewer`. |
| `auditor` | `read`, `audit` | Same page/API read access as `viewer`; the `audit` permission is declared for audit-log/evidence access, but no route currently enforces `require_perm("audit")` (see current limit below). Cannot contain hosts or change rules. |
| `responder` | `read`, `respond` | Everything `viewer` can do, plus containment/response actions (`respond`), such as isolating or releasing a host. |
| `analyst` | `read`, `audit`, `respond`, `triage`, `deploy`, `rules` | Day-to-day SOC role: triage, alert/incident actions, packet-capture request/stop/download (`triage`), deployment/scan/certificate actions (`deploy`), and proposing/dry-running detection, firewall and DNS rules (`rules`). Cannot approve/apply/roll back policy rules or manage users/settings. |
| `admin` | `read`, `audit`, `respond`, `triage`, `deploy`, `rules`, `manage` | Full control, including `manage`: user management, policy approve/apply/rollback, and platform settings. |

Permission meaning: `read` = page/API data access, `audit` = declared but not
yet enforced audit/evidence capability, `respond` = containment, `triage` =
triage and packet capture, `deploy` = deployment/scanning/certificate actions,
`rules` = propose/dry-run detection and network rules, `manage` =
approval/apply/rollback, users and sensitive platform changes.

Current limits: full read-only enforcement for `viewer`/`auditor` on legacy
endpoints is still hardening; some legacy endpoints check role names instead of
`require_perm`, and the audit page remains readable by any authenticated user
because no route requires `audit` yet. The 5.0 policy, capture, user, FIM, YARA
and deployment endpoints use `require_perm` (`rules` to propose/dry-run,
`manage` to approve/apply/rollback/users, `triage` for capture
create/stop/download, `respond` for containment). The last active admin cannot
be disabled or demoted; local admin accounts remain the break-glass path when
SSO is unavailable.

## 1b. Enrollment token and host services

In **Deployment Manager**, create a token for **AegisAgent (unified)** and choose
its capability mode: **full** (sensor + endpoint), **sensor only** or
**endpoint only**. There is still one agent, one binary, one identity and one
enrollment; the mode only controls which collectors start. The token is
short-lived and single-use. There are no separate Guard, NodeTrace or "both"
tokens, and there is no SSH/WinRM executor.

To **re-enroll** an already registered host, create the token with
`target_hostname` equal to the existing hostname. The static `AGENT_ENROLL_KEY`
is only for the first enrollment: it cannot replace the device secret of an
existing host. Agents also send the machine-id (`MachineGuid` on Windows,
`/etc/machine-id` on Linux); the Brain stores only its hash and records an
identity change in the audit log.

To **move an enrolled agent to a different Brain URL**, do not edit only
`AEGIS_BRAIN_URL`: the identity pin refuses a silent server change. Use the
signed two-person `REPOINT_BRAIN` workflow documented in
[`AGENT_REPOINT.md`](AGENT_REPOINT.md) (old Brain request + different admin
approval, Ed25519 signature verified by `AEGIS_MANIFEST_PUBKEY`, host-bound
token on the new Brain delivered by MDM, restart to re-enroll). For HA/upgrades,
prefer a stable enterprise DNS/LB name in front of Brain so agents do not need
re-pointing when backends change. `aegisctl` does not manage endpoint agents.

The generated command:

- requires the target to reach the Aegis URL: it downloads
  `unified-latest.zip` (Windows) or `unified-latest.tar.gz` (Linux) from the
  Brain using the bootstrap token;
- configures the Brain URL, the manifest public key, `AEGIS_AGENT_MODE` and a
  `0600` token file;
- registers `AegisAgent` as a Windows service or `aegis-unified.service` on
  Linux;
- enables automatic start, restart after a crash and verifies the service state
  before exiting successfully.

The 4.3 Deployment Manager always selects the remote dashboard. The API can
still stage files without registering a service, but that is **not** a
deployment: an agent that cannot reach Aegis cannot enroll, heartbeat or receive
commands. The installer states this explicitly.

**Publish artifacts before using the installers.** The one-liner downloads from
`/deploy/bootstrap-artifacts/unified-latest.zip` (or `.tar.gz`), so the file must
exist in `ARTIFACT_DIR`. The 4.3 bundle already publishes it; for a source build,
compile the Go binary and its kernel helpers and pass them to
`scripts/release-bundle.py --agent-dir <dir> --require-agent`.

The Windows archive contains `aegis-agent.exe` and `aegis-etw.exe`; the Linux
archive contains `aegis-agent`, `aegis-collector` and `aegis_exec.bpf.o`. The
target needs **administrator** rights for service registration and the ETW
session; on Linux, eBPF requires `libbpf1` and `CAP_BPF` + `CAP_PERFMON` (or
root). If a helper is missing, the agent reports `quality=degraded:...` and uses
the fallback; it does not pretend the kernel stream is active.

The local dashboard on the endpoint is not distributed: do not select it as an
operational requirement. For isolated companies, use a central dashboard
reachable from the internal network; a local dashboard requires a static bundle,
a local server and authenticated API configuration.

## 2. PKI bootstrap (once, before agents)

```bash
docker compose exec aegis-brain python -m app.services.pki --dir /app/pki
# -> CA in /app/pki/ca.crt + manifest key; distribute the printed pubkey_b64
#    as AEGIS_MANIFEST_PUBKEY to agents (env/GPO/Intune).
```

The one-liner installer injects the manifest public key into the agent
environment; the enrollment token is written to a `0600` file, not to the
persistent environment. OTA is Ed25519-only: a command without a signed manifest
is rejected, with no HMAC fallback. The agent now verifies the manifest and
SHA-256 against a pinned Brain artifact path, rejects downgrade/replay, stages
with an allowlist, swaps atomically, records a sealed journal/status and rolls
back on failed boot health (`docs/UPDATE_SECURITY.md`, commit `f9e1d36`).

Recommended: mount `/app/pki` on separate persistent storage and include it in
encrypted backups (without the CA, new signatures are impossible).

### 2b. Agent mTLS rollout (pilot)

1. `python -m app.services.pki --dir /app/pki` (CA + manifest key).
2. Agent: existing enrollment, then the agent generates the key locally and
   calls `POST /enroll/csr` (authenticated with the device secret) → device
   certificate (CN=agent_id). Revocation: `POST /enroll/agents/{id}/revoke`.
3. Validate the terminator: `caddy validate` with `Caddyfile.mtls` (listener
   :8443 `require_and_verify` against `/etc/caddy/pki/ca.crt` mounted from
   `pki_data`), then replace the Caddyfile and restart.
4. Set `MTLS_MODE=required` on the Brain and restart: without a valid certificate,
   agent endpoints return 401; with unreadable PKI, 503 (fail-closed, never
   allow).
5. Rollback: `MTLS_MODE=optional` (verify only when a certificate is present).

## 3. Backup and restore

Automatic backup every 6 hours (`backup` profile), 7-day retention, encrypted
when `BACKUP_PASSPHRASE` is set (otherwise plaintext with an explicit warning):

```bash
docker compose --profile backup up -d aegis-backup
docker compose exec aegis-backup ls -la /backups
```

Manual restore (double confirmation):

```bash
I_CONFIRM_RESTORE=yes ./scripts/restore-db.sh /backups/aegis_db_<ts>.sql.gz.enc aegis
# different target for tests: ... restore-db.sh <file> aegis_restore_test
```

Automated round-trip (creates a disposable database, never touches the real one):

```bash
DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=postgres PGPASSWORD=... \
  BACKUP_PASSPHRASE=... bash scripts/test-restore.sh
```

The GitHub job `Backup Restore Check` runs the same path nightly with an
encrypted backup; `restore-db.sh` uses `ON_ERROR_STOP=1`, so a corrupt dump
cannot finish with exit 0.

Encrypted DB + PKI restore drill executed 2026-12-18 against a disposable PostgreSQL container: `bash scripts/tests/restore_drill_disposable.sh --tag 2026-12-18` runs `scripts/dr_drill.sh` and passed both branches (`docs/benchmarks/5.0/raw/q4-restore-drill-2026-12-18.txt`, `raw/q4-dr-drill-2026-12-18.json`). Disposable targets only; multi-host failover and RTO/RPO still require 2+ hosts and managed services.

PKI restore: copy `/app/pki` back from the backup before signing again.

## 4. Upgrade and rollback

Backend: `docker compose pull/build && up -d` (Alembic `upgrade head` at start;
failure means the container does not start, never a partial schema). Rollback:
`git checkout <previous-tag> && up -d --build` (schema downgrade only with a
dedicated, approved Alembic revision).

Agent: `POST /v1/deploy/update-command {agent_id, version}` (`POST /deploy/update-command`
in the API docs) requires an explicit dotted version, selects `.zip` for
Windows or `.tar.gz` for Linux from the enrolled agent OS, and signs the
Ed25519 manifest. The agent rejects the command if the pinned public key is
missing, the URL leaves the Brain artifact path, the manifest/SHA/version do
not match, or the target version is not newer than the running/recorded
version. Linux applies on exit and confirms on the first healthy heartbeat
(`systemctl restart`); Windows spawns the staged helper that waits for the
agent to exit, swaps the service binary, starts the service and rolls back on
failure. See `docs/UPDATE_SECURITY.md` for states, rollback and residual
limits. Real elevated Windows service replacement/reboot is NOT TESTED yet;
use the OS package until that host test is recorded.

## 5. Retention purge (manual, destructive)

Approved defaults: telemetry 14 days, alerts 90, audit 365, syslog 30.

```bash
./scripts/purge-retention.sh              # DRY_RUN: counts only
DRY_RUN=0 I_CONFIRM_PURGE=yes ./scripts/purge-retention.sh
```

Run only **after a verified backup**. The alert→(remediation, threat, incident,
playbook) foreign keys are CASCADE/SET NULL: the purge does not orphan rows.

### Retention windows and query limits (WS-A A6)

Scheduled purge (`RETENTION_ENABLED=true`) runs daily, once per
deployment under a Redis lease (see `docs/HA.md`); if Redis is
unreachable it runs on one worker anyway and counts
`aegis_retention_runs_total{outcome="fallback"}` — never silently
skipped. Windows are config, not constants:

| Data | Env var | Default |
|---|---|---|
| Telemetry | `RETENTION_TELEMETRY_DAYS` | 14 |
| Alerts | `RETENTION_ALERTS_DAYS` | 90 |
| Audit log | `RETENTION_AUDIT_DAYS` | 365 |
| Syslog events | `RETENTION_SYSLOG_DAYS` | 30 |
| SIEM normalized events | `SIEM_RETENTION_DAYS` | 30 |

Query limits are clamped server-side, not advisory: the unified
timeline accepts `hours` in 1..720 and `limit` in 1..500 (larger
values are clamped, not honoured). A deep timeline query therefore
costs at most one 500-row window scan of the indexed sources; there
is no unbounded-read path behind the timeline API. Enforced-by-test:
`tests/test_retention_lease.py` (schedule/lease) and the retention
integration tests under `tests/integration/`.

## 6. Daily health

- `GET /telemetry/stats`: `active/stale/offline/isolated_agents`,
  `events_duplicated`, `events_seq_gaps` (measured loss).
- `GET /telemetry/agents?site=<site>`: coverage by site.
- Container logs: 5×10 MB rotation (prod overlay).
- `GET /health/live`: process liveness only (no dependency checks). Use
  `/health/ready` for the dependency checks: `database`, `redis`, `ollama`,
  `pipeline`, `pki` and `mtls`.
  `ollama` is optional: if unconfigured or offline it appears as `degraded` or
  `unhealthy` but does not make the core platform unready. Database, Redis,
  pipeline, PKI and mTLS remain critical dependencies. Use `/health/ready` to
  decide whether to accept traffic and always read the detail of each check.
- Readiness latency (AUD-29-12): all checks run concurrently; optional checks
  (`ollama`, `grafana`, `prometheus`, `osint`) are bounded by
  `OPTIONAL_CHECK_TIMEOUT_S = 1.5` s (`HealthChecker(optional_timeout_s=...)`;
  the HTTP Ollama client also uses `min(5.0, optional_timeout_s)`). A timed-out
  optional check is reported as `unhealthy` with
  `optional check timed out after 1.5s` and never makes `/health/ready`
  `not_ready`. Operational target: readiness below 2.5 s while an optional
  endpoint hangs. Measured on disposable Postgres 16/Redis 7 (2026-12-29,
  local HTTP server accepting Ollama connections without replying): 5 requests
  -> all `200 ready` with `ollama: unhealthy`; p50 1514.2 ms, max 1559.8 ms
  (default timeout 1.5 s). The timeout is a code constant because `config.py`
  is outside this change's ownership; changing the runtime default needs a
  config owner change.

## 7. Observability (lab "observability" profile)

- Start: `./install.sh lab --observability` (or `.\install.ps1 lab -Observability`).
  Requires `GRAFANA_ADMIN_PASSWORD` in `.env`. The scrape config is tracked at
  `infra/prometheus/prometheus.yml` and mounted read-only. This is an optional
  lab profile, not production monitoring: one Prometheus, 14-day local
  retention, no HA and no automatic remote write. Prometheus and Grafana bind
  to `127.0.0.1` only; the shared suite stack can bind a VPN IP explicitly via
  `aegisctl configure monitoring --bind-address`.
- Consoles: Prometheus `http://localhost:9090` (scrapes
  `aegis-brain:8000/metrics`), Grafana `http://localhost:3001` (login `admin` +
  `GRAFANA_ADMIN_PASSWORD`). For the `aegis-suite` shared Prometheus, Grafana
  and Alertmanager stack that scrapes Brain and Kraken over `aegis_shared`, see
  [MONITORING.md](MONITORING.md). Change bind address, public Grafana URL,
  ports or retention with `sudo aegisctl configure monitoring ...` (read-only
  without options) and read the generated Grafana credentials with
  `sudo aegisctl credentials monitoring`; agents send telemetry to Brain, not
  to Prometheus. On Windows use elevated `aegisctl` with the same options.
- Brain metrics: `aegis_http_requests_total`, `aegis_http_request_seconds`
  (histogram), `aegis_events_*` (received/duplicates/errors per agent),
  `aegis_ingestion_latency_*`, detection latency and RedisConsumer queue depth.
- **Not included in pilot**: Prometheus/Grafana are off in pilot; metrics are
  collected through `scripts/benchmark.py` and the Brain `/metrics` endpoint
  (no export).

## 8. Move to non-root runtime (v4.x)

Aegis Brain images run as user `aegis` (non-root, `USER aegis` in the Dockerfile).
If upgrading from a version with root-owned `pki_data`/`artifact_data` volumes,
run once:

```bash
docker run --rm -u 0 \
  -v aegis-ecosystem_pki_data:/app/pki \
  -v aegis-ecosystem_artifact_data:/app/artifacts \
  --entrypoint sh aegis-ecosystem-aegis-brain:latest \
  -c "chown -R aegis:aegis /app/pki /app/artifacts && chmod 700 /app/pki"
```

New installations need nothing: `USER aegis` and the directories created in the
image mean named volumes are already owned by aegis.

## 9. Security and supply-chain notes

- Debian slim base images with HIGH/CRITICAL CVEs that have no upstream fix are
  excluded through `.trivyignore` (each ID is justified; remove it as soon as
  Debian ships the fix). Everything else remains fail-closed (exit code 1).
- `apt-get upgrade`/`apk upgrade` run at Dockerfile build time.
- Maven dependency-check in CI requires `NVD_API_KEY` (fail-closed when absent).

## 10. Signed YARA signature feeds

Feeds are disabled by default. To enable them, set `YARA_FEED_ENABLED=true`,
`YARA_FEED_URLS` (HTTPS), `YARA_FEED_PUBLIC_KEY_B64` and `YARA_FEED_KEY_ID` in
`.env` or the secret store. The Brain verifies the detached Ed25519 signature
over the raw bundle before importing anything; a missing key, bad signature or
oversized bundle leaves the last good rules in place and the sync fails closed.
The publisher private key must never be placed on the Brain host.

```bash
curl -sk -H "Authorization: Bearer $TOKEN" \
  https://aegis.local/api/v1/yara/feeds/status
curl -sk -X POST -H "Authorization: Bearer $TOKEN" \
  https://aegis.local/api/v1/yara/feeds/sync
```

The UI shows feed state and rule provenance under YARA. Feed rules are marked
`managed` and cannot overwrite a local rule with the same name; removing a rule
from a later bundle deactivates it rather than deleting an operator's history.
Limits: 5,000 rules, 64 KiB per rule and an 8 MiB bundle by default. See
[YARA_FEEDS.md](YARA_FEEDS.md) for the bundle schema and key rotation.

## 11. Caddy in production

Caddy is suitable as the public TLS/reverse-proxy edge when `AEGIS_DOMAIN` is a
real FQDN, `ACME_EMAIL` is monitored, ports 80/443 are reachable and the mTLS
overlay is used for the agent API. It terminates TLS, applies the security
headers and proxies to the frontend/Brain; it is not an HA controller, a WAF or
a monitoring stack. Use multiple replicas behind an external load balancer for
HA, back up `caddy_data`/`caddy_config`, and alert on certificate expiry,
upstream health and 5xx rates. Validate a changed Caddyfile before reload:

```bash
docker run --rm -e AEGIS_DOMAIN=aegis.example.com -e ACME_EMAIL=ops@example.com \
  -v "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro" \
  caddy:2-alpine caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
```

## 12. Secret hygiene in a pilot workspace

`.env`, `.env.bak-*`, `secret.json`, `token.json`, `device.key` and similar
files are excluded from Git, but they are still live secrets on disk. Before
handing a pilot workspace to another operator or archiving it:

1. rotate `JWT_SECRET`, `AEGIS_API_KEY`, `AGENT_ENROLL_KEY`, `MASTER_KEY_B64`,
   database/Redis passwords and any OIDC client secret;
2. revoke enrolled agents and delete `secret.json`/`token.json`/device keys
   that are no longer needed;
3. remove `.env.bak-*` copies and any exported `docker inspect` output;
4. verify that the replacement `.env` is mode `0600` and that backups are
   encrypted with `BACKUP_PASSPHRASE`.

Never place the YARA feed private key, the manifest private key or a backup
passphrase in the Brain container or in a release bundle.

## 13. 5.0 operator additions

These procedures cover the 5.0 features. Where a feature lands through an open
PR, the evidence path is named and the live limits are stated instead of
assumed.

### 13.1 Kraken scenario profiles and scenarios

Kraken sensors are driven by closed YAML profiles, not by legacy environment
lists. The runner reads `SENSOR_PROFILE` (default `web-api`) and ignores
`SENSOR_PROTOCOLS`. Three profiles ship in `services/kraken/profiles/`:
`web-api.yaml`, `smb-ad.yaml`, `office-appliance.yaml`; a profile declares the
services, ports and protocol settings, and a service the profile omits stays
closed. Scenarios use the closed `scenario_version: 1` schema (for example
`services/kraken/scenarios/web-api-smoke.yaml`); the runner validates the file
before start, bounds `duration_s`, prints expected-vs-observed counts on a miss
and exits non-zero. The scheduled retention job deletes old attack rows and
captured samples while preserving evidence referenced by a lab run. List
endpoints declare pagination with `X-Total-Count`, `X-Page` and `X-Page-Size`
headers while the JSON body remains a list. `docker-compose.yml` passes
`SENSOR_PROFILE` to the sensors container from `KRAKEN_SENSOR_PROFILE`
(default `web-api`); set `KRAKEN_SENSOR_PROFILE=office-appliance` or `smb-ad`
when the honeypot overlay publishes those services (see
`services/kraken/README.md`). Evidence: `docs/benchmarks/5.0/kraken-lab.md`
(single-host; multi-host lab is design only).

### 13.2 Policy approval, dry-run and TTL

Policy rules are data in the Brain; providers are derived. The operator flow is
`propose -> approve -> dry-run -> apply -> rollback/expire`:

Canonical endpoints are `/api/v1/firewall/rules` (providers `aegis_agent`,
`nftables`, `pfsense`, `aws_sg`) and `/api/v1/dns/rules` (provider
`dns_sinkhole` only). Legacy `/api/v1/policy/*` routes stay as aliases.

1. `POST /api/v1/firewall/rules` or `POST /api/v1/dns/rules` creates a rule in
   `proposed` (permission `rules`: analyst or admin); `ttl_s` is mandatory and
   bounded 60..604800 seconds. DNS rules always use scope `both` and accept
   action `sinkhole` or `block` with selector `domain` or `domain_suffix`.
2. `POST /api/v1/{firewall|dns}/rules/{id}/approve` requires permission `manage`
   (admin).
3. `POST /api/v1/{firewall|dns}/rules/{id}/dry-run` returns the literal command
   or API call that would run; it changes nothing (permission `rules`).
4. `POST /api/v1/{firewall|dns}/rules/{id}/apply` requires `manage` (admin) and
   an approved (or retryable failed) rule; applying before approval is a 409.
   `expires_at` is set when apply starts.
5. `POST /api/v1/{firewall|dns}/rules/{id}/rollback` uses the stored rollback
   token and works after a failed apply. The expiry loop runs every 15 s and
   rolls back due rules; an unreachable device leaves the rule in
   `pending_rollback` until the device confirms, never falsely `expired`.

`POLICY_PROTECTED_CIDRS` protects the Brain management address and operator
source ranges; a block overlapping them is rejected at validation.
`POLICY_SHARED_INFRA_CIDRS` refuses blocks overlapping shared resolver/CDN
ranges; a bare ASN block needs the audited `force_shared_ip=true` override.
Providers: `nftables` (Brain host), `pfsense` and `aws_sg` (mocked contract
tests only; live endpoints/credentials are operator input), `dns_sinkhole`
(dnsmasq; actions `sinkhole` and `block`), and `aegis_agent` (device applier
over the command channel). DNS `sinkhole` writes
`address=/<domain>/<v4|v6>` (defaults `0.0.0.0` / `::`); DNS `block` writes
`local=/<domain>/` so dnsmasq answers NXDOMAIN for the domain and its
subdomains. Firewall targets for `aegis_agent` are shown with their enrolled
hostname, OS, group and IP from `GET /api/v1/firewall/targets`; observed flows
include `agent_hostname` for the same reason.
Console: two pages in sidebar MANAGE: **Firewall** (route `firewall`) and
**DNS** (route `dns`). Both expose the same propose -> approve -> dry-run ->
apply -> rollback flow, dry-run output, per-device delivery status (agent UUIDs
resolved to hostnames) and observed flows/DNS names with rule prefill.
Proposing and dry-run need `rules` (analyst/admin); approve/apply/rollback
need `manage` (admin). See `docs/benchmarks/5.0/network-policy.md` §2.8/§2.9
for fields and permissions.
Evidence: `docs/benchmarks/5.0/network-policy.md` (WS-N PR #37); live
device apply on Linux and Windows is recorded in §2.6, while pfSense/AWS
remain mocked contract tests.

### 13.3 New 5.0 metrics

- Policy: `aegis_policy_transitions_total{to}`, `aegis_policy_rules_expired_total{provider}`,
  `aegis_policy_rules_pending_rollback`, `aegis_policy_pending`.
- Capture: `aegis_capture_sessions_active`, `aegis_capture_bytes_written_total`,
  `aegis_capture_sessions_refused_total{reason}`.
- Flow: `aegis_flow_events_emitted_total`, `aegis_flow_evicted_total`,
  `aegis_flow_sampled_total`, `aegis_flow_dropped_total{reason}`,
  `aegis_flow_dns_orphan_total`, `aegis_flow_dns_sampled_total`.
- NetFlow/IPFIX collector (design): `aegis_netflow_dropped_total{reason}`,
  `aegis_netflow_duplicates_total`.
- Retention: `aegis_retention_runs_total{outcome}` (lease holder/fallback).

Metric names and label sets are frozen once shipped; see
`docs/benchmarks/5.0/flow-capture.md` §5 and `docs/benchmarks/5.0/network-policy.md`.

### 13.4 The two soak modes

Both are internal test harnesses, not product components and not customer
install steps.

| Mode | Command | Use |
|---|---|---|
| Short pilot soak | `python scripts/pilot_soak.py --agents 10 --duration 300 --base http://127.0.0.1:8000` | Synthetic agents against a live stack for a bounded window; smoke/load check. `scripts/load_limits.sh` wraps it and captures `docker stats` before/after. |
| Formal endurance soak | `python scripts/soak_7d.py --agents 20 --duration 7d --base http://127.0.0.1:8000 --out-dir dist/soak` | Duration test for leaks, queues, retries and nightly jobs; daily evidence, gap detection and sleep guard. The seven-day duration is not compressed; a shorter run is only a smoke test. |

Use a disposable database or remove `soak-*` agents afterwards. The 4.3
seven-day soak was deferred by decision; see
[`PRODUCTION_VALIDATION.md`](PRODUCTION_VALIDATION.md).

### 13.5 Packet capture session (operator side)

A capture is a bounded session, not a continuous mode. Request/stop/download
require the `triage` permission (analyst or admin); reading sessions needs any
authenticated account. It needs one named device and a reason of at least 8
characters; every transition is audited and download records `capture.download`.
Only one session may be `running` per device.

- Start: `POST /api/v1/capture/sessions` with the agent id, reason and caps;
  stop: `POST /api/v1/capture/sessions/{id}/stop`; status:
  `GET /api/v1/capture/sessions/{id}`; list: `GET /api/v1/capture/sessions`.
  Legacy `/api/v1/policy/capture/sessions*` routes remain aliases.
- Agent upload: after a session ends (cap, stop or duration), the enrolled
  agent POSTs the pcap as multipart field `file` to
  `POST /api/v1/capture/sessions/{id}/upload` with its device identity. On a
  confirmed 2xx the agent deletes its local copy; failed uploads retry with
  backoff while the local retention window is active.
- Download: `GET /api/v1/capture/sessions/{id}/download` returns the stored
  pcap as an attachment for analyst/admin and writes an audit row. The
  **Packet Capture** page (route `capture`) shows enrolled hostnames in the
  endpoint selector, offers download on completed sessions, and can open with
  an endpoint preselected from the fleet list or from a flow row on the
  Firewall/DNS pages.
- Three caps, first reached ends the capture: **300 s**, **64 MiB**, **100 000
  packets**. The device refuses to start when its spool filesystem is >= 85%
  full or has less than 2× the byte cap free (router floor 128 MiB).
- Storage: pcap ring buffer in the device spool directory; one upload over the
  authenticated channel when a session ends; the Brain stores it under
  the capture-session record and deletes the device copy after confirmed
  upload. The Brain copy expires after **7 days** by default (configurable
  1–30 days); a session that is never collected still expires and is deleted.
- Never decrypted or content-inspected; chain-of-custody is **not** claimed.
  Brain upload/download and agent multipart upload are covered by
  unit/integration tests; live packet capture from an enrolled Linux agent is
  still named open in `docs/benchmarks/5.0/network-policy.md`.

### 13.6 Incident: a firewall rule was applied to the wrong scope

Do this immediately; do not wait for TTL expiry.

1. **See which devices hold the rule.** `GET /api/v1/policy/rules/{id}` shows
   the rule state; `GET /api/v1/policy/rules/{id}/devices` returns per-device
   `pending | applied | failed | pending_rollback | expired`, the applied
   ruleset hash and `confirmed_at`. `GET /api/v1/policy/rules` lists all rules;
   the audit trail is in `policy_transitions` (actor, before/after, provider
   response).
2. **Roll back through the Brain.** `POST /api/v1/policy/rules/{id}/rollback`
   uses the stored rollback token. If a device is offline, the rule moves to
   `pending_rollback` and the rollback command is queued; the expiry loop
   retries every 15 s. Watch `aegis_policy_rules_pending_rollback` and
   `aegis_policy_transitions_total`.
3. **Roll back locally on a device the Brain cannot reach.** On Linux, list
   only the Aegis table and delete the matching handle; never flush the table:
   `nft -a list table inet aegis` then
   `nft delete rule inet aegis enforce handle <n>` (the rule comment carries the
   `policy_id`). On Windows, delete by name and verify absence:
   `netsh advfirewall firewall delete rule name=Aegis-<policy_id>` then
   `netsh advfirewall firewall show rule name=Aegis-<policy_id>`. The device
   keeps the operator's ruleset if the Brain is unreachable (fail-open, counted
   by `aegis_policy_pending`).
4. **Verify and record.** Confirm the blocked test address is reachable again
   (or the sinkhole answer is gone), confirm the device row is `rolled_back` or
   `expired`, and attach the audit rows and ruleset hash to the incident.
   If a rule was applied to the wrong scope because of a shared-IP override,
   review `force_shared_ip` and the protected/shared CIDR settings before the
   next apply. Evidence and provider limits: `docs/benchmarks/5.0/network-policy.md`.

### 13.7 Honeytoken decoys: indexer exclusion, FIM and uninstall

- **Windows Search exclusion (H2).** The elevated Windows agent writes each
  installed decoy path into the Windows Search policy key
  `HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search\PreventIndexingCertainPaths`
  as a `REG_SZ` value whose name and data are the decoy path. Retire, remove and
  uninstall cleanup delete only that value. Do not add decoy paths to an
  indexing inclusion list.
- **FIM exclusion (H5).** The agent passes decoy paths to the FIM monitor's
  exclusion predicate (`SetExclude` / `Manager.IsDecoyPath`). A decoy that is
  listed in `agents.meta["fim_watchlist"]` is skipped: no baseline hash and no
  `FILE_MODIFIED` event. Keep watchlist paths on operator data, not on
  `Desktop`/`Documents` that contain decoys.
- **Uninstall cleanup (H5).** Installed decoys are recorded in
  `<identity dir>/honeytokens.json`. Before uninstall, the CLI hook
  `aegis-agent -cleanup-decoys -home <identity dir>` removes only files that
  still contain the matching `# canary_id:` marker, deletes their Windows
  Search policy values, and keeps/rewrites any non-decoy entry with a warning.
  It is called by `deploy/mdm/Uninstall-Aegis.ps1` before `msiexec /x`, by the
  MSI `CleanupDecoys` custom action before `RemoveFiles` (skipped on major
  upgrade), and by the Debian `prerm` with `/var/lib/aegis-agent`. Retire the
  Brain registry rows first (`POST /api/v1/honeytoken/files/{canary_id}/retire`)
  so they are marked `retired`; rows are never deleted. If an uninstall skips
  the API, the next inventory marks missing files `lost`.
- **Live evidence:** `docs/benchmarks/5.0/honeytoken-mechanisms.md` §2.4–2.5
  (Linux compose read → alert → auto-containment in 0.263 s; rule applied and
  removed by policy id). The Windows Search HKLM write and a full clean-host
  MSI uninstall with a decoy present are not yet measured live.

## 14. 5.0 Advanced profiles: Time Machine, air-gapped and tactical

### 14.1 Time Machine and time-scoped AI context

- `GET /api/v1/time-machine` (`at`, `minutes` 1–1440 default 30, `limit`
  1–500, optional `sources`) returns a read-only replay of the closed window
  `[at - minutes, at]` with window bounds, per-source totals and window events.
  An invalid or future `at` (beyond 5 minutes of skew) returns HTTP 422.
- The replay is not a snapshot of historical field values: `is_resolved`,
  `status` and other current columns show the live database row. No rollback
  or database migration is involved.
- In the UI, **Time Machine** (under INVESTIGATE) lets the operator choose the
  point in time and preceding window, inspect an event, and use **Ask AI about
  this window**. AI Chat sends `context_at` and `context_minutes` (1–1440) on
  `POST /api/v1/ai/chat`; the context is read-only for the same closed window,
  carries `window_start`/`window_end`, and is audited. Open evidence:
  `docs/benchmarks/5.0/advanced-profiles.md`.

### 14.2 Air-gapped Compose bundle

On a connected host that already has the built or pulled images, seal the
Compose project's images:

```bash
deploy/airgap/offline-images.sh save /media/transfer/aegis-offline-images.tar.gz \
  --project aegis
# add --with-kraken to include Kraken services
```

Copy the archive with its `.sha256` and `.images.txt` sidecars to the target,
then verify, load and start without registry access:

```bash
deploy/airgap/offline-images.sh verify /path/to/aegis-offline-images.tar.gz
deploy/airgap/offline-images.sh load   /path/to/aegis-offline-images.tar.gz
docker compose -p aegis --env-file .env up -d --no-build --pull never
```

The helper refuses to save a missing image, rejects a SHA-256 mismatch before
loading and verifies every declared reference after loading. It does not sign
images; provenance stays with the image build/signing pipeline. Run the target
on an internal network with no default route for the application containers.
Full steps, measured drill and limits (four-image lab subset, localhost
HTTP/gateway, packages not embedding OCI images):
[`docs/AIRGAPPED_TACTICAL.md`](AIRGAPPED_TACTICAL.md).

### 14.3 Tactical store-and-forward

- Use the endpoint agent in `unified` profile on the edge node; the encrypted
  outbox spool is `/var/lib/aegis-agent/spool/events.spool` (cap
  `SpoolMaxBytes`, 50 MiB default). When Brain is unreachable, telemetry is
  held by the outbox and replayed when Brain returns; heartbeat sensor fields
  report `outbox_spooled`, `outbox_replayed`, `outbox_sent`,
  `outbox_dropped` and `outbox_corrupted`.
- Measured lab drill (2026-12-23): Brain stopped while the agent stayed
  running for 14 s; telemetry count stayed 59, spool held 4,411 bytes; after
  Brain restarted healthy, telemetry count reached 79, spool cleared to 0 and
  7 replayed samples carried timestamps inside the outage window. Limits:
  only Brain was restarted, not the agent; spool cap/field link/battery were
  not tested. Raw output: `docs/benchmarks/5.0/raw/advanced-profiles-2026-12-23/tactical.txt`.
