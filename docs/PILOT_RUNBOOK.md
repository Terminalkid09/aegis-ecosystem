# Pilot runbook — Aegis on-premise (≤100 agents, Phase 9)

Validated on: **Windows 11** (elevated ETW, 95 events), **Ubuntu 24.04 WSL2**
(eBPF full, BTF available) and **Debian 12 container** (eBPF build+test). **Not
validated** (declared): Windows Server 2022/2025, RHEL 9, and eBPF on kernel 5.14
without BTF — these require a dedicated lab before compatibility is claimed.
Requirements: Docker + Compose v2, Python 3.15+, free
`POSTGRES_PORT=5444` / `REDIS_PORT_EXTERNAL=6388`, a strong
`BACKUP_PASSPHRASE` (≥32 characters), and `AEGIS_TENANT` unset for production.

## 1. Clean installation

### Windows 11 (lab)

```powershell
Copy-Item .env.example .env  # fill every replace-with-*
.\install.ps1 lab
docker compose ps  # Brain healthy, Caddy healthy
Invoke-WebRequest http://localhost:8000/health/live -UseBasicParsing
```

### Ubuntu 24.04 / Debian 12 (lab)

```bash
cp .env.example .env
./install.sh lab
docker compose ps
curl -sk http://localhost:8000/health/live
# eBPF check:
docker run --privileged -v $PWD/aegis-ebpf:/src debian:bookworm-slim bash /src/test-ebpf.sh  # EBPF_TEST_PASS
```

Common checks: `GET /health/live` → `{"status":"alive"}`,
`GET /audit/logs?exclude_test=true` → `[]` on a fresh install,
`GET /audit/logs?include_test=true` shows only `is_test=true` records.

### Enrollment token end-to-end

In **Deployment Manager**, create an **AegisAgent (unified)** token and choose
`full`, `sensor` or `endpoint`. The token is short-lived and single-use; it is
still one agent and one enrollment. On Windows, the generated command requires
elevated PowerShell and creates an automatic service with restart-on-crash. On
Linux, it requires root and creates a systemd unit with `systemctl enable --now`;
both paths fail explicitly when the runtime is missing.

The target must keep outbound TLS access to Aegis to download the artifact,
enroll and heartbeat. The UI no longer offers SSH/WinRM or an offline-only
checkbox: copy the one-liner to the target; there is no remote shell. The local
endpoint dashboard is not a distributable artifact.

**Throughput di enrollment.** `/enroll` accetta 10 richieste al minuto per IP
sorgente (`@limiter.limit`, slowapi). È un limite anti brute-force sulla enroll
key: non va alzato per comodità. Un pilot si arruola in batch sequenziali, da
pochi host alla volta. L'agente Go ritenta da solo i 429 per circa 17 s, quindi
un burst modesto rientra; se l'enroll fallisce comunque, su Windows il servizio
`AegisAgent` esaurisce i tre restart previsti e resta fermo, e va avviato a mano
con `Start-Service AegisAgent` (su Linux `Restart=always` lo recupera da solo).
Il retry che rispetta `Retry-After`/`X-RateLimit-Reset` è pianificato per la 4.4.

## 2. Pilot (prod overlay + mTLS)

```bash
./install.sh pilot  # requires .env without placeholders, fail-fast if BACKUP_PASSPHRASE is missing
# Manual equivalent:
docker compose -f docker-compose.yml -f docker-compose.prod.yml -f docker-compose.mtls.yml up -d --build
```

The Brain refuses to start when `ENTERPRISE_STRICT=true` and `MTLS_MODE !=
required` (fail-closed).

## 3. PKI bootstrap (one-time)

```bash
docker compose exec aegis-brain python -m app.services.pki --dir /app/pki
# Distribute AEGIS_MANIFEST_PUBKEY to agents (env/GPO/Intune)
docker compose exec aegis-brain cat /app/pki/ca.crt > /tmp/ca.crt  # for Caddy :8443
```

The `pki_data` volume is persistent and included in GPG backups.

## 4. Enrollment + mTLS

```bash
# Create a token (admin)
curl -sk -H "Authorization: Bearer $JWT" -X POST http://localhost:8000/api/v1/deploy/token -d '{"label":"pilot"}'
# Agent: generate a local key + CSR (CN=agent_id), POST /enroll/csr → certificate
# Verify:
curl -sk http://localhost:8000/api/v1/enroll/ca.crt
curl -sk -H "Authorization: Bearer $AGENT" -H "X-Agent-Id: $ID" http://localhost:8000/api/v1/telemetry/heartbeat -d '{}'
# Without a certificate when MTLS_MODE=required → 401; valid cert → 200; wrong CA → 401
```

## 5. Renewal

The certificate expires after `PKI_DEVICE_TTL_DAYS` (825 days). The agent renews
automatically at `RENEW_DAYS=30` before expiry (new CSR, same or new key).
Verify:

```bash
openssl x509 -in device.crt -noout -dates
# Force renewal: rm device.crt && restart agent -> bootstrap
```

## 6. Revocation

```bash
curl -sk -H "Authorization: Bearer $JWT" -X POST http://localhost:8000/api/v1/enroll/agents/$ID/revoke -d '{"reason":"compromised"}'
# Every later agent call → 401/403; re-enroll → 403 (manual re-admission only:
# DELETE FROM revoked_certs + rm revoked.txt entry + audit)
```

## 7. Update / rollback

```bash
curl -sk -H "Authorization: Bearer $JWT" -X POST http://localhost:8000/api/v1/deploy/update-command -d '{"agent_id":"'$ID'","version":"latest"}'
# The agent verifies HMAC + Ed25519 manifest (required in pilot), stages in
# update.pending/, acks ok/failed, and applies on restart.
# Rollback: send the previous version again.
```

## 8. Offline / restart / uninstall

- Offline: 50 MB agent spool, ordered replay when connectivity returns.
- Brain restart: Redis dedup survives (24 h TTL), gaps are counted in
  `/telemetry/stats`.
- Windows uninstall: uninstall the endpoint MSI (`msiexec /x aegis-agent-<version>-x64.msi`);
  it stops and removes the `AegisAgent` service and keeps `C:\ProgramData\Aegis`
  unless the operator removes it. `deploy/mdm/Uninstall-Aegis.ps1` wraps this.
- Linux uninstall: `sudo apt remove aegis-agent` (or the RPM/OPKG equivalent);
  it stops and removes `aegis-agent.service` and keeps `/var/lib/aegis-agent`
  for re-enrollment or explicit cleanup.

## 9. Certificate errors

- `401 with device certificate: possible REVOCATION or expiry` → check
  `GET /enroll/agents/$ID/certificate-status`.
- `401 Invalid client certificate: CN mismatch` → header spoofing or agent_id
  mismatch.
- `503 PKI unavailable` → `pki_data` unreadable (fail-closed).

## 10. Backup / restore before purge/upgrade

```bash
docker compose --profile backup up -d aegis-backup  # every 6 h, 7-day retention, GPG MDC, BACKUP_PASSPHRASE required in prod
docker compose exec aegis-backup ls -lh /backups
I_CONFIRM_RESTORE=yes ./scripts/restore-db.sh /backups/aegis_db_<ts>.sql.gz.gpg aegis_restore_test
# Tamper: a bit flip makes GPG MDC reject the file before psql (tested in CI with a disposable container)
I_CONFIRM_RESTORE=yes BACKUP_PASSPHRASE=... ./scripts/restore-pki.sh /backups/aegis_pki_<ts>.tar.gpg /tmp/restore-pki  # PKI
```

## 11. Seven-day metric collection (before declaring the pilot stable)

```bash
# Daily for 7 days: save stats + top 5 agents + DB size
for d in {1..7}; do
  curl -sk -H "Authorization: Bearer $JWT" http://localhost:8000/api/v1/telemetry/stats | tee stats-$d.json
  curl -sk http://localhost:8000/api/v1/audit/logs?exclude_test=true | jq length
  docker exec aegis-postgres psql -U postgres -d aegis -c "SELECT pg_size_pretty(pg_database_size('aegis'));"
  python scripts/benchmark.py --agents 100 --events 10 | tee bench-$d.log
  sleep 86400
done
# Pilot acceptance: p99 ingestion <100 ms, 0 unexplained gaps, DB growth <20 MB/day per 100 hosts, 0 lost revocations after reboot
```

Do not move to 1,000 agents before running `scripts/benchmark.py --agents 1000
--events 10`, verifying DB <5 GB and p99 <1 s on pilot hardware (2 vCPU/4 GB),
and testing RHEL/kernel 5.14 in a dedicated lab.

## 12. 5.0 pilot additions

Full procedures are in [`OPERATIONS.md`](OPERATIONS.md) §13; this is the pilot
checklist.

- **Kraken scenario profiles:** select the sensor profile with
  `SENSOR_PROFILE` (`web-api` default, `smb-ad`, `office-appliance`); legacy
  `SENSOR_PROTOCOLS` is ignored. Run a bounded scenario such as
  `services/kraken/scenarios/web-api-smoke.yaml`; a miss prints expected vs
  observed counts and exits non-zero. Compose passes `SENSOR_PROFILE` from
  `KRAKEN_SENSOR_PROFILE` (default `web-api`).
- **Policy approval:** create a rule (`proposed`), approve as admin, run
  `POST /api/v1/policy/rules/{id}/dry-run` and read the literal command, then
  `apply`. `ttl_s` is mandatory (60..604800 s); expiry rolls back automatically
  and an unreachable device stays `pending_rollback`. Check
  `GET /api/v1/policy/rules/{id}/devices` before telling anyone a block is live.
- **New metrics:** `aegis_policy_*`, `aegis_capture_*`, `aegis_flow_*`,
  `aegis_netflow_*` (design) and `aegis_retention_runs_total{outcome}`; see
  OPERATIONS §13.3.
- **Two soak modes:** short `scripts/pilot_soak.py` for a bounded smoke/load
  window; formal `scripts/soak_7d.py` for the uncompressed seven-day endurance
  run with daily evidence and gap detection. Both are internal harnesses, not
  customer install steps.
- **Wrong-scope firewall rule:** follow OPERATIONS §13.6: inspect
  `/api/v1/policy/rules/{id}/devices`, roll back through the Brain, and if the
  device is unreachable delete only the matching rule locally (`nft -a list
  table inet aegis` + handle delete on Linux; `netsh advfirewall firewall
  delete rule name=Aegis-<policy_id>` on Windows). Never flush the table.
- **Packet capture session:** `POST /api/v1/policy/capture/sessions` with the
  `deploy` permission, one device and a reason; caps are 300 s, 64 MiB and
  100 000 packets, first reached wins; the file uploads once and expires after
  7 days by default (1–30 days). It is not decrypted and has no chain of
  custody. Live capture from an enrolled agent is still open in the WS-N
  evidence.
- **Evidence:** `docs/benchmarks/5.0/network-policy.md` (WS-N PR #37),
  `docs/benchmarks/5.0/kraken-lab.md` (WS-K PR #39),
  [`benchmarks/5.0/flow-capture.md`](benchmarks/5.0/flow-capture.md) and
  [`benchmarks/5.0/index.md`](benchmarks/5.0/index.md).
