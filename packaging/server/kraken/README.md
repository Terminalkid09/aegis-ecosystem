# Kraken server bundle

**Download:** `kraken_<version>_amd64.deb` (Linux) or
`kraken-server-<version>-x64.msi` (Windows). Platform: Linux server with Docker
Engine/Compose, or Windows server with Docker Desktop.

This is the **complete Kraken service only**: deception app, sensors, sandbox
broker, RDP endpoint, private PostgreSQL and private Redis. It is the right
package when Kraken runs on its own or you attach it to an existing Aegis host.
It does **not** install Aegis.

## Included

- Kraken FastAPI app and UI with its own login, users, session scope and database.
- Six sensor types (SSH, HTTP, FTP, Telnet, SMB, RDP) behind the selected
  `profiles/*.yaml`; sensors are **internal by default**.
- Sandbox broker and lifecycle controller: they reach Docker only through the
  narrow `aegis-kraken-socket-proxy` allowlisted API; the proxy is the only
  component that mounts the host Docker socket, non-root, read-only and
  capability-dropped. The broker creates ephemeral isolated sandboxes.
- Private PostgreSQL and Redis; no published database ports.
- `kraken.service` and `aegisctl` on the machine `PATH`.
- The join helper (`kraken-join.sh`): if Aegis is present, `sudo aegisctl join`
  wires the shared network, delegated SSO and signed outbox ingest.

## Not included

- Aegis Brain, dashboard, identity provider or Aegis database.
- The shared Prometheus/Grafana/Alertmanager stack (only `aegis-suite` ships it).
- CAPEv2, Windows VM images or a KVM host — use the separate `aegis-cape`
  bundle or point `aegisctl configure kraken --cape-url ...` at an existing host.
- Prebuilt OCI images in the standard package: the first start builds them
  from source. The offline variant (`kraken-offline_<version>_amd64.deb` or
  `kraken-server-<version>-offline-x64.msi`) embeds a verified OCI archive and
  starts with `--no-build --pull never`.
- Automatic host firewall rules. Honeypot exposure is an explicit overlay and
  is lab-only; do not expose sensors without a dedicated VLAN and egress filters.

## Optional S3 object storage

Kraken can keep file-analysis objects in a local directory (default) or in an
S3-compatible bucket. Set these variables in `/etc/aegis/kraken.env`; the
packaged Compose file passes them to `aegis-kraken` and `aegis-kraken-backup`
without storing values in the package. On Windows standalone Kraken, set the
same `KRAKEN_OBJECT_STORE_*` keys in `kraken.env` (created by
`configure-server.ps1`); the suite edition keeps Kraken on the local backend.
Keep access keys and the secret key only in the root-owned env file (mode
`0600`) or the ACL-restricted Windows env file, never in the repository or a
Compose override.

| Variable in `/etc/aegis/kraken.env` | Default | Purpose |
|---|---|---|
| `KRAKEN_OBJECT_STORE_BACKEND` | `local` | `local` or `s3` |
| `KRAKEN_OBJECT_STORE_S3_BUCKET` | empty | Bucket name; required when backend is `s3` |
| `KRAKEN_OBJECT_STORE_S3_PREFIX` | `kraken-samples` | Object key prefix |
| `KRAKEN_OBJECT_STORE_S3_ENDPOINT` | empty | Custom S3 endpoint (MinIO, Ceph); empty uses AWS |
| `KRAKEN_OBJECT_STORE_S3_ACCESS_KEY` | empty | Access key; empty uses the instance profile |
| `KRAKEN_OBJECT_STORE_S3_SECRET_KEY` | empty | Secret key; never commit or print it |
| `KRAKEN_OBJECT_STORE_S3_REGION` | empty | Region for signature v4 |
| `KRAKEN_OBJECT_STORE_S3_USE_SSL` | `true` | TLS for the S3 endpoint |

## Backup service and RPO status

`aegis-kraken-backup` runs the daily encrypted backup (PostgreSQL, config,
local storage and, when enabled, S3) and writes
`/backups/kraken_backup_status.json`. The passphrase file is generated once at
`/opt/aegis/kraken/secrets/backup_passphrase` (root `0400`) by `postinst`; keep
it outside the backup bundle and back it up separately. The API mounts the
backup volume read-only at `/backups` and reads the status file (`0640`, group
`AEGIS_KRAKEN_UID`, default `1000`) through `GET /api/v1/ops/backup-status` and
`BACKUP_RPO_SECONDS` (default `86400`). Tune retention and RPO with
`KRAKEN_BACKUP_RETENTION_DAYS` and `KRAKEN_BACKUP_RPO_SECONDS` in
`/etc/aegis/kraken.env`. The package does not measure a production RPO; verify
the status endpoint after the first backup run on the target host.

## Managed QEMU/KVM runtime overlay

The base package compose keeps dynamic analysis fail-closed and does not
expose `/dev/kvm`. On a Linux host with KVM, an approved golden image and
manifest (see `docs/KRAKEN_VM_RUNTIME.md`), copy them to
`/var/lib/kraken/native-vm-base/` and start with:

```bash
sudo KRAKEN_KVM_GID=$(stat -c %g /dev/kvm) docker compose \
  --env-file /etc/aegis/kraken.env \
  -f docker-compose.yml -f docker-compose.native-vm.yml up -d
```

The overlay adds only `/dev/kvm`, the matching KVM group, a read-only golden
mount and a named work volume; the base compose remains unchanged without it.
`docker compose ... --profile native-vm-gate run --rm aegis-kraken-native-vm-gate`
runs the container-side provider gate and writes evidence to
`/var/lib/kraken/native-vm-evidence/`.

## RDP endpoint isolation

`aegis-kraken-rdp` runs with `cap_drop: ALL`, `no-new-privileges:true` and only
the capabilities required by xrdp session management: `CHOWN`, `DAC_OVERRIDE`,
`FOWNER`, `KILL`, `SETGID`, `SETUID`. It has no host bind mounts.

## Install and start

```bash
sudo apt install ./kraken_5.0.0_amd64.deb
sudo aegisctl start kraken
sudo aegisctl setup-token kraken
aegisctl status kraken
```

Open `http://127.0.0.1:8001`, paste the one-time token and create the first
administrator with a password of at least 12 characters. The login page shows
the exact server command (`docker exec aegis-kraken python
scripts/create_admin.py --setup-token`) when no active token exists.

On Windows install `kraken-server-<version>-x64.msi` as administrator with
Docker Desktop running, start it with `aegisctl start`, then run
`aegisctl setup-token kraken` and use the token in the UI. The standalone Kraken
UI listens on `http://127.0.0.1:8001` by default (`KRAKEN_PORT_EXTERNAL`); the
app creates its own administrator through its first-run flow. There is no
default password.

## Join Aegis and CAPEv2

When both `aegis` and `kraken` are installed on one host, run `sudo aegisctl join`
to align secrets, attach `aegis_shared` and route Kraken under `/kraken/` on the
Aegis Caddy edge. `aegisctl join` is idempotent and never edits Aegis rules,
users or unrelated settings.

CAPEv2 stays outside this package. See
[docs/KRAKEN_DETONATION.md](../../../docs/KRAKEN_DETONATION.md) and the
[`aegis-cape` bundle README](../../cape/README.md).

## Documentation

- [Full Kraken README](../../../services/kraken/README.md)
- [Server package reference](../README.md) · [CLI](../../../docs/AEGISCTL_CLI.md)
- [Architecture](../../../docs/ARCHITECTURE.md) · [operations](../../../docs/OPERATIONS.md)
- [Diagrams](../../../docs/diagrams/README.md) · [demo screenshots](../../../docs/assets/demo/README.md)
