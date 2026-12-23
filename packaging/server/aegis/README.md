# Aegis server bundle

**Download:** `aegis_<version>_amd64.deb` (Linux) or
`aegis-server-<version>-x64.msi` (Windows). Platform: Linux server with Docker
Engine/Compose, or Windows server with Docker Desktop.

This is the **complete Aegis server only**: Aegis Brain, the React dashboard,
PostgreSQL, Redis, Caddy and the backup helpers. It is the right package when
you do not run Kraken on this host. `aegis` is not "backend only": the
dashboard is included.

## Included

- Aegis Brain (`aegis-brain`) and frontend (`frontend`) sources and Compose file.
- Private PostgreSQL and Redis containers with persistent volumes.
- Caddy HTTPS edge using the internal CA by default (`AEGIS_DOMAIN=aegis.local`)
  or ACME for a public FQDN.
- `aegis.service` / `aegis-monitoring` are not part of this package; the unit
  is `aegis.service`. `aegisctl` is installed in the machine `PATH`.
- The idempotent join helper (`aegis-join.sh`): if Kraken is installed later,
  `sudo aegisctl join` wires shared network, SSO and signed ingest.

## Not included

- Kraken (sensors, sandbox broker, deception UI) — install `kraken` or use
  `aegis-suite`.
- The shared Prometheus/Grafana/Alertmanager stack — that belongs to
  `aegis-suite`; this package keeps the optional observability profile.
- The endpoint agent. Install `aegis-agent` separately on each endpoint.
- CAPEv2, a Windows ISO or a KVM host — use the separate `aegis-cape` bundle.
- Prebuilt OCI images in the standard package: the first start builds them
  from source and needs access to the Python/Node registries. The offline variant
  (`aegis-offline_<version>_amd64.deb` or `aegis-server-<version>-offline-x64.msi`)
  embeds a verified OCI archive and starts with `--no-build --pull never`.

## Install and first start

```bash
sudo apt install ./aegis_5.0.0_amd64.deb
sudo aegisctl start aegis
sudo aegisctl setup-token aegis   # create the first administrator; no default password
aegisctl url aegis
```

On Windows run the MSI with an administrator account, then use `aegisctl` from
a new terminal. Docker Desktop must be running; the stack starts at login.

The dashboard listens on `http://localhost:3000` by default (`AEGIS_UI_PORT`
changes it; the package picks the first free port in `3000-3099`). The API is
on `http://localhost:8000`; Caddy exposes `https://aegis.local` in the lab.
Configure the public FQDN, ACME email and port with `aegisctl configure --help`.

## Operations and limits

Use `aegisctl status`, `aegisctl ps`, `aegisctl logs aegis -f`, `aegisctl doctor`
and `aegisctl update --check`. This is a single-host Compose deployment; for
HA limits see [docs/HA.md](../../../docs/HA.md). Read
[docs/AEGISCTL_CLI.md](../../../docs/AEGISCTL_CLI.md) and
[docs/PACKAGING.md](../../../docs/PACKAGING.md) before an upgrade.

## Documentation

- [Server package reference](../README.md)
- [Architecture](../../../docs/ARCHITECTURE.md) · [operations](../../../docs/OPERATIONS.md) · [secrets](../../../docs/SECRETS.md)
- [AI Chat](../../../docs/AI.md) · [network policy](../../../docs/benchmarks/5.0/network-policy.md)
- [Brain README](../../../aegis-brain/README.md) · [console README](../../../frontend/README.md)
