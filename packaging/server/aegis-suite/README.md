# Aegis Suite bundle

**Downloads:** `aegis-suite_<version>_all.deb` (Linux metapackage),
`aegis-suite-<version>.tar.gz` (one-file Linux pilot bundle) or
`aegis-suite-<version>-x64.msi` (combined Windows server). Platform: Linux
server with Docker Engine/Compose, or Windows server with Docker Desktop.

This is the **combined deployment**: Aegis plus Kraken, wired together, with
one shared single-node monitoring stack. The Linux metapackage depends on the
complete `aegis` and `kraken` packages, so their databases, Redis instances,
secrets and upgrades remain independent.

## Included

- Everything in the `aegis` and `kraken` bundles (Brain, console, PostgreSQL,
  Redis, Caddy, Kraken app/sensors/broker/RDP and its private stores).
- Shared monitoring: one Prometheus scraping Brain and Kraken over
  `aegis_shared`, one Grafana with both dashboards and one Alertmanager. All
  bind `127.0.0.1` by default; configure via `aegisctl configure monitoring`.
- Integration wiring: shared network, `KRAKEN_SSO_SECRET`,
  `KRAKEN_INGEST_SECRET`, `KRAKEN_INGEST_URL=http://aegis-brain:8000` and the
  `/kraken/` route on the Aegis Caddy edge. `sudo aegisctl join` repeats it.
- Linux one-file bundle: the three `.deb` files, checksums, `install.sh`,
  `AEGISCTL_CLI.md`, `MONITORING.md` and the endpoint agent artifacts for
  convenience. `install.sh` installs the **server** debs only.

## Not included

- Endpoint agent installation: the bundled agent files are for endpoints and
  are not installed on the server; provision a one-time enrollment token.
- CAPEv2, a Windows ISO or a KVM host — CAPEv2 is a separate `aegis-cape`
  bundle. Prebuilt OCI images are not in the standard bundle (images build on
  first start); the offline bundle (`aegis-suite-<version>-offline.tar.gz`) and
  offline variants (`aegis-suite-offline_<version>_all.deb`,
  `aegis-suite-<version>-offline-x64.msi`) embed a verified archive and run with
  `--no-build --pull never`.
- HA cluster or multi-host PostgreSQL/Redis failover. Monitoring is a
  single-node stack, not an HA observability platform.

## Install and first start

Linux, one-file pilot bundle:

```bash
tar -xzf aegis-suite-5.0.0.tar.gz
sudo ./aegis-suite-5.0.0/install.sh
aegisctl url
sudo aegisctl setup-token aegis
```

Or install the three debs with apt. On Windows install
`aegis-suite-<version>-x64.msi` as administrator with Docker Desktop running;
the combined MSI includes both stacks and the monitoring component. Use
`sudo aegisctl start` (all installed components) or select one
(`aegisctl start aegis`, `kraken`, `monitoring`). See
[docs/MONITORING.md](../../../docs/MONITORING.md) for monitoring bind addresses,
Grafana URL, ports and credentials.

## Operations and limits

Use `aegisctl status`, `aegisctl doctor`, `aegisctl logs`, `aegisctl url` and
`aegisctl update --check`. The first start builds images from source and can
take several minutes. Prometheus does not backfill historical data; Alertmanager
drops notifications until a receiver is configured. Read
[docs/OPERATIONS.md](../../../docs/OPERATIONS.md),
[docs/HA.md](../../../docs/HA.md) and [docs/AEGISCTL_CLI.md](../../../docs/AEGISCTL_CLI.md).

## Documentation

- [Server package reference](../README.md)
- [Monitoring](../../../docs/MONITORING.md) · [CLI](../../../docs/AEGISCTL_CLI.md)
- [Architecture](../../../docs/ARCHITECTURE.md) · [diagrams](../../../docs/diagrams/README.md)
- [Brain README](../../../aegis-brain/README.md) · [console README](../../../frontend/README.md) · [Kraken README](../../../services/kraken/README.md)
