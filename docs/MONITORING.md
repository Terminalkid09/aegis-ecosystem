# Monitoring

Status: 5.0.0. The `aegis-suite` package (`aegis-suite_<version>_all.deb` on
Linux and `aegis-suite-<version>-x64.msi` on Windows) installs **one shared
monitoring stack** for the whole suite:

- **Prometheus** scrapes `aegis-brain:8000/metrics` and
  `aegis-kraken:8000/metrics` over the `aegis_shared` Docker network.
- **Grafana** visualizes both stacks with provisioned dashboards
  (`Aegis overview`, `Kraken Overview`).
- **Alertmanager** receives the rules in `alerting_rules.yml`.

The three containers bind only to loopback:

| Service | Default local URL | Port variable |
|---|---|---|
| Grafana | `http://localhost:3001/` | `GRAFANA_PORT_EXTERNAL` |
| Prometheus | `http://localhost:9090/` | `PROM_PORT_EXTERNAL` |
| Alertmanager | `http://localhost:9093/` | `ALERTMANAGER_PORT_EXTERNAL` |

## Why two tools

They do different jobs: Prometheus scrapes and stores time series; Grafana
queries and displays them. Alertmanager handles alert de-duplication and
routing. All three are free and open source and are standard in enterprise
environments.

- A **standalone Aegis** install keeps its optional `observability` Compose
  profile (`docker-compose.observability.yml`, Prometheus + Grafana).
- A **standalone Kraken** install keeps `services/kraken/monitoring/`.
- Only **`aegis-suite`** installs the shared stack, so one Prometheus and one
  Grafana serve both components without duplication.

## Operations

The stack is a normal `aegisctl` component:

```bash
sudo aegisctl start monitoring
aegisctl status monitoring
aegisctl ps monitoring
aegisctl logs monitoring --tail 200
aegisctl url monitoring
sudo aegisctl stop monitoring
```

`/etc/aegis/monitoring.env` is generated on install with mode `0600` and holds
the Grafana admin credentials and port settings. The Grafana user is `admin`;
read the generated password with `sudo sed -n 's/^GRAFANA_ADMIN_PASSWORD=//p'
/etc/aegis/monitoring.env`. Changing ports or the password is done by editing
that file and restarting `aegis-monitoring.service` (or
`sudo aegisctl restart monitoring`).

On Windows the `aegis-suite` MSI ships the same stack under
`<install root>\monitoring` (`C:\Program Files\Aegis Suite\monitoring` by
default) and `aegisctl` writes `C:\ProgramData\Aegis\monitoring.env` with an
Administrators/SYSTEM-only ACL. The component commands are the same
(`aegisctl start monitoring`, `aegisctl status monitoring`,
`aegisctl url monitoring`, `aegisctl stop monitoring`); the Docker Desktop
boundary below applies to Windows.

Alertmanager's default receiver deliberately delivers nothing externally.
Add a webhook, email or Slack receiver to
`/opt/aegis/monitoring/alertmanager.yml` and restart monitoring to enable
delivery.

## Multi-host and Kubernetes

Endpoint agents do not send metrics to Prometheus. They send telemetry to one
Brain endpoint; Prometheus scrapes Brain and Kraken over HTTP. This means:

- On a single server or VM, one shared stack covers Aegis and Kraken.
- In Kubernetes, the chart can run several Brain replicas behind one Service.
  A plain Prometheus scrape of the Service hits one pod per scrape. To scrape
  every Brain pod, configure Kubernetes service discovery / a ServiceMonitor or
  PodMonitor in your cluster monitoring stack; the Aegis chart does not bundle a
  Prometheus Operator.
- For large multi-host enterprises, keep this local stack for the suite and
  forward metrics to the company monitoring platform with Prometheus remote
  write or federation, or scrape the loopback-bound endpoints through an
  authenticated reverse proxy. The local stack is one Prometheus with local
  storage (14-day retention by default), not an HA monitoring cluster.

This is an operational monitoring stack, not a replacement for a company-wide
observability platform.
