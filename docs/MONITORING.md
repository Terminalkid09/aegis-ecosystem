# Monitoring

Status: 5.0.0. The `aegis-suite` package (`aegis-suite_<version>_all.deb` on
Linux and `aegis-suite-<version>-x64.msi` on Windows) installs **one shared
monitoring stack** for Aegis and Kraken. It can run on a server in the
company's network and be reached through the corporate VPN; it does not have to
be exposed to the Internet.

![Deployment, monitoring and external connections](diagrams/05-deployment-monitoring.svg)

Source: [`diagrams/05-deployment-monitoring.drawio`](diagrams/05-deployment-monitoring.drawio).

## What runs and what talks to what

| Container | Role | Default local endpoint |
|---|---|---|
| `aegis-prometheus` | Scrapes `/metrics` from Brain and Kraken over the `aegis_shared` Docker network and stores the time series locally | `http://127.0.0.1:9090/` |
| `aegis-grafana` | Queries Prometheus and displays the provisioned `Aegis overview` and `Kraken Overview` dashboards | `http://127.0.0.1:3001/` |
| `aegis-alertmanager` | Receives the rules in `alerting_rules.yml` and routes alerts | `http://127.0.0.1:9093/` |

The data path is:

1. **Go agents → Aegis Brain.** Agents send telemetry (events, heartbeats,
   commands) to `BRAIN_URL`. They do **not** send metrics to Prometheus, and
   changing a monitoring URL never changes the agents' destination. Point
   agents at the Brain's public or VPN hostname; see
   [AEGISCTL_CLI.md](AEGISCTL_CLI.md) and [PACKAGING.md](PACKAGING.md).
2. **Brain exposes `/metrics`** on its HTTP API (internally
   `aegis-brain:8000/metrics`).
3. **Prometheus scrapes Brain and Kraken** directly over `aegis_shared`.
   Kraken exposes `/metrics` on `aegis-kraken:8000/metrics`.
4. **Grafana queries Prometheus** and the operator opens Grafana through the
   configured URL.
5. **Alertmanager** receives firing alerts from Prometheus. Its default
   receiver deliberately delivers nothing externally; add a webhook, email or
   Slack receiver to `/opt/aegis/monitoring/alertmanager.yml` (Linux) or the
   `monitoring` directory in the Windows install root, then restart monitoring.

Standalone `aegis` and `kraken` installs keep their own optional local
observability profiles (`docker-compose.observability.yml` for Aegis and
`services/kraken/monitoring/` for Kraken). Only `aegis-suite` installs this
shared stack, so one Prometheus and one Grafana serve both components on the
same Docker host.

## Where the monitoring server sits

The operator chooses the host. A common pilot layout is:

- one server or VM in the internal network (or a dedicated SOC VLAN) running
  `aegis-suite` with Docker Engine/Compose;
- operators connect to the corporate VPN and open the Grafana URL;
- Go agents connect to the Brain URL over the internal network or VPN;
- no monitoring port is published on the public Internet.

The stack is **configurable and not fixed to `localhost`**:

| Setting in `monitoring.env` | Default | Purpose |
|---|---|---|
| `MONITORING_BIND_ADDRESS` | `127.0.0.1` | Host IP/interface for all three published ports. Use the VPN interface IP (for example `10.8.0.5`) to make the stack reachable only through VPN. `0.0.0.0` exposes every interface and should be protected by firewall/reverse proxy. |
| `GRAFANA_PORT_EXTERNAL` | `3001` | Published Grafana port on that bind address. |
| `PROM_PORT_EXTERNAL` | `9090` | Published Prometheus port. |
| `ALERTMANAGER_PORT_EXTERNAL` | `9093` | Published Alertmanager port. |
| `GRAFANA_ROOT_URL` | `http://localhost:<port>` | External origin Grafana uses in links and redirects, for example `https://monitoring.soc.example.com`. Set it when users reach Grafana through a DNS name or TLS reverse proxy. |
| `PROM_RETENTION_DAYS` | `14d` | Prometheus local retention (days or a value such as `12h`, `30d`, `4w`). |
| `GRAFANA_ADMIN_USER` | `admin` | Grafana administrator user. |
| `GRAFANA_ADMIN_PASSWORD` | generated (64 hex chars) | Grafana administrator password. |

The file is `/etc/aegis/monitoring.env` (mode `0600`, root-owned) on Linux and
`C:\ProgramData\Aegis\monitoring.env` (Administrators/SYSTEM-only ACL) on
Windows.

The local URL on the same host is `http://<bind-address>:<port>/` (or
`127.0.0.1` when the bind address is `0.0.0.0`). VPN clients use the VPN
address or the `GRAFANA_ROOT_URL` DNS name.

## Configure with `aegisctl`

The monitoring stack is a normal `aegisctl` component on Linux and Windows:

```bash
sudo aegisctl configure monitoring
sudo aegisctl configure monitoring \
  --bind-address 10.8.0.5 \
  --grafana-port 3102 \
  --prometheus-port 9190 \
  --alertmanager-port 9193 \
  --grafana-url https://monitoring.soc.example.com \
  --retention 30d
sudo aegisctl configure monitoring --grafana-password-file /root/grafana-pass.txt
sudo aegisctl restart monitoring
```

On Windows run the same commands from an elevated PowerShell (`aegisctl
configure monitoring ...`, `aegisctl restart monitoring`).

- With no options, `aegisctl configure monitoring` is read-only and prints the
  current bind address, ports, Grafana URL, retention and administrator name.
- `--bind-address` accepts an IPv4 or IPv6 address. A non-loopback address
  prints a warning because it publishes the ports on that interface.
- Ports must be different and between 1 and 65535. Grafana reads
  `GRAFANA_ROOT_URL` at start, so restart monitoring after a change.
- `--grafana-password-file FILE` reads exactly one non-empty line from a file
  readable by root/Administrator. The password must be at least 12 characters.
  It is never printed by `configure`; use `aegisctl credentials monitoring` to
  read the stored value as the local root/Administrator operator.
- Unrelated keys in `monitoring.env` are preserved, and the file keeps mode
  `0600` (Linux) or the private ACL (Windows). The Aegis/Kraken environment
  generators also preserve the monitoring values when the Aegis settings are
  regenerated.

`aegisctl credentials monitoring` is the single place to read the generated
Grafana user/password, the configured URL, the bind address and the
Prometheus/Alertmanager URLs. It never prints database, JWT, ingest or SSO
secrets. `aegisctl url monitoring` is read-only and safe for non-root users.

## Company-wide monitoring and VPN

The packaged stack is an operational monitoring stack for the suite host. A
company that already runs a central observability platform can keep it and use
one of these integration paths:

1. **Direct access through VPN.** Keep the suite stack as the console for this
   deployment. Bind it to the VPN interface with `--bind-address` and set
   `--grafana-url` to the VPN DNS name. Operators use the corporate VPN; no
   public exposure is required. For TLS, put an authenticated reverse proxy in
   front of the VPN-bound ports and use the proxy URL as `GRAFANA_ROOT_URL`.
2. **Scrape or federate the local Prometheus.** The central Prometheus can
   scrape/federate the suite Prometheus over the VPN (or receive metrics with
   Prometheus `remote_write` after adding the appropriate block to the local
   `prometheus.yml`; the package does not silently inject a remote-write
   destination or credentials). Keep the local stack or disable it if the
   central platform is the only consumer.
3. **Scrape Brain and Kraken directly.** The central platform can scrape
   `/metrics` from Brain and Kraken through an authenticated reverse proxy or a
   VPN-routed exporter. The container endpoints are unauthenticated on the
   internal Docker network and must not be published directly to untrusted
   networks.
4. **Different hosts.** The shared suite stack scrapes `aegis-brain` and
   `aegis-kraken` over the Docker network of one host. If Aegis and Kraken run
   on separate hosts, use the company Prometheus with explicit targets, or run
   the standalone optional stacks on each host. `aegisctl join` wires SSO and
   signed ingest, not Prometheus targets.
5. **Kubernetes.** The Helm chart in `charts/aegis/` deploys Aegis Brain and
   frontend only; it does not bundle Prometheus Operator or ServiceMonitor
   objects. Use the cluster's Prometheus with a ServiceMonitor/PodMonitor (or
   scrape each pod) and keep Kraken on Compose. See
   [KUBERNETES_HA.md](KUBERNETES_HA.md).

For large multi-host enterprises, a single local Prometheus with local storage
is not a replacement for a company-wide HA observability platform. Use the
company platform for retention, HA, long-term dashboards and central alerting.

## Operations

```bash
sudo aegisctl start monitoring
aegisctl status monitoring
aegisctl ps monitoring
aegisctl logs monitoring --tail 200
aegisctl url monitoring
sudo aegisctl configure monitoring
sudo aegisctl credentials monitoring
sudo aegisctl stop monitoring
```

On Windows the same commands work through `aegisctl.cmd` and Docker Desktop.
The Compose file is `docker-compose.yml` in the monitoring directory; the
Prometheus scrape configuration is `prometheus.yml`, rules are
`alerting_rules.yml`, and Grafana provisioning/dashboards are under
`provisioning/` and `dashboards/`.

Before exposing monitoring beyond loopback:

- allow only the VPN subnet in the host firewall; do not forward the ports on
  the Internet router;
- use a reverse proxy with TLS and authentication if users connect by DNS name
  rather than over the VPN;
- change the generated Grafana password with `--grafana-password-file` if it
  was shared too widely;
- configure an Alertmanager receiver explicitly; the default receiver discards
  notifications.

## What this stack is and is not

It uses standard open-source components (Prometheus, Grafana, Alertmanager),
which are common in professional environments, with pinned image digests,
memory/CPU limits, health checks, read-only config mounts, loopback publication
by default and a private credentials file. It is a **single-node operational
stack**: one Prometheus with local TSDB storage (14-day default retention), one
Grafana administrator, no HA pair, no external object storage, no SSO for
Grafana, and no built-in central alert delivery. It is not an enterprise
observability platform by itself. The company decides whether to use it as the
local console, integrate it with its central Prometheus/Grafana, or run the
central platform and scrape Aegis/Kraken through a controlled proxy.
