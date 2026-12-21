# Kubernetes HA and Helm chart

Status: 5.0.0. The chart lives in `charts/aegis/` and is packaged as
`aegis-chart-<version>.tgz` in the release bundle. It runs the Brain and
frontend Deployments with Kubernetes Services, an optional Ingress and optional
bundled PostgreSQL/Redis for local/test clusters.

## Scope: Aegis only; Kraken stays on Compose

The chart runs **Aegis Brain and frontend only**. It is an optional deployment
path, not the default; the supported default remains Compose on one Docker
host. Kraken is not included in the chart, because:

- Kraken owns a stateful PostgreSQL, Redis, broker and object store;
- the broker needs the host Docker socket to create ephemeral sandbox
  containers, which conflicts with the chart's least-privilege pod model;
- sensors and the RDP endpoint need explicit lab-only port publication and
  profile selection;
- the shared monitoring stack scrapes `aegis-brain` and `aegis-kraken` over
  one Docker network, which does not exist across a Kubernetes cluster and a
  Compose host.

Run Kraken with `docker compose` on a dedicated host (or the same host using
Compose) and connect it to Aegis with `aegisctl join` / SSO and signed ingest.
For monitoring in a cluster, use the cluster's Prometheus with a
ServiceMonitor/PodMonitor (or direct pod scrape); the chart does not bundle a
Prometheus Operator. For external file detonation, CAPEv2 remains a separate
optional host configured from Kraken; see [MONITORING.md](MONITORING.md) and
[KRAKEN_DETONATION.md](KRAKEN_DETONATION.md).

## Kraken honeypot model

Kraken does not run one container per protocol by default. The single
`aegis-kraken-sensors` container starts `honeypot/runner.py`, which reads the
selected closed YAML profile (`KRAKEN_SENSOR_PROFILE`) and starts only the
listeners declared by that profile:

| Profile | Services inside the sensor container |
|---|---|
| `web-api` (default) | SSH 2222, HTTP 8080 |
| `office-appliance` | SSH 2222, HTTP 8080, FTP 2121, Telnet 2323 |
| `smb-ad` | SSH 2222, HTTP 8080, SMB 4445 (impacket share), RDP 33890 |

SMB and RDP use unprivileged container ports; the explicit lab-only overlay
`docker-compose.kraken-honeypot.yml` at the repository root maps them to host
ports 445/3389 and other standard ports. In the packaged Compose file all
sensors stay on the internal network and no honeypot port is published by
default. The RDP engine is a separate `aegis-kraken-rdp` container (xrdp +
XFCE with disposable decoy accounts), not part of the sensor container. The
sandbox broker separately creates short-lived sandbox containers through the
Docker socket.

So: one sensor container can simulate multiple services, but only the services
in its active profile; publishing it requires the explicit honeypot overlay
and a dedicated host/VLAN with egress filtering. The overlay is a repository
lab file; the packaged server Compose file ships the sensors-internal form, so
run the overlay from a checkout on a disposable host or supply an equivalent
operator override. It is lab/pilot functionality, not an Internet-facing
default.

## HA-ready values

Use `charts/aegis/values-ha.yaml` for a production-like deployment:

- 3 Brain and 3 frontend replicas;
- `PodDisruptionBudget` (`minAvailable: 2`) for both Deployments;
- preferred node anti-affinity so replicas spread across nodes and can still
  reschedule after a node is drained;
- optional HPA blocks (`brain.autoscaling`, `frontend.autoscaling`) for CPU-based
  scaling when the cluster has a metrics server;
- bundled PostgreSQL and Redis disabled: point `brain.databaseUrl` and
  `brain.redisUrl` at managed or separately operated PostgreSQL/Redis, and set
  `secrets.existingSecret` to a real Secret.

Brain runs Alembic migrations behind a PostgreSQL advisory lock, so several
replicas can start at once without racing on the schema. The frontend is
stateless; the Brain uses shared PostgreSQL and Redis. Session/JWT and PKI
settings must match `brain.publicBaseUrl`, `brain.allowedOrigins` and
`secrets.existingSecret`.

Go endpoint agents are configured with `BRAIN_URL` pointing at the Ingress or
Service URL. They send telemetry to Brain, not metrics to Prometheus. Prometheus
scrapes Brain's `/metrics`; in Kubernetes, scrape every pod through your
cluster monitoring stack rather than assuming a plain Service scrape reaches
all replicas.

```bash
helm upgrade --install aegis ./charts/aegis -n aegis-ha --create-namespace \
  -f charts/aegis/values-ha.yaml \
  --set brain.databaseUrl='postgresql+asyncpg://aegis:...@pg.example:5432/aegis' \
  --set brain.redisUrl='redis://:...@redis.example:6379/0' \
  --set secrets.existingSecret=aegis-prod-secrets \
  --set ingress.enabled=true --set ingress.host=soc.example.com
```

## 3-node kind failover demo

`scripts/demo/helm-ha-kind.sh` creates a 3-node kind cluster, deploys external
PostgreSQL and Redis as separate Services, installs the chart with
`values-ha.yaml`, checks the Brain health endpoint, drains one worker node,
waits for the Brain rollout and checks the health endpoint again. It writes
evidence files when `--evidence DIR` is passed.

Requirements on the demo host: Docker, kind, kubectl, helm, curl and enough RAM
(about 4 GB free for the containers). Do not run it on a host that is already
running a production soak VM or another large cluster. The demo script is
included in the repository; run it on a suitable workstation/cluster before a
production claim. If it cannot be run in the current environment, record it as
`not executed` with the reason instead of claiming a pass.

## Chart validation

```bash
helm lint charts/aegis
helm template aegis charts/aegis -f charts/aegis/values-ha.yaml --set brain.databaseUrl=postgresql+asyncpg://u:p@pg:5432/aegis --set brain.redisUrl=redis://:p@redis:6379/0
helm package charts/aegis -d dist
```

The release bundle script packages the chart without requiring Helm on the
build host and records it in `RELEASE_MANIFEST.json` and `SHA256SUMS.txt`.
