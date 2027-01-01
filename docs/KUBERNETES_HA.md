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
  `secrets.existingSecret` to a real Secret. The chart renders `DATABASE_URL`
  and `REDIS_URL` only in the Secret (never in the ConfigMap): the existing
  Secret must contain both keys plus the other keys from `templates/secret.yaml`
  (`AEGIS_SECRET_KEY`, `AGENT_ENROLL_KEY`, `AEGIS_MANIFEST_PUBKEY`, ...).

Brain runs Alembic migrations behind a PostgreSQL advisory lock, so several
replicas can start at once without racing on the schema. The frontend is
stateless; the Brain uses shared PostgreSQL and Redis. Session/JWT and PKI
settings must match `brain.publicBaseUrl`, `brain.allowedOrigins` and
`secrets.existingSecret`.

### Database topology: one shared DB, not one per pod

All Brain replicas connect to **one logical PostgreSQL database** (one external
DB/service or one bundled DB for local tests), with one Redis for shared state.
A per-pod database is not supported and would split users, alerts, incidents,
repoint requests and audit data. The chart's bundled PostgreSQL/Redis are
single-replica Deployments for local/test clusters only (with `emptyDir` when
persistence is disabled); `values-ha.yaml` disables them and requires external
URLs. In production use a managed or operator-run PostgreSQL service (with
backup/PITR and, when needed, a read replica for read-only reporting) and a
managed Redis/Sentinel. The single database is therefore a **shared dependency
and potential bottleneck**; it must be sized and monitored as such:

- Every Brain pod opens its own SQLAlchemy pool. Size `pool_size` + overflow ×
  replica count below PostgreSQL `max_connections`; put PgBouncer (transaction
  pooling) in front when autoscaling beyond a few replicas. Use a connection
  budget per pod and check `aegis_http_request_seconds` and DB connection
  saturation.
- Keep heavy writes bounded: SIEM events use monthly partitions; tenant-wide
  alert/incident queries need their existing indexes; long analytics/reporting
  queries should use a read replica, which is an operator-managed database
  concern (Brain does not route reads automatically).
- Migrations run `alembic upgrade head` on every pod at startup, serialized by a
  session-scoped PostgreSQL advisory lock. For large tables use expand/contract
  migrations and run the migration as a one-off Job/pre-deploy step before
  rolling replicas so startup does not hold the schema change. Back up and test
  restore before upgrades.
- Redis is also shared (rate limits, JWT blacklist, dedup, command queues,
  retention lease); losing it fails closed for rate limits and affects commands,
  so use persistence/HA appropriate to the deployment.

No multi-replica throughput or PgBouncer benchmark was run in this pass; treat
capacity numbers as deployment evidence that must be measured on the target
host/cluster, not as a guarantee.

### Shared Brain state volumes

The chart mounts `/app/pki`, `/app/artifacts` and `/app/dnsmasq-policy` from
`emptyDir` by default (per-pod). That is safe for a single replica/local test,
but **not** for production multi-replica: PKI bootstrap/signing keys, revocation
list, OTA/deploy artifacts and dnsmasq policy would diverge between pods. For
HA set shared ReadWriteMany PVCs (or storage provided by a CSI driver):

```yaml
brain:
  pki:
    existingClaim: aegis-pki-rwx
  artifacts:
    existingClaim: aegis-artifacts-rwx
  dnsmasq:
    existingClaim: aegis-dnsmasq-rwx
```

Populate the PKI volume from the same bootstrap/backup and keep it writable so
revocation reconciliation can update the shared list. The kind failover demo
leaves these claims empty and therefore proves control-plane health/failover
only, not signing/OTA/revocation coherence. Brain readiness uses
`/health/ready` (DB/Redis checks); liveness uses `/health/live`.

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

Executed 2026-12-31 in WSL Ubuntu native (Docker 29.1.3, kind v0.20.0,
kubectl v1.29.4, helm v3.14.4, kernel 6.6.87.2) on branch
`5.0/par-agents-network`: `K8S_EXIT=0`, `HA failover demo PASS`. Evidence:
[`benchmarks/5.0/raw/k8s-ha-kind-20261231/`](benchmarks/5.0/raw/k8s-ha-kind-20261231/)
(`nodes.txt` 3 Ready nodes, `pods-before.txt` 3 Brain/3 frontend spread over
both workers, `pdb.txt` minAvailable 2 with allowed disruptions 1,
`pods-after-drain.txt` all pods Running, `health-before.json`/`health-after.json`
`status=alive`, `helm-list.txt`, `run.log`). The same-date script fix adds
`DATABASE_URL` and `REDIS_URL` to the existing Secret so
`secrets.existingSecret` installs correctly; during drain the PDB correctly
refused eviction until a replacement replica was available, then the drain
and rollout completed. This proves control-plane health/failover on kind with
ephemeral `emptyDir` volumes and bundled ext PG/Redis; it does not prove
shared RWX PKI/artifact/dnsmasq coherence or production persistence.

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

Local check on 2026-12-22 (Helm 3.16.2 in a disposable container): `helm lint
charts/aegis` passed and `helm template` with `values-ha.yaml` rendered the
expected `/health/ready` readiness probe and, when the three existing claims
are set, three `persistentVolumeClaim` volumes for PKI, artifacts and dnsmasq.
The 3-node kind failover demo was executed on 2026-12-31 with `K8S_EXIT=0`
and `HA failover demo PASS` (see "3-node kind failover demo" above); the real
shared-storage/RWX drill was not run.
