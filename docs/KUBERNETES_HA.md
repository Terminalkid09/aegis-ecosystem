# Kubernetes HA and Helm chart

Status: 5.0.0. The chart lives in `charts/aegis/` and is packaged as
`aegis-chart-<version>.tgz` in the release bundle. It runs the Brain and
frontend Deployments with Kubernetes Services, an optional Ingress and optional
bundled PostgreSQL/Redis for local/test clusters.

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
