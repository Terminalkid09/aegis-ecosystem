# Kubernetes vs Docker Compose — decision record (2026-12-19, updated 2026-12-20)

Status: **optional Helm chart added and tested on a local kind cluster on
2026-12-20; Docker Compose remains the default deployment.** The original
analysis below was written before the test; see the 2026-12-20 addendum and
`k8s-helm.md` for measured test results and limits. Do not read the chart test
as proof of production HA, capacity or the 100×5000 gate.

## Question

Does Aegis 5.0 need Kubernetes to serve mid/large customers, especially the
100-host / 5,000 events/s target? Should we ship a Kubernetes bundle with more
configuration, and keep a separate Docker-only bundle for smaller customers?

## Measured facts (same repository, 2026-12-19)

- Exploratory 20-host ramp on the dev host (1 minute per stage, pre-efficiency
  config: Brain 2 workers, numpy anomaly path, 1.0 CPU Compose cap):
  - 200 ev/s target → 199.98 achieved (99.99%);
  - 500 → 433.10 (86.62%);
  - 1,000 → 394.93 (39.49%);
  - 2,000 → 413.59 (20.68%).
  - The stack saturates at about **400 ev/s**. Brain CPU max **101.82%** of
    one core (it hits the 1.0-core cap); PostgreSQL max **23.87%** one-core;
    Redis max **13.32%** one-core; 0 HTTP errors, lock waiters 0, deadlocks 0.
- The ramp predates the idle-efficiency tuning (one Brain worker, pure-Python
  anomaly detector) and the sustained-run `--min-achieved-ratio 0.98` gate.
  **Per-replica throughput on the final configuration is not measured**; a
  single worker may be slower than the ramp's two-worker setup. The official
  60-minute 100×5000 gate has not run (needs a dedicated host, managed
  PostgreSQL/Redis, `pg_stat_statements`).
- Current single-host Compose stack: 10 containers, idle max **373.58 MiB** /
  **2.682% one-core** after tuning (before/after pair in `consumption.md`).
  The 6 h confirmation soak `2026-12-19-6h3` **passed** (71 samples, 0 errors,
  0 lost events, 0 health failures, 20 agents, 210,116 accepted events): stack
  RSS 413.9 MB decimal first sample, 496.5 MB per-container maximum sum
  (473.5 MiB), below the 800 MB target; this ran under soak load, not idle.
  It is not a dedicated-host capacity measurement.
- Current root `docker-compose.yml` pins `container_name` for `aegis-brain`
  and runs one Brain container. It is a single-node deployment, not a
  horizontally scaled topology.

## Sizing arithmetic for the 100-host / 5,000 ev/s target

Using the only measured per-Brain number (≈400 ev/s at 1.0 CPU saturated):

- 5,000 / 400 = **12.5**, so at least **13 Brain replicas** would be needed
  if throughput scaled linearly, each with its own CPU allowance (≥13 cores
  total at the 1.0-core-per-replica cap; more if the final config is slower).
- That is an optimistic lower bound: all replicas share PostgreSQL and Redis,
  and the test suite does not yet prove the API/WebSocket/correlation paths
  are safe with N replicas (shared-state gaps are listed in Wave 5 S3).
- 13 replicas is still a **small number of containers** that a container
  orchestrator or a reverse proxy can run on one or a few hosts. Kubernetes
  does not reduce the CPU or RAM needed by each replica.

## What Kubernetes would and would not change

| Aspect | Docker Compose (current) | Kubernetes (not implemented) |
|---|---|---|
| Runtime resource per Brain replica | Same container image, ~same CPU/RAM; 1.0 CPU cap in Compose | Same image and same per-pod request/limit; no reduction |
| Scaling to ~13 Brain replicas | Needs a scale overlay/service without fixed `container_name`, a reverse proxy/load balancer in front, and shared PostgreSQL/Redis | Deployment replicas + Service/Ingress; HPA optional |
| HA / self-healing / rolling updates | Restart policies; single host is a single point of failure unless extended manually | Built-in scheduling, probes, rolling updates, rescheduling across nodes |
| Configuration burden | One Compose file + `.env`; managed PG/Redis recommended for real load | Deployment/StatefulSet, Service, Ingress, ConfigMap/Secret, PVC/StorageClass (or managed DB), probes, NetworkPolicy, metrics adapter/HPA, RBAC/namespace, image registry; typically packaged as a Helm chart |
| Monitoring | `docker-compose.observability.yml` (Prometheus + Grafana for Brain); Kraken standalone has its own Prometheus/Alertmanager/Grafana | Prometheus Operator/ServiceMonitor or annotated scrape; extra manifests |
| Operating cost | Low for a small team; one host, one upgrade command | Control plane cost (managed cluster fee or control-plane nodes), cluster operations, ingress/TLS, storage class, secrets management |
| When it fits | Small/mid customer, single host, or a few hosts; current default | Customer already runs Kubernetes, needs multi-node HA/auto-healing, or Compose fails the measured gate |

Kubernetes is an orchestration layer, not a performance feature. It adds
configuration and a control plane; the measured bottleneck (Brain CPU at
~400 ev/s per 1 core) is solved by adding Brain capacity and removing
single-replica state assumptions, or by optimising per-event work — not by
moving the same container into Kubernetes.

## Decision

1. **Do not ship a Kubernetes bundle now.** No manifests, no Helm chart, no
   claim that K8s works. S4 stays "only if Compose fails the target or a
   customer requires cluster deployment".
2. **Keep the Docker-only bundle as the default** for customers who do not
   need the 100×5000 ceiling.
3. **Before any K8s work, do the lower-cost path:**
   - finish the official 60-minute 100×5000 gate on the final config and a
     dedicated host with managed PostgreSQL/Redis;
   - if single Brain per replica still saturates near 400 ev/s, measure N
     Brain replicas behind the existing reverse proxy on separate hosts or a
     Compose scale topology, after removing fixed `container_name` blockers
     and proving shared Redis/Postgres/WebSocket/correlation behavior;
   - publish a sizing table (replicas, CPU/RAM, PG/Redis) from that run.
4. **Offer an optional K8s bundle only if** (a) the measured Compose path
   cannot meet the target within an acceptable budget, or (b) a pilot
   customer already operates a cluster and requires cluster deployment. In
   that case add a minimal Helm chart/Deployment + Service/Ingress + probes +
   secret/PVC references, and test `helm template`/`kubectl apply --dry-run`
   plus a real cluster run before calling it supported. That is a separate
   approved change.
5. **Do not add a K8s tax to Aegis-only or small installations.** Ship two
   documented deployment profiles only when both are verified: `compose`
   (default) and optionally `kubernetes` (later). Right now only `compose`
   exists.

## Open measurements (blocked / pending)

- 60-minute 100×5000 gate on dedicated hardware (required).
- Final-config per-replica throughput (tuning changed worker count).
- Shared-state behavior with multiple Brain replicas: WebSocket fan-out,
  rules cache invalidation, correlation state, background consumer semantics
  (Wave 5 S3).
- Kubernetes runtime check: blocked — no cluster/context, no kind/minikube/
  helm available in this environment.
- Real PostgreSQL/Redis saturation limits; the ramp only shows Brain CPU is
  the first bottleneck at ~400 ev/s.

See `scale-100x5000.md` for the harness, raw ramp data and observer fields,
and `consumption.md` for idle resource measurements.

## Addendum 2026-12-20 — optional Helm chart tested on kind

- Added `charts/aegis` (Helm v2 chart, `version: 5.0.0`) with Brain/frontend
  Deployments and Services, ConfigMap/Secret, optional bundled PostgreSQL and
  Redis, optional Ingress, service account, probes, resources and a `helm test`
  pod. The bundled databases are intended for local/test clusters; production
  uses `brain.databaseUrl` / `brain.redisUrl` with managed services.
- Tested with kind v0.33.0 (Kubernetes v1.37.0) and Helm v3.16.4 on
  2026-12-20: `helm lint` 0 failed, `helm template` exit 0, install/upgrade
  deployed, all four pods Ready, `helm test` Succeeded, Brain health 200,
  frontend root 200 and nginx proxy to Brain 200, first-run setup token and
  password change verified (summary and raw output in `k8s-helm.md` and
  `raw/k8s-helm-test.txt`).
- Decision update: ship the chart as an **optional** deployment profile;
  Compose stays the default for single-host/small installs. The chart test
  does not include multi-replica Brain, ingress/TLS, PVC/StorageClass, managed
  PG/Redis, Kraken, 100×5000 or HA failover; those remain open. The earlier
  caveats about Brain CPU (~400 ev/s), S3 shared state and the official gate
  are unchanged.
