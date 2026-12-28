# Kubernetes / Helm local test — 2026-12-20

Status: **optional Helm chart tested on a real local kind cluster.** Compose
remains the default deployment. This test covers the Aegis Brain + frontend
chart and the optional bundled PostgreSQL/Redis; it is not a production HA or
capacity proof.

## Environment

- kind `v0.33.0` (Windows amd64, SHA-256 verified from upstream release)
- node image `kindest/node:v1.37.0`, Kubernetes node Ready
- Helm `v3.16.4`
- chart: `charts/aegis` (`version: 5.0.0`, `appVersion: 5.0.0`)
- images built from this branch and loaded into kind:
  `aegis-helm-brain:5.0.0-local`, `aegis-helm-frontend:5.0.0-local`

## Commands run

1. `helm lint charts/aegis` -> 1 chart linted, 0 failed.
2. `helm template aegis-test charts/aegis --namespace aegis-helm-test` -> exit 0.
3. `kind load docker-image ...` -> both images present on the node.
4. `helm upgrade --install aegis-test charts/aegis -n aegis-helm-test --create-namespace ... --wait --timeout 3m`
   -> STATUS: deployed, all four pods Running/Ready:
   brain, frontend, bundled PostgreSQL, bundled Redis.
5. `helm test aegis-test -n aegis-helm-test` -> Phase: Succeeded
   (test pod checks `GET /health/live` through the Brain Service).
6. `GET /health/live` via port-forward -> `{"status":"alive",...}`.
7. Frontend pod `GET /` -> HTTP/1.1 200 OK; nginx proxy to `aegis-brain:8000`
   -> `{"status":"alive",...}`.
8. First-run auth on the fresh cluster:
   - `setup/status` before token -> `{"setup_required":true,"token_available":false}`;
   - `python -m app.admin setup-token` inside the Brain pod prints one token;
   - `setup/status` -> `{"setup_required":true,"token_available":true}`;
   - `POST /api/v1/auth/setup` -> 200, creates admin `helmadmin` (email
     `helmadmin@example.test`), returns JWT and sets cookie;
   - `setup/status` -> `{"setup_required":false,"token_available":false}`;
   - `POST /api/v1/auth/change-password` with allowed Origin -> 200;
   - login with the new password -> 200; old password -> 401;
   - reusing the setup token after admin exists -> 409.
9. Live API check on the fresh K8s stack (bearer cookie from login):
   `GET /api/v1/policy/capture/sessions` -> 200 `[]`;
   `GET /api/v1/honeytoken/files` -> 200 `[]`;
   `GET /api/v1/deception/overview` -> 200 with an empty 24 h overview.
   Raw output: `docs/benchmarks/5.0/raw/live-api-check-k8s.txt`.
10. During the first install two chart defects were found and fixed:
   - forcing `runAsUser: 1000` broke the frontend nginx image (uid 102);
   - removing the numeric `runAsUser` made kubelet reject the named image
     user (`runAsNonRoot` cannot verify a non-numeric user), so each
     component now declares its own numeric uid/gid under `runAsNonRoot`.

## Raw evidence

`docs/benchmarks/5.0/raw/k8s-helm-test.txt` (token redacted after the test; it
was single-use and consumed) and `docs/benchmarks/5.0/raw/live-api-check-k8s.txt`.

## UI verification status

The rebuilt frontend served HTTP 200 and its nginx proxy reached the Brain. The
new pages were **not visually inspected inside the K8s cluster test itself**;
they were verified later on a separate Docker stack built from the same
current-branch images (2026-12-20) with headless Chromium: setup token, admin
creation, Honeytokens, Packet Capture, OCSF Export, Kraken callout, Firewall &
DNS, Settings password change, login and remember-me restore. Evidence:
`docs/benchmarks/5.0/raw/ui-live-check.txt`, screenshots in `docs/assets/demo/`.
The K8s test still verifies only the API route `GET /policy/capture/sessions`
through the cluster service.

## Limits of this test

- Single-node kind cluster, emptyDir storage (persistence disabled in the
  test values), no ingress/TLS, no PVC/StorageClass test, no multi-replica
  Brain, no kind cluster with managed PostgreSQL/Redis, no Kraken chart.
- Bundled PostgreSQL/Redis are explicitly for local/test clusters. Production
  should disable them and set `brain.databaseUrl` / `brain.redisUrl` to managed
  services; the chart defaults contain local test secrets and must be
  overridden or supplied through `secrets.existingSecret`.
- The 60-minute 100×5000 gate, multi-host failover and 7-day soak remain
  separate blocked items; this test does not claim Kubernetes is required or
  that it fixes Brain CPU throughput.
