#!/usr/bin/env bash
# HA failover demo for the Aegis Helm chart on a 3-node kind cluster with
# external PostgreSQL and Redis (separate Deployments/Services, not the
# chart's bundled single-instance services).
#
# Usage:
#   ./scripts/demo/helm-ha-kind.sh [--evidence DIR] [--skip-build]
#
# Requires: docker, kind, kubectl, helm, curl. It destroys and recreates a kind
# cluster named aegis-ha. Do not run on a host that cannot spare ~4 GB RAM.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/../.." && pwd)"
CLUSTER="${CLUSTER:-aegis-ha}"
NAMESPACE="${NAMESPACE:-aegis-ha}"
RELEASE="${RELEASE:-aegis}"
VERSION="${VERSION:-5.0.0}"
EVIDENCE=""
SKIP_BUILD=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --evidence) EVIDENCE="$2"; shift 2 ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

for tool in docker kind kubectl helm curl; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "missing required tool: $tool" >&2
        exit 1
    }
done

if [ -n "$EVIDENCE" ]; then
    mkdir -p "$EVIDENCE"
fi
run_log() {
    if [ -n "$EVIDENCE" ]; then
        "$@" | tee -a "$EVIDENCE/run.log"
    else
        "$@"
    fi
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/kind.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: aegis-ha
nodes:
  - role: control-plane
  - role: worker
  - role: worker
EOF

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
    kind delete cluster --name "$CLUSTER"
fi
run_log kind create cluster --name "$CLUSTER" --config "$TMP/kind.yaml"
kubectl config use-context "kind-$CLUSTER" >/dev/null

if [ "$SKIP_BUILD" -eq 0 ]; then
    run_log docker build -t "aegis-aegis-brain:$VERSION" "$ROOT/aegis-brain"
    run_log docker build -t "aegis-aegis-frontend:$VERSION" "$ROOT/frontend"
fi
run_log kind load docker-image --name "$CLUSTER" "aegis-aegis-brain:$VERSION" "aegis-aegis-frontend:$VERSION"

kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -

cat > "$TMP/deps.yaml" <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ext-postgres
  namespace: $NAMESPACE
spec:
  replicas: 1
  selector:
    matchLabels: {app: ext-postgres}
  template:
    metadata:
      labels: {app: ext-postgres}
    spec:
      containers:
        - name: postgres
          image: postgres:16-alpine
          env:
            - {name: POSTGRES_DB, value: aegis}
            - {name: POSTGRES_USER, value: aegis}
            - {name: POSTGRES_PASSWORD, value: aegis-ha-demo-postgres}
          ports: [{containerPort: 5432}]
          readinessProbe:
            exec: {command: ["pg_isready", "-U", "aegis", "-d", "aegis"]}
            periodSeconds: 5
---
apiVersion: v1
kind: Service
metadata:
  name: ext-postgres
  namespace: $NAMESPACE
spec:
  selector: {app: ext-postgres}
  ports: [{port: 5432, targetPort: 5432}]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ext-redis
  namespace: $NAMESPACE
spec:
  replicas: 1
  selector:
    matchLabels: {app: ext-redis}
  template:
    metadata:
      labels: {app: ext-redis}
    spec:
      containers:
        - name: redis
          image: redis:7-alpine
          args: ["redis-server", "--requirepass", "aegis-ha-demo-redis"]
          ports: [{containerPort: 6379}]
          readinessProbe:
            exec: {command: ["redis-cli", "-a", "aegis-ha-demo-redis", "ping"]}
            periodSeconds: 5
---
apiVersion: v1
kind: Service
metadata:
  name: ext-redis
  namespace: $NAMESPACE
spec:
  selector: {app: ext-redis}
  ports: [{port: 6379, targetPort: 6379}]
EOF
kubectl apply -f "$TMP/deps.yaml"
kubectl -n "$NAMESPACE" rollout status deploy/ext-postgres --timeout=180s
kubectl -n "$NAMESPACE" rollout status deploy/ext-redis --timeout=180s

JWT_SECRET="$(openssl rand -hex 32)"
API_KEY="$(openssl rand -hex 32)"
ENROLL_KEY="$(openssl rand -hex 32)"
MASTER_KEY="$(openssl rand -base64 32 | tr -d '\n')"
kubectl -n "$NAMESPACE" create secret generic aegis-prod-secrets \
    --from-literal=JWT_SECRET="$JWT_SECRET" \
    --from-literal=AEGIS_API_KEY="$API_KEY" \
    --from-literal=AGENT_ENROLL_KEY="$ENROLL_KEY" \
    --from-literal=MASTER_KEY_B64="$MASTER_KEY" \
    --from-literal=POSTGRES_PASSWORD=aegis-ha-demo-postgres \
    --from-literal=REDIS_PASSWORD=aegis-ha-demo-redis \
    --from-literal=DATABASE_URL="postgresql+asyncpg://aegis:aegis-ha-demo-postgres@ext-postgres:5432/aegis" \
    --from-literal=REDIS_URL="redis://:aegis-ha-demo-redis@ext-redis:6379/0" \
    --dry-run=client -o yaml | kubectl apply -f -

run_log helm upgrade --install "$RELEASE" "$ROOT/charts/aegis" \
    --namespace "$NAMESPACE" \
    -f "$ROOT/charts/aegis/values-ha.yaml" \
    --set "brain.image.repository=aegis-aegis-brain" \
    --set "brain.image.tag=$VERSION" \
    --set "frontend.image.repository=aegis-aegis-frontend" \
    --set "frontend.image.tag=$VERSION" \
    --set "brain.databaseUrl=postgresql+asyncpg://aegis:aegis-ha-demo-postgres@ext-postgres:5432/aegis" \
    --set "brain.redisUrl=redis://:aegis-ha-demo-redis@ext-redis:6379/0" \
    --set "secrets.existingSecret=aegis-prod-secrets" \
    --set "ingress.enabled=false"

kubectl -n "$NAMESPACE" rollout status deploy/"$RELEASE"-aegis-brain --timeout=300s
kubectl -n "$NAMESPACE" rollout status deploy/"$RELEASE"-aegis-frontend --timeout=180s

if [ -n "$EVIDENCE" ]; then
    kubectl -n "$NAMESPACE" get pods -o wide | tee "$EVIDENCE/pods-before.txt"
    kubectl -n "$NAMESPACE" get pdb | tee "$EVIDENCE/pdb.txt"
fi

kubectl -n "$NAMESPACE" port-forward svc/aegis-brain 18000:8000 >"$TMP/port-forward.log" 2>&1 &
PF_PID=$!
trap 'kill "$PF_PID" 2>/dev/null || true; rm -rf "$TMP"' EXIT
for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:18000/health/live > "$TMP/health-before.json"; then
        break
    fi
    sleep 1
done
curl -fsS http://127.0.0.1:18000/health/live > "$TMP/health-before.json"

WORKER="$(kubectl get nodes -l '!node-role.kubernetes.io/control-plane' -o jsonpath='{.items[0].metadata.name}')"
kubectl drain "$WORKER" --ignore-daemonsets --delete-emptydir-data --timeout=120s
kubectl -n "$NAMESPACE" rollout status deploy/"$RELEASE"-aegis-brain --timeout=300s
curl -fsS http://127.0.0.1:18000/health/live > "$TMP/health-after.json"
kubectl uncordon "$WORKER"

if [ -n "$EVIDENCE" ]; then
    cp "$TMP/health-before.json" "$EVIDENCE/health-before.json"
    cp "$TMP/health-after.json" "$EVIDENCE/health-after.json"
    kubectl -n "$NAMESPACE" get pods -o wide > "$EVIDENCE/pods-after-drain.txt"
    kubectl get nodes -o wide > "$EVIDENCE/nodes.txt" || true
    helm -n "$NAMESPACE" list > "$EVIDENCE/helm-list.txt"
fi
echo "HA failover demo PASS"
