#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# WSL multi-host failover drill (two isolated network namespaces).
#
# Runs from WSL Ubuntu as root. Creates two isolated network namespaces on a
# private bridge, starts a real PostgreSQL 19 primary/standby pair and a real
# Redis master/replica with three Sentinels, starts two real Aegis Brain
# replicas (one per namespace) through a temporary venv, then lets the existing
# scripts/multi_host_failure_drill.sh observe an external failover of both
# PostgreSQL and Redis. VIPs move with the new primaries. A cleanup trap stops
# every process, removes the temporary namespaces/bridge/veth and verifies the
# original WSL network and configuration files are byte-identical.
#
# This is two isolated network stacks on one shared WSL2 kernel, not two
# physical hosts. It does not change .wslconfig.
#
# Prerequisites in WSL Ubuntu:
#   - root (ip netns / bridge / veth)
#   - PostgreSQL 19 binaries in /usr/lib/postgresql/19/bin (runuser postgres)
#   - redis-server / redis-cli
#   - /tmp/aegis-w3-venv with aegis-brain requirements
#   - /tmp/w3-aegis-brain copy of aegis-brain (without the local .env)
#   - /usr/bin/psql (PATH is prefixed with the PostgreSQL 19 bin dir)
#
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "REFUSING: run as root inside WSL Ubuntu" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VENV="${W3_VENV_DIR:-/tmp/aegis-w3-venv}"
BRAIN_SRC="${W3_BRAIN_SRC:-/tmp/w3-aegis-brain}"
PG_BIN="${W3_PG_BIN:-/usr/lib/postgresql/19/bin}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
EVIDENCE_DIR="${W3_EVIDENCE_DIR:-$ROOT/dist/drills/w3-multihost-$STAMP}"
RUN_DIR="/tmp/aegis-w3-run-$STAMP"
NS_A="w3host-a"
NS_B="w3host-b"
BRIDGE="w3br0"
VETH_A_HOST="w3a-host"
VETH_B_HOST="w3b-host"
VETH_A="w3a0"
VETH_B="w3b0"
NET_A="172.28.10.11"
NET_B="172.28.10.12"
PG_VIP="172.28.10.100"
REDIS_VIP="172.28.10.101"

export PATH="$PG_BIN:$PATH"

for bin in ip redis-server redis-cli psql pg_isready curl jq runuser openssl; do
  command -v "$bin" >/dev/null || { echo "missing required command: $bin" >&2; exit 2; }
done
[ -x "$PG_BIN/postgres" ] || { echo "missing PostgreSQL 19 at $PG_BIN" >&2; exit 2; }
[ -x "$VENV/bin/uvicorn" ] || { echo "missing Brain venv at $VENV" >&2; exit 2; }
[ -d "$BRAIN_SRC/app" ] || { echo "missing Brain source copy at $BRAIN_SRC" >&2; exit 2; }
if ip netns list | awk '{print $1}' | grep -qx "$NS_A" \
   || ip netns list | awk '{print $1}' | grep -qx "$NS_B"; then
  echo "REFUSING: demo namespace already exists" >&2
  exit 2
fi
for link in "$BRIDGE" "$VETH_A_HOST" "$VETH_B_HOST"; do
  if ip link show dev "$link" >/dev/null 2>&1; then
    echo "REFUSING: link $link already exists" >&2
    exit 2
  fi
done

mkdir -p "$EVIDENCE_DIR" "$RUN_DIR"
chmod 755 "$RUN_DIR"
mkdir -p "$RUN_DIR/pg-a" "$RUN_DIR/pg-b" "$RUN_DIR/pg-sock-a" "$RUN_DIR/pg-sock-b" \
  "$RUN_DIR/redis-a" "$RUN_DIR/redis-b" "$RUN_DIR/brain-cwd" \
  "$RUN_DIR/pki" "$RUN_DIR/artifacts" "$RUN_DIR/dnsmasq-policy" \
  "$RUN_DIR/sentinel-a1" "$RUN_DIR/sentinel-b1" "$RUN_DIR/sentinel-b2"
touch "$RUN_DIR/pg-a.log" "$RUN_DIR/pg-b.log"
chown postgres:postgres "$RUN_DIR/pg-a" "$RUN_DIR/pg-b" "$RUN_DIR/pg-sock-a" "$RUN_DIR/pg-sock-b" \
  "$RUN_DIR/pg-a.log" "$RUN_DIR/pg-b.log"

# Local backup snapshot for the exact-restore check.
ip -j addr > "$RUN_DIR/before.addr.json"
ip -j route > "$RUN_DIR/before.route.json"
ip netns list > "$RUN_DIR/before.netns.txt"
sha256sum /etc/hosts /etc/resolv.conf /etc/wsl.conf > "$RUN_DIR/before.files.sha"
WSL_CONFIG="/mnt/c/Users/ilysm/.wslconfig"
if [ -f "$WSL_CONFIG" ]; then
  sha256sum "$WSL_CONFIG" > "$RUN_DIR/before.wslconfig.sha"
fi
{
  echo "date_utc=$STAMP"
  echo "uname=$(uname -a)"
  echo "hostname=$(hostname)"
  echo "root_netns_inode=$(stat -Lc '%i' /proc/self/ns/net)"
} > "$RUN_DIR/before.env.txt"

PG_PASS="w3pg-$(openssl rand -hex 12)"
REPL_PASS="w3repl-$(openssl rand -hex 12)"
REDIS_PASS="w3redis-$(openssl rand -hex 12)"
JWT_SECRET="$(openssl rand -hex 32)"
AGENT_ENROLL_KEY="$(openssl rand -hex 24)"
AEGIS_API_KEY="$(openssl rand -hex 24)"
MASTER_KEY_B64="$(openssl rand -base64 32 | tr -d '\r\n')"

PG_A="$RUN_DIR/pg-a"
PG_B="$RUN_DIR/pg-b"
BRAIN_A=http://$NET_A:8000
BRAIN_B=http://$NET_B:8000
DRILL_PID=""
CLEANED=0
RESTORE_ARMED=1
RESTORE_OK=0
RESULT="FAIL"

rcli() {
  REDISCLI_AUTH="$REDIS_PASS" redis-cli --no-auth-warning "$@"
}

psql_pg() {
  PGPASSWORD="$PG_PASS" psql -h "$1" -p 5432 -U postgres -d postgres \
    -v ON_ERROR_STOP=1 -Atc "$2"
}

wait_for() {
  local desc="$1" tries="$2"
  shift 2
  local i
  for i in $(seq 1 "$tries"); do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "TIMEOUT waiting for: $desc" >&2
  return 1
}

check_restore() {
  local addr_ok=0 route_ok=0 files_ok=0 wslconf_ok=1 links_ok=1 netns_ok=0
  ip -j addr > "$RUN_DIR/after.addr.json" 2>/dev/null || true
  ip -j route > "$RUN_DIR/after.route.json" 2>/dev/null || true
  ip netns list > "$RUN_DIR/after.netns.txt" 2>/dev/null || true
  sha256sum /etc/hosts /etc/resolv.conf /etc/wsl.conf > "$RUN_DIR/after.files.sha" 2>/dev/null || true
  if [ -f "$WSL_CONFIG" ]; then
    sha256sum "$WSL_CONFIG" > "$RUN_DIR/after.wslconfig.sha" 2>/dev/null || true
    if [ -f "$RUN_DIR/before.wslconfig.sha" ] && cmp -s "$RUN_DIR/before.wslconfig.sha" "$RUN_DIR/after.wslconfig.sha"; then
      wslconf_ok=1
    else
      wslconf_ok=0
    fi
  fi
  cmp -s "$RUN_DIR/before.addr.json" "$RUN_DIR/after.addr.json" && addr_ok=1 || true
  cmp -s "$RUN_DIR/before.route.json" "$RUN_DIR/after.route.json" && route_ok=1 || true
  cmp -s "$RUN_DIR/before.files.sha" "$RUN_DIR/after.files.sha" && files_ok=1 || true
  if ip netns list | awk '{print $1}' | grep -Eq "^($NS_A|$NS_B)$"; then
    netns_ok=0
  elif cmp -s "$RUN_DIR/before.netns.txt" "$RUN_DIR/after.netns.txt"; then
    netns_ok=1
  fi
  for link in "$BRIDGE" "$VETH_A_HOST" "$VETH_B_HOST"; do
    if ip link show dev "$link" >/dev/null 2>&1; then
      links_ok=0
    fi
  done
  {
    echo "addresses_restored=$([ "$addr_ok" -eq 1 ] && echo true || echo false)"
    echo "routes_restored=$([ "$route_ok" -eq 1 ] && echo true || echo false)"
    echo "etc_files_restored=$([ "$files_ok" -eq 1 ] && echo true || echo false)"
    echo "wslconfig_restored=$([ "$wslconf_ok" -eq 1 ] && echo true || echo false)"
    echo "namespaces_removed=$([ "$netns_ok" -eq 1 ] && echo true || echo false)"
    echo "temp_links_removed=$([ "$links_ok" -eq 1 ] && echo true || echo false)"
  } > "$EVIDENCE_DIR/restore-check.txt"
  cat > "$EVIDENCE_DIR/restore-check.json" <<EOF
{
  "schema": "aegis-wsl-multihost-restore-v1",
  "timestamp_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "addresses_restored": $([ "$addr_ok" -eq 1 ] && echo true || echo false),
  "routes_restored": $([ "$route_ok" -eq 1 ] && echo true || echo false),
  "etc_files_restored": $([ "$files_ok" -eq 1 ] && echo true || echo false),
  "wslconfig_restored": $([ "$wslconf_ok" -eq 1 ] && echo true || echo false),
  "namespaces_removed": $([ "$netns_ok" -eq 1 ] && echo true || echo false),
  "temp_links_removed": $([ "$links_ok" -eq 1 ] && echo true || echo false)
}
EOF
  if [ "$addr_ok" -eq 1 ] && [ "$route_ok" -eq 1 ] && [ "$files_ok" -eq 1 ] \
     && [ "$wslconf_ok" -eq 1 ] && [ "$netns_ok" -eq 1 ] && [ "$links_ok" -eq 1 ]; then
    RESTORE_OK=1
  else
    RESTORE_OK=0
  fi
}

cleanup() {
  set +e
  if [ "$CLEANED" -eq 1 ]; then
    return 0
  fi
  CLEANED=1
  if [ -n "$DRILL_PID" ] && kill -0 "$DRILL_PID" 2>/dev/null; then
    kill "$DRILL_PID" 2>/dev/null
    sleep 1
    kill -9 "$DRILL_PID" 2>/dev/null
  fi
  for pf in "$RUN_DIR"/brain-a.pid "$RUN_DIR"/brain-b.pid; do
    if [ -f "$pf" ]; then
      kill "$(cat "$pf")" 2>/dev/null
    fi
  done
  sleep 1
  for pf in "$RUN_DIR"/brain-a.pid "$RUN_DIR"/brain-b.pid \
            "$RUN_DIR"/redis-a.pid "$RUN_DIR"/redis-b.pid; do
    if [ -f "$pf" ]; then
      kill -9 "$(cat "$pf")" 2>/dev/null
    fi
  done
  for sf in "$RUN_DIR"/sentinel-a1/sentinel.pid "$RUN_DIR"/sentinel-b1/sentinel.pid \
            "$RUN_DIR"/sentinel-b2/sentinel.pid; do
    if [ -f "$sf" ]; then
      kill -9 "$(cat "$sf")" 2>/dev/null
    fi
  done
  for pair in "$NS_A:$PG_A" "$NS_B:$PG_B"; do
    ns="${pair%%:*}"
    dir="${pair##*:}"
    if ip netns list | awk '{print $1}' | grep -qx "$ns"; then
      ip netns exec "$ns" runuser -u postgres -- "$PG_BIN/pg_ctl" -D "$dir" -m immediate stop >/dev/null 2>&1
    fi
  done
  sleep 1
  for ns in "$NS_A" "$NS_B"; do
    if ip netns list | awk '{print $1}' | grep -qx "$ns"; then
      pids="$(ip netns pids "$ns" 2>/dev/null)"
      if [ -n "$pids" ]; then
        kill -9 $pids 2>/dev/null
      fi
      sleep 1
      ip netns del "$ns" >/dev/null 2>&1
    fi
  done
  ip link del "$VETH_A_HOST" >/dev/null 2>&1
  ip link del "$VETH_B_HOST" >/dev/null 2>&1
  ip link del "$BRIDGE" >/dev/null 2>&1
  sleep 1

  if [ -d "$EVIDENCE_DIR" ] && [ -d "$RUN_DIR" ]; then
    mkdir -p "$EVIDENCE_DIR/runtime"
    for f in "$RUN_DIR"/*.log "$RUN_DIR/drill.out" "$RUN_DIR/topology.txt" \
             "$RUN_DIR/readiness-before.txt" "$RUN_DIR/post-failover.txt" \
             "$RUN_DIR/failover-trigger.log" "$RUN_DIR/before.env.txt" \
             "$RUN_DIR/before.addr.json" "$RUN_DIR/before.route.json" \
             "$RUN_DIR/before.netns.txt" "$RUN_DIR/before.files.sha" \
             "$RUN_DIR/before.wslconfig.sha" "$RUN_DIR/after.addr.json" \
             "$RUN_DIR/after.route.json" "$RUN_DIR/after.netns.txt" \
             "$RUN_DIR/after.files.sha" "$RUN_DIR/after.wslconfig.sha"; do
      [ -f "$f" ] && cp "$f" "$EVIDENCE_DIR/runtime/" 2>/dev/null
    done
    for f in "$RUN_DIR"/sentinel-*/sentinel.log; do
      if [ -f "$f" ]; then
        cp "$f" "$EVIDENCE_DIR/runtime/$(basename "$(dirname "$f")").log" 2>/dev/null
      fi
    done
  fi
  if [ "$RESTORE_ARMED" -eq 1 ] && [ -f "$RUN_DIR/before.addr.json" ]; then
    check_restore
  fi
  if [ "$RESULT" != "PASS" ] && [ -d "$RUN_DIR" ]; then
    cp "$RUN_DIR"/*.log "$EVIDENCE_DIR/" 2>/dev/null
  fi
  rm -rf "$RUN_DIR" >/dev/null 2>&1
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---------------------------------------------------------------------------
# 1. Private bridge + two isolated network namespaces (the two "hosts")
# ---------------------------------------------------------------------------
ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add "$BRIDGE" type bridge
ip link set "$BRIDGE" up
ip addr add 172.28.10.1/24 dev "$BRIDGE"
ip link add "$VETH_A_HOST" type veth peer name "$VETH_A"
ip link add "$VETH_B_HOST" type veth peer name "$VETH_B"
ip link set "$VETH_A_HOST" master "$BRIDGE"
ip link set "$VETH_B_HOST" master "$BRIDGE"
ip link set "$VETH_A_HOST" up
ip link set "$VETH_B_HOST" up
ip link set "$VETH_A" netns "$NS_A"
ip link set "$VETH_B" netns "$NS_B"

for spec in "$NS_A:$VETH_A:$NET_A" "$NS_B:$VETH_B:$NET_B"; do
  IFS=: read -r ns iface ip <<< "$spec"
  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip addr add "${ip}/24" dev "$iface"
  ip netns exec "$ns" ip link set "$iface" up
  ip netns exec "$ns" ip route add default via 172.28.10.1
done

ping -c 1 -W 2 "$NET_A" >/dev/null
ping -c 1 -W 2 "$NET_B" >/dev/null
ip netns exec "$NS_A" ping -c 1 -W 2 "$NET_B" >/dev/null
ip netns exec "$NS_B" ping -c 1 -W 2 "$NET_A" >/dev/null

{
  echo "=== topology $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
  echo "root_netns_inode=$(stat -Lc '%i' /proc/self/ns/net)"
  echo "ns_a_inode=$(ip netns exec "$NS_A" stat -Lc '%i' /proc/self/ns/net)"
  echo "ns_b_inode=$(ip netns exec "$NS_B" stat -Lc '%i' /proc/self/ns/net)"
  echo "--- root ---"
  ip -br addr show "$BRIDGE"
  echo "--- $NS_A ($NET_A) ---"
  ip netns exec "$NS_A" ip -br addr
  ip netns exec "$NS_A" ip route
  echo "--- $NS_B ($NET_B) ---"
  ip netns exec "$NS_B" ip -br addr
  ip netns exec "$NS_B" ip route
  echo "--- ping $NS_A -> $NS_B ---"
  ip netns exec "$NS_A" ping -c 1 -W 2 "$NET_B"
  echo "--- ping root -> VIPs before failover ---"
  echo "pg_vip=$PG_VIP redis_vip=$REDIS_VIP"
} > "$RUN_DIR/topology.txt"

# ---------------------------------------------------------------------------
# 2. PostgreSQL 19 streaming replication across the two namespaces
# ---------------------------------------------------------------------------
printf '%s\n' "$PG_PASS" > "$RUN_DIR/pgpass"
chown postgres:postgres "$RUN_DIR/pgpass"
chmod 600 "$RUN_DIR/pgpass"
ip netns exec "$NS_A" runuser -u postgres -- "$PG_BIN/initdb" \
  -D "$PG_A" -U postgres --auth-local=trust --auth-host=scram-sha-256 \
  --pwfile="$RUN_DIR/pgpass" --encoding=UTF8 --no-locale \
  > "$RUN_DIR/initdb-a.log" 2>&1
cat >> "$PG_A/pg_hba.conf" <<'EOF'
host    all             all             172.28.10.0/24          scram-sha-256
host    replication     replicator      172.28.10.0/24          scram-sha-256
EOF
chown postgres:postgres "$PG_A/pg_hba.conf"

ip netns exec "$NS_A" runuser -u postgres -- "$PG_BIN/pg_ctl" \
  -D "$PG_A" -l "$RUN_DIR/pg-a.log" \
  -o "-c listen_addresses=0.0.0.0 -c port=5432 -c unix_socket_directories=$RUN_DIR/pg-sock-a -c wal_level=replica -c max_wal_senders=5 -c hot_standby=on" \
  start >/dev/null
wait_for "PostgreSQL primary ready" 60 pg_isready -h "$NET_A" -p 5432 -U postgres

psql_pg "$NET_A" "CREATE ROLE replicator WITH REPLICATION LOGIN PASSWORD '$REPL_PASS';" >/dev/null
psql_pg "$NET_A" "CREATE DATABASE aegis_db OWNER postgres;" >/dev/null

ip netns exec "$NS_B" runuser -u postgres -- env PGPASSWORD="$REPL_PASS" \
  "$PG_BIN/pg_basebackup" -h "$NET_A" -p 5432 -U replicator \
  -D "$PG_B" -Fp -Xs -R -c fast -P > "$RUN_DIR/basebackup.log" 2>&1
chown postgres:postgres "$PG_B"
chmod 700 "$PG_B"
ip netns exec "$NS_B" runuser -u postgres -- "$PG_BIN/pg_ctl" \
  -D "$PG_B" -l "$RUN_DIR/pg-b.log" \
  -o "-c listen_addresses=0.0.0.0 -c port=5432 -c unix_socket_directories=$RUN_DIR/pg-sock-b -c hot_standby=on" \
  start >/dev/null
wait_for "PostgreSQL standby ready" 60 pg_isready -h "$NET_B" -p 5432 -U postgres
wait_for "PostgreSQL streaming replication" 60 bash -c \
  "PGPASSWORD='$PG_PASS' psql -h '$NET_A' -U postgres -d postgres -Atc \"select state from pg_stat_replication limit 1\" | grep -qx streaming"
wait_for "PostgreSQL standby in recovery" 30 bash -c \
  "PGPASSWORD='$PG_PASS' psql -h '$NET_B' -U postgres -d postgres -Atc 'select pg_is_in_recovery()' | grep -qx t"

psql_pg "$NET_A" "CREATE TABLE w3_repl_probe(id int primary key, note text); INSERT INTO w3_repl_probe VALUES (1, 'before-failover');" >/dev/null
wait_for "PostgreSQL row replicated to standby" 60 bash -c \
  "PGPASSWORD='$PG_PASS' psql -h '$NET_B' -U postgres -d postgres -Atc 'select note from w3_repl_probe where id=1' | grep -qx before-failover"

ip netns exec "$NS_A" ip addr add "${PG_VIP}/32" dev "$VETH_A"
wait_for "PostgreSQL VIP reachable" 30 bash -c \
  "PGPASSWORD='$PG_PASS' psql -h '$PG_VIP' -U postgres -d postgres -Atc 'select 1' | grep -qx 1"

# ---------------------------------------------------------------------------
# 3. Redis master/replica + 3 Sentinels across the two namespaces
# ---------------------------------------------------------------------------
ip netns exec "$NS_A" redis-server --port 6379 --bind 0.0.0.0 --protected-mode no \
  --requirepass "$REDIS_PASS" --masterauth "$REDIS_PASS" \
  --dir "$RUN_DIR/redis-a" --appendonly no --daemonize no \
  --logfile "$RUN_DIR/redis-a.log" --pidfile "$RUN_DIR/redis-a.pid" >/dev/null 2>&1 &
ip netns exec "$NS_B" redis-server --port 6379 --bind 0.0.0.0 --protected-mode no \
  --requirepass "$REDIS_PASS" --masterauth "$REDIS_PASS" \
  --replicaof "$NET_A" 6379 \
  --dir "$RUN_DIR/redis-b" --appendonly no --daemonize no \
  --logfile "$RUN_DIR/redis-b.log" --pidfile "$RUN_DIR/redis-b.pid" >/dev/null 2>&1 &
wait_for "Redis master ready" 60 rcli -h "$NET_A" -p 6379 PING
wait_for "Redis replica link up" 60 bash -c \
  "REDISCLI_AUTH='$REDIS_PASS' redis-cli --no-auth-warning -h '$NET_B' -p 6379 INFO replication | grep -q 'master_link_status:up' && REDISCLI_AUTH='$REDIS_PASS' redis-cli --no-auth-warning -h '$NET_B' -p 6379 INFO replication | grep -q 'role:slave'"

ip netns exec "$NS_A" ip addr add "${REDIS_VIP}/32" dev "$VETH_A"
wait_for "Redis VIP reachable" 30 rcli -h "$REDIS_VIP" -p 6379 PING
rcli -h "$REDIS_VIP" -p 6379 SET w3:repl-probe before-failover >/dev/null
wait_for "Redis key replicated to replica" 60 bash -c \
  "REDISCLI_AUTH='$REDIS_PASS' redis-cli --no-auth-warning -h '$NET_B' -p 6379 GET w3:repl-probe | grep -qx before-failover"

for spec in "$NS_A:sentinel-a1:26379:$NET_A" "$NS_B:sentinel-b1:26379:$NET_B" "$NS_B:sentinel-b2:26380:$NET_B"; do
  IFS=: read -r ns sname port announce <<< "$spec"
  cfg="$RUN_DIR/$sname/sentinel.conf"
  cat > "$cfg" <<EOF
port $port
bind 0.0.0.0
protected-mode no
daemonize no
pidfile $RUN_DIR/$sname/sentinel.pid
logfile $RUN_DIR/$sname/sentinel.log
dir $RUN_DIR/$sname
sentinel monitor aegis-master $NET_A 6379 2
sentinel auth-pass aegis-master $REDIS_PASS
sentinel down-after-milliseconds aegis-master 1000
sentinel failover-timeout aegis-master 10000
sentinel parallel-syncs aegis-master 1
sentinel announce-ip $announce
sentinel announce-port $port
EOF
  ip netns exec "$ns" redis-server "$cfg" --sentinel >/dev/null 2>&1 &
done

wait_for "Sentinel A ready" 60 redis-cli -h "$NET_A" -p 26379 PING
wait_for "Sentinel B1 ready" 60 redis-cli -h "$NET_B" -p 26379 PING
wait_for "Sentinel B2 ready" 60 redis-cli -h "$NET_B" -p 26380 PING
for host_port in "$NET_A:26379" "$NET_B:26379" "$NET_B:26380"; do
  host="${host_port%:*}"
  port="${host_port##*:}"
  wait_for "Sentinel $host:$port sees replica" 120 bash -c \
    "redis-cli -h '$host' -p '$port' SENTINEL replicas aegis-master | grep -q '$NET_B'"
done
wait_for "Sentinel master reported" 60 bash -c \
  "redis-cli -h '$NET_B' -p 26379 SENTINEL get-master-addr-by-name aegis-master | paste -sd: - | grep -qx '$NET_A:6379'"

# ---------------------------------------------------------------------------
# 4. Two real Aegis Brain replicas, one per namespace, through the VIPs
# ---------------------------------------------------------------------------
BRAIN_ENV=(
  "PATH=$VENV/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  "HOME=$RUN_DIR/brain-cwd"
  "LANG=C.UTF-8"
  "PYTHONPATH=$BRAIN_SRC"
  "PYTHONUNBUFFERED=1"
  "DATABASE_URL=postgresql+asyncpg://postgres:${PG_PASS}@${PG_VIP}:5432/aegis_db"
  "DB_POOL_SIZE=5"
  "DB_MAX_OVERFLOW=5"
  "DB_POOL_TIMEOUT=10"
  "REDIS_URL=redis://:${REDIS_PASS}@${REDIS_VIP}:6379/0"
  "REDIS_HOST=$REDIS_VIP"
  "REDIS_PORT=6379"
  "REDIS_PASSWORD=$REDIS_PASS"
  "RATE_LIMIT_STORAGE_URI=redis://:${REDIS_PASS}@${REDIS_VIP}:6379/0"
  "JWT_SECRET=$JWT_SECRET"
  "AGENT_ENROLL_KEY=$AGENT_ENROLL_KEY"
  "AEGIS_API_KEY=$AEGIS_API_KEY"
  "MASTER_KEY_B64=$MASTER_KEY_B64"
  "ALLOW_OPEN_REGISTRATION=false"
  "DEBUG=false"
  "AEGIS_PROFILE=lab"
  "COOKIE_SECURE=false"
  "PKI_DIR=$RUN_DIR/pki"
  "ARTIFACT_DIR=$RUN_DIR/artifacts"
  "POLICY_DNSMASQ_DIR=$RUN_DIR/dnsmasq-policy"
  "ALLOWED_ORIGINS=http://localhost:3000"
  "PUBLIC_BASE_URL=http://aegis.local"
  "KRAKEN_INGEST_ENABLED=false"
  "KRAKEN_SSO_ENABLED=false"
)

wait_brain_ready() {
  local name="$1" url="$2" pidfile="$3" log="$4"
  local i body
  for i in $(seq 1 240); do
    body="$(curl -fsS --max-time 5 "$url/health/ready" 2>/dev/null || true)"
    if printf '%s' "$body" | grep -q '"status":"ready"'; then
      printf '%s\n' "$body"
      return 0
    fi
    if [ -f "$pidfile" ] && ! kill -0 "$(cat "$pidfile")" 2>/dev/null; then
      echo "Brain $name exited before readiness" >&2
      tail -80 "$log" >&2 || true
      return 1
    fi
    sleep 1
  done
  echo "Brain $name readiness timeout" >&2
  tail -80 "$log" >&2 || true
  return 1
}

( cd "$RUN_DIR/brain-cwd" && exec ip netns exec "$NS_A" env -i "${BRAIN_ENV[@]}" \
  "$VENV/bin/uvicorn" app.main:app --host "$NET_A" --port 8000 --workers 1 --http h11 --log-level info ) \
  > "$RUN_DIR/brain-a.log" 2>&1 &
echo $! > "$RUN_DIR/brain-a.pid"
ready_a="$(wait_brain_ready A "$BRAIN_A" "$RUN_DIR/brain-a.pid" "$RUN_DIR/brain-a.log")"

( cd "$RUN_DIR/brain-cwd" && exec ip netns exec "$NS_B" env -i "${BRAIN_ENV[@]}" \
  "$VENV/bin/uvicorn" app.main:app --host "$NET_B" --port 8000 --workers 1 --http h11 --log-level info ) \
  > "$RUN_DIR/brain-b.log" 2>&1 &
echo $! > "$RUN_DIR/brain-b.pid"
ready_b="$(wait_brain_ready B "$BRAIN_B" "$RUN_DIR/brain-b.pid" "$RUN_DIR/brain-b.log")"

{
  echo "brain_a_ready=$ready_a"
  echo "brain_b_ready=$ready_b"
  echo "pg_before=$(psql_pg "$NET_A" 'select case when pg_is_in_recovery() then $$replica$$ else $$primary$$ end')"
  echo "pg_before_standby=$(psql_pg "$NET_B" 'select case when pg_is_in_recovery() then $$replica$$ else $$primary$$ end')"
  echo "redis_before=$(redis-cli -h "$NET_B" -p 26379 SENTINEL get-master-addr-by-name aegis-master | paste -sd: -)"
  echo "brain_a_lost=$(curl -fsS --max-time 10 "$BRAIN_A/metrics" | awk '$1 == "aegis_events_lost_total" {sum += $NF} END {print sum + 0}')"
  echo "brain_b_lost=$(curl -fsS --max-time 10 "$BRAIN_B/metrics" | awk '$1 == "aegis_events_lost_total" {sum += $NF} END {print sum + 0}')"
} > "$RUN_DIR/readiness-before.txt"

# ---------------------------------------------------------------------------
# 5. External failover trigger + the product multi-host drill
# ---------------------------------------------------------------------------
trigger_failover() {
  echo "trigger_start=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  # Let the drill complete its initial poll and enter the wait interval.
  sleep 2
  local t0 t0_iso brain_ready
  t0="$(date -u +%s)"
  t0_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "failover_start=$t0_iso"

  # PostgreSQL: abrupt primary stop, promote standby, move the VIP.
  ip netns exec "$NS_A" runuser -u postgres -- "$PG_BIN/pg_ctl" -D "$PG_A" -m immediate stop \
    >> "$RUN_DIR/failover-trigger.log" 2>&1 || true
  ip netns exec "$NS_B" runuser -u postgres -- "$PG_BIN/pg_ctl" -D "$PG_B" promote \
    >> "$RUN_DIR/failover-trigger.log" 2>&1 || true
  local i state=""
  for i in $(seq 1 60); do
    state="$(PGPASSWORD="$PG_PASS" psql -h "$NET_B" -U postgres -d postgres -Atc 'select pg_is_in_recovery()' 2>/dev/null || true)"
    [ "$state" = "f" ] && break
    sleep 0.5
  done
  [ "$state" = "f" ] || { echo "PostgreSQL standby did not promote" >&2; return 1; }
  ip netns exec "$NS_A" ip addr del "${PG_VIP}/32" dev "$VETH_A" 2>/dev/null || true
  ip netns exec "$NS_B" ip addr add "${PG_VIP}/32" dev "$VETH_B" 2>/dev/null || true
  ip neigh del "$PG_VIP" dev "$BRIDGE" 2>/dev/null || true
  ip netns exec "$NS_A" ip neigh del "$PG_VIP" dev "$VETH_A" 2>/dev/null || true
  ip netns exec "$NS_B" ip neigh del "$PG_VIP" dev "$VETH_B" 2>/dev/null || true
  local vip_ok=""
  for i in $(seq 1 60); do
    vip_ok="$(PGPASSWORD="$PG_PASS" psql -h "$PG_VIP" -U postgres -d postgres -Atc \
      'select case when pg_is_in_recovery() then $$replica$$ else $$primary$$ end' 2>/dev/null || true)"
    [ "$vip_ok" = "primary" ] && break
    sleep 0.5
  done
  [ "$vip_ok" = "primary" ] || { echo "PostgreSQL VIP did not reach promoted primary (got $vip_ok)" >&2; return 1; }

  # Redis: kill master, wait for Sentinel failover, move the VIP.
  kill -9 "$(cat "$RUN_DIR/redis-a.pid" 2>/dev/null)" 2>/dev/null || true
  local master_addr=""
  for i in $(seq 1 120); do
    master_addr="$(redis-cli -h "$NET_B" -p 26379 SENTINEL get-master-addr-by-name aegis-master 2>/dev/null | paste -sd: - || true)"
    [ "$master_addr" = "$NET_B:6379" ] && break
    sleep 0.5
  done
  [ "$master_addr" = "$NET_B:6379" ] || { echo "Redis Sentinel did not promote standby (got $master_addr)" >&2; return 1; }
  local role=""
  for i in $(seq 1 60); do
    role="$(REDISCLI_AUTH="$REDIS_PASS" redis-cli --no-auth-warning -h "$NET_B" -p 6379 INFO replication 2>/dev/null | tr -d '\r' | awk -F: '$1 == "role" {print $2}')"
    [ "$role" = "master" ] && break
    sleep 0.5
  done
  [ "$role" = "master" ] || { echo "Redis promoted node is not master" >&2; return 1; }
  ip netns exec "$NS_A" ip addr del "${REDIS_VIP}/32" dev "$VETH_A" 2>/dev/null || true
  ip netns exec "$NS_B" ip addr add "${REDIS_VIP}/32" dev "$VETH_B" 2>/dev/null || true
  ip neigh del "$REDIS_VIP" dev "$BRIDGE" 2>/dev/null || true
  ip netns exec "$NS_A" ip neigh del "$REDIS_VIP" dev "$VETH_A" 2>/dev/null || true
  ip netns exec "$NS_B" ip neigh del "$REDIS_VIP" dev "$VETH_B" 2>/dev/null || true
  local redis_ok=""
  for i in $(seq 1 60); do
    if rcli -h "$REDIS_VIP" -p 6379 PING 2>/dev/null | grep -qx PONG; then
      redis_ok="PONG"
      break
    fi
    sleep 0.5
  done
  [ "$redis_ok" = "PONG" ] || { echo "Redis VIP did not recover" >&2; return 1; }

  # Post-failover readiness observed directly through both Brain endpoints.
  brain_ready=0
  for i in $(seq 1 120); do
    if curl -fsS --max-time 5 "$BRAIN_A/health/ready" 2>/dev/null | jq -e '.status == "ready"' >/dev/null 2>&1 \
       && curl -fsS --max-time 5 "$BRAIN_B/health/ready" 2>/dev/null | jq -e '.status == "ready"' >/dev/null 2>&1; then
      brain_ready=1
      break
    fi
    sleep 0.5
  done
  [ "$brain_ready" -eq 1 ] || { echo "Brain readiness did not recover after VIP move" >&2; return 1; }
  local t1 rto
  t1="$(date -u +%s)"
  rto=$((t1 - t0))
  echo "brain_ready_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "rto_seconds=$rto"
  echo "pg_vip_role=primary"
  echo "redis_sentinel_master=$master_addr"
  echo "redis_vip_ping=$redis_ok"
  echo "trigger_done=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}

(
  cd "$ROOT"
  export BRAIN_URLS="$BRAIN_A,$BRAIN_B"
  export PG_MEMBERS="postgresql://postgres:${PG_PASS}@${NET_A}:5432/aegis_db,postgresql://postgres:${PG_PASS}@${NET_B}:5432/aegis_db"
  export REDIS_SENTINELS="${NET_B}:26379,${NET_B}:26380,${NET_A}:26379"
  export REDIS_MASTER_NAME="aegis-master"
  export REDIS_SENTINEL_PASSWORD=""
  export CURL_INSECURE=0
  export TIMEOUT=300
  export INTERVAL=20
  exec bash scripts/multi_host_failure_drill.sh --yes
) > "$RUN_DIR/drill.out" 2>&1 &
DRILL_PID=$!

triggered=0
for i in $(seq 1 120); do
  if grep -q "Trigger the external" "$RUN_DIR/drill.out" 2>/dev/null; then
    trigger_failover >> "$RUN_DIR/failover-trigger.log" 2>&1
    triggered=1
    break
  fi
  if ! kill -0 "$DRILL_PID" 2>/dev/null; then
    echo "Drill exited before trigger prompt" >&2
    cat "$RUN_DIR/drill.out" >&2 || true
    exit 1
  fi
  sleep 0.5
done
if [ "$triggered" -ne 1 ]; then
  echo "Drill did not reach trigger prompt" >&2
  cat "$RUN_DIR/drill.out" >&2 || true
  exit 1
fi
if ! wait "$DRILL_PID"; then
  echo "multi_host_failure_drill.sh failed" >&2
  cat "$RUN_DIR/drill.out" >&2 || true
  exit 1
fi
DRILL_PID=""

cat "$RUN_DIR/drill.out"
EVIDENCE_JSON="$(sed -n 's/^Multi-host failover evidence: //p' "$RUN_DIR/drill.out" | tail -1)"
[ -n "$EVIDENCE_JSON" ] && [ -f "$EVIDENCE_JSON" ] || { echo "drill evidence JSON not found" >&2; exit 1; }
cp "$EVIDENCE_JSON" "$EVIDENCE_DIR/multihost-failover.json"
jq -e '
  .passed == true and
  .brain_urls == 2 and
  .pg_members_configured == true and
  .redis_sentinels_configured == true and
  (.pg_before != .pg_after) and
  (.redis_master_before != .redis_master_after) and
  (.lost_after <= .lost_before)
' "$EVIDENCE_DIR/multihost-failover.json" > "$RUN_DIR/evidence-validation.txt"
cat "$EVIDENCE_DIR/multihost-failover.json"

brain_ready_a_after="$(curl -fsS --max-time 10 "$BRAIN_A/health/ready")"
brain_ready_b_after="$(curl -fsS --max-time 10 "$BRAIN_B/health/ready")"
printf '%s' "$brain_ready_a_after" | jq -e '.status == "ready"' >/dev/null
printf '%s' "$brain_ready_b_after" | jq -e '.status == "ready"' >/dev/null
pg_probe_after="$(psql_pg "$PG_VIP" "select note from w3_repl_probe where id=1")"
redis_probe_vip="$(rcli -h "$REDIS_VIP" -p 6379 GET w3:repl-probe)"
redis_probe_b="$(REDISCLI_AUTH="$REDIS_PASS" redis-cli --no-auth-warning -h "$NET_B" -p 6379 GET w3:repl-probe)"
[ "$pg_probe_after" = "before-failover" ] || { echo "PostgreSQL probe row lost after failover" >&2; exit 1; }
[ "$redis_probe_vip" = "before-failover" ] || { echo "Redis probe key lost after failover (VIP)" >&2; exit 1; }
[ "$redis_probe_b" = "before-failover" ] || { echo "Redis probe key lost after failover (promoted node)" >&2; exit 1; }

{
  echo "=== post-failover $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
  echo "pg_vip_state=$(psql_pg "$PG_VIP" 'select case when pg_is_in_recovery() then $$replica$$ else $$primary$$ end')"
  psql_pg "$PG_VIP" "INSERT INTO w3_repl_probe(id, note) VALUES (2, 'after-failover') ON CONFLICT (id) DO UPDATE SET note = EXCLUDED.note; SELECT id || ':' || note FROM w3_repl_probe ORDER BY id;"
  echo "pg_probe_row1=$pg_probe_after"
  echo "redis_probe_vip=$redis_probe_vip"
  echo "redis_probe_promoted=$redis_probe_b"
  echo "rpo_probe_loss=0"
  echo "redis_vip_set=$(rcli -h "$REDIS_VIP" -p 6379 SET w3:after-failover ok)"
  echo "redis_vip_get=$(rcli -h "$REDIS_VIP" -p 6379 GET w3:after-failover)"
  echo "redis_b_get=$(REDISCLI_AUTH="$REDIS_PASS" redis-cli --no-auth-warning -h "$NET_B" -p 6379 GET w3:after-failover)"
  echo "brain_a_ready_after=$brain_ready_a_after"
  echo "brain_b_ready_after=$brain_ready_b_after"
  echo "brain_a_lost_after=$(curl -fsS --max-time 10 "$BRAIN_A/metrics" | awk '$1 == "aegis_events_lost_total" {sum += $NF} END {print sum + 0}')"
  echo "brain_b_lost_after=$(curl -fsS --max-time 10 "$BRAIN_B/metrics" | awk '$1 == "aegis_events_lost_total" {sum += $NF} END {print sum + 0}')"
} > "$RUN_DIR/post-failover.txt"
cat "$RUN_DIR/post-failover.txt"

RESULT="PASS"
cleanup
if [ "$RESTORE_OK" -ne 1 ]; then
  echo "RESTORE CHECK FAILED" >&2
  cat "$EVIDENCE_DIR/restore-check.txt" >&2 || true
  exit 1
fi
echo "W3_WSL_MULTIHOST_DRILL_PASS evidence=$EVIDENCE_DIR"
exit 0
