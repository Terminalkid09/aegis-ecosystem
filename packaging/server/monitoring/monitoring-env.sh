#!/bin/sh
# Generate /etc/aegis/monitoring.env for the shared Aegis Suite monitoring stack.
set -eu
umask 077

rand_hex() {
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}

cat <<EOF
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=$(rand_hex)
PROM_PORT_EXTERNAL=${PROM_PORT_EXTERNAL:-9090}
GRAFANA_PORT_EXTERNAL=${GRAFANA_PORT_EXTERNAL:-3001}
ALERTMANAGER_PORT_EXTERNAL=${ALERTMANAGER_PORT_EXTERNAL:-9093}
PROM_RETENTION_DAYS=${PROM_RETENTION_DAYS:-14d}
GRAFANA_ROOT_URL=${GRAFANA_ROOT_URL:-http://localhost:3001}
EOF
