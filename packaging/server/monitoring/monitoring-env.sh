#!/bin/sh
# Generate /etc/aegis/monitoring.env for the shared Aegis Suite monitoring stack.
set -eu
umask 077

rand_hex() {
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}

prom_port="${PROM_PORT_EXTERNAL:-9090}"
grafana_port="${GRAFANA_PORT_EXTERNAL:-3001}"
alert_port="${ALERTMANAGER_PORT_EXTERNAL:-9093}"
bind_address="${MONITORING_BIND_ADDRESS:-127.0.0.1}"
grafana_root="${GRAFANA_ROOT_URL:-http://localhost:$grafana_port}"

cat <<EOF
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=$(rand_hex)
MONITORING_BIND_ADDRESS=$bind_address
PROM_PORT_EXTERNAL=$prom_port
GRAFANA_PORT_EXTERNAL=$grafana_port
ALERTMANAGER_PORT_EXTERNAL=$alert_port
PROM_RETENTION_DAYS=${PROM_RETENTION_DAYS:-14d}
GRAFANA_ROOT_URL=$grafana_root
EOF
