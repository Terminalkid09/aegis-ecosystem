#!/bin/sh
# Bring up the shared Aegis Suite monitoring stack.
set -eu

cd /opt/aegis/monitoring
if ! docker network inspect aegis_shared >/dev/null 2>&1; then
    docker network create aegis_shared >/dev/null
fi
exec docker compose --env-file /etc/aegis/monitoring.env up -d --remove-orphans
