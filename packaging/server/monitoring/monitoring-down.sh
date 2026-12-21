#!/bin/sh
# Stop the shared Aegis Suite monitoring stack; keeps volumes and config.
set -eu

cd /opt/aegis/monitoring
exec docker compose --env-file /etc/aegis/monitoring.env down
