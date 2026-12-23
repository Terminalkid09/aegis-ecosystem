#!/bin/sh
# Bring up the shared Aegis Suite monitoring stack.
set -eu

cd /opt/aegis/monitoring
if ! docker network inspect aegis_shared >/dev/null 2>&1; then
    docker network create aegis_shared >/dev/null
fi

# Offline suite variants embed the OCI archive under the Aegis or Kraken
# package. Load and verify it before starting monitoring, and never pull.
offline_dir=""
if [ -f /opt/aegis/server/offline/images.tar.gz ]; then
    offline_dir=/opt/aegis/server/offline
elif [ -f /opt/aegis/kraken/offline/images.tar.gz ]; then
    offline_dir=/opt/aegis/kraken/offline
fi
if [ -n "$offline_dir" ]; then
    if [ -r /usr/local/lib/aegis/offline-runtime.sh ]; then
        # shellcheck disable=SC1091
        . /usr/local/lib/aegis/offline-runtime.sh
    else
        echo "offline images present but /usr/local/lib/aegis/offline-runtime.sh is missing" >&2
        exit 1
    fi
    offline_prepare "$offline_dir" /var/lib/aegis/monitoring || {
        echo "offline images verification/load failed; refusing to pull monitoring images" >&2
        exit 1
    }
    exec docker compose --env-file /etc/aegis/monitoring.env up -d --remove-orphans \
        --no-build --pull never
fi
exec docker compose --env-file /etc/aegis/monitoring.env up -d --remove-orphans
