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
    offline_runtime=""
    for candidate in \
        /usr/local/lib/aegis/aegis-offline-runtime.sh \
        /usr/local/lib/aegis/kraken-offline-runtime.sh; do
        if [ -r "$candidate" ]; then
            offline_runtime="$candidate"
            break
        fi
    done
    if [ -n "$offline_runtime" ]; then
        # shellcheck disable=SC1091
        . "$offline_runtime"
    else
        echo "offline images present but no per-package offline runtime helper is installed" >&2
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
