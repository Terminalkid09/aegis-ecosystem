#!/bin/sh
set -eu

cd /opt/aegis/kraken

# Offline variant: verify and load the embedded OCI archive, never build from
# source or contact a registry. Fail closed if the archive is tampered.
if [ -f /opt/aegis/kraken/offline/images.tar.gz ]; then
    if [ -r /usr/local/lib/aegis/kraken-offline-runtime.sh ]; then
        # shellcheck disable=SC1091
        . /usr/local/lib/aegis/kraken-offline-runtime.sh
    else
        echo "offline images present but /usr/local/lib/aegis/kraken-offline-runtime.sh is missing" >&2
        exit 1
    fi
    offline_prepare /opt/aegis/kraken/offline /var/lib/aegis/kraken || {
        echo "offline images verification/load failed; refusing to build from the network" >&2
        exit 1
    }
    exit 0
fi

if [ -f /var/lib/aegis/kraken/images.ok ] && [ "${AEGIS_FORCE_BUILD:-0}" != "1" ]; then
    exit 0
fi

docker compose --env-file /etc/aegis/kraken.env build
install -d -m 0755 /var/lib/aegis/kraken
touch /var/lib/aegis/kraken/images.ok
