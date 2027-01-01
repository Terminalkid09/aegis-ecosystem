#!/bin/sh
set -eu

cd /opt/aegis/server

# The unit starts before Compose. If another service now owns the dashboard
# port, select a free one before the stack is brought up. This keeps the
# recorded env, the published port and aegisctl url in sync.
if [ -x /usr/local/lib/aegis/ensure-ui-port.sh ]; then
    /usr/local/lib/aegis/ensure-ui-port.sh || exit 1
fi

# Offline variant: verify and load the embedded OCI archive, never build from
# source or contact a registry. Fail closed if the checksum or manifest is bad.
if [ -f /opt/aegis/server/offline/images.tar.gz ]; then
    if [ -r /usr/local/lib/aegis/aegis-offline-runtime.sh ]; then
        # shellcheck disable=SC1091
        . /usr/local/lib/aegis/aegis-offline-runtime.sh
    else
        echo "offline images present but /usr/local/lib/aegis/aegis-offline-runtime.sh is missing" >&2
        exit 1
    fi
    offline_prepare /opt/aegis/server/offline /var/lib/aegis/server || {
        echo "offline images verification/load failed; refusing to build from the network" >&2
        exit 1
    }
    exit 0
fi

if [ -f /var/lib/aegis/server/images.ok ] && [ "${AEGIS_FORCE_BUILD:-0}" != "1" ]; then
    exit 0
fi

docker compose --env-file /etc/aegis/server.env build
install -d -m 0755 /var/lib/aegis/server
touch /var/lib/aegis/server/images.ok
