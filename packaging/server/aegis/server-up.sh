#!/bin/sh
set -eu

cd /opt/aegis/server

# In an offline package the verified OCI archive has already been loaded by
# build-server.sh (ExecStartPre). Never build or pull from a registry in that
# mode so an air-gapped host cannot silently fall back to the network.
if [ -f /opt/aegis/server/offline/images.tar.gz ]; then
    exec docker compose --env-file /etc/aegis/server.env up -d --remove-orphans \
        --no-build --pull never
fi

exec docker compose --env-file /etc/aegis/server.env up -d --remove-orphans
