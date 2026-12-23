#!/bin/sh
set -eu

cd /opt/aegis/kraken
export DOCKER_GID="$(stat -c '%g' /var/run/docker.sock 2>/dev/null || echo 0)"

# Offline package: build-kraken.sh already verified and loaded the OCI archive.
# Use --no-build --pull never so Compose never contacts a registry.
if [ -f /opt/aegis/kraken/offline/images.tar.gz ]; then
    docker compose --env-file /etc/aegis/kraken.env create --no-build --pull never
    exec docker compose --env-file /etc/aegis/kraken.env up -d --remove-orphans \
        --no-build --pull never \
        aegis-kraken aegis-kraken-control
fi

# Create every container once, then start only the core stack and the small
# activation controller. Optional sensors/RDP/broker stay stopped until an
# admin activates them from the Kraken UI/API.
docker compose --env-file /etc/aegis/kraken.env create
exec docker compose --env-file /etc/aegis/kraken.env up -d --remove-orphans \
    aegis-kraken aegis-kraken-control
