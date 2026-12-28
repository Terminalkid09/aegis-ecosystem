#!/bin/sh
# One-step CAPEv2 bundle installer for a Kraken server.
# Reads CAPE_URL, CAPE_API_TOKEN, CAPE_MACHINE, CAPE_POLL_INTERVAL_S from the
# environment, runs preflight, updates /etc/aegis/kraken.env and restarts Kraken.
set -eu

DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ENV_FILE="${KRAKEN_ENV:-/etc/aegis/kraken.env}"
DISABLE=0
NO_RESTART=0
PREFILIGHT=1
for arg in "$@"; do
    case "$arg" in
        --disable) DISABLE=1 ;;
        --no-restart) NO_RESTART=1 ;;
        --no-preflight) PREFILIGHT=0 ;;
        -h|--help)
            cat <<'EOF'
Usage: sudo CAPE_URL=http://cape.internal:8000 [CAPE_API_TOKEN=...] ./install.sh [options]

Options:
  --disable        Disable CAPEv2 detonation in the Kraken env
  --no-restart     Update the env file without restarting Kraken
  --no-preflight   Skip the CAPE network reachability check
EOF
            exit 0 ;;
        *) echo "install: unknown option: $arg" >&2; exit 2 ;;
    esac
done

if [ "$DISABLE" -eq 0 ]; then
    if [ -z "${CAPE_URL:-}" ]; then
        echo "install: set CAPE_URL to the CAPEv2 base URL reachable from Kraken" >&2
        echo "example: sudo CAPE_URL=http://192.168.122.1:8000 CAPE_API_TOKEN=... ./install.sh" >&2
        exit 2
    fi
    if [ "$PREFILIGHT" -eq 1 ]; then
        "$DIR/preflight.sh" --url "$CAPE_URL" --token "${CAPE_API_TOKEN:-}"
    fi
    set -- --env-file "$ENV_FILE"
else
    set -- --env-file "$ENV_FILE" --disable
fi
if [ "$NO_RESTART" -eq 1 ]; then
    set -- "$@" --no-restart
fi

CAPE_URL="${CAPE_URL:-}" CAPE_API_TOKEN="${CAPE_API_TOKEN:-}" \
CAPE_MACHINE="${CAPE_MACHINE:-}" CAPE_POLL_INTERVAL_S="${CAPE_POLL_INTERVAL_S:-5}" \
CAPE_TIMEOUT_S="${CAPE_TIMEOUT_S:-}" "$DIR/attach-kraken.sh" "$@"
