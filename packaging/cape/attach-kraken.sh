#!/bin/sh
# Attach an external CAPEv2 host to an installed Kraken server.
# Updates the Kraken environment file without touching unrelated settings.
set -eu

ENV_FILE="${KRAKEN_ENV:-/etc/aegis/kraken.env}"
URL="${CAPE_URL:-}"
TOKEN="${CAPE_API_TOKEN:-}"
TOKEN_SET=0
[ -n "${CAPE_API_TOKEN+x}" ] && [ -n "${CAPE_API_TOKEN:-}" ] && TOKEN_SET=1
MACHINE="${CAPE_MACHINE:-}"
POLL="${CAPE_POLL_INTERVAL_S:-5}"
POLL_SET=0
[ -n "${CAPE_POLL_INTERVAL_S+x}" ] && [ -n "${CAPE_POLL_INTERVAL_S:-}" ] && POLL_SET=1
TIMEOUT="${CAPE_TIMEOUT_S:-}"
DISABLE=0
RESTART=1

while [ "$#" -gt 0 ]; do
    case "$1" in
        --env-file)
            [ "$#" -ge 2 ] || { echo "attach-kraken: --env-file requires a path" >&2; exit 2; }
            ENV_FILE="$2"; shift 2 ;;
        --url)
            [ "$#" -ge 2 ] || { echo "attach-kraken: --url requires a URL" >&2; exit 2; }
            URL="$2"; shift 2 ;;
        --token)
            [ "$#" -ge 2 ] || { echo "attach-kraken: --token requires a value" >&2; exit 2; }
            TOKEN="$2"; TOKEN_SET=1; shift 2 ;;
        --machine)
            [ "$#" -ge 2 ] || { echo "attach-kraken: --machine requires a name" >&2; exit 2; }
            MACHINE="$2"; shift 2 ;;
        --poll-seconds)
            [ "$#" -ge 2 ] || { echo "attach-kraken: --poll-seconds requires a number" >&2; exit 2; }
            POLL="$2"; POLL_SET=1; shift 2 ;;
        --timeout)
            [ "$#" -ge 2 ] || { echo "attach-kraken: --timeout requires seconds" >&2; exit 2; }
            TIMEOUT="$2"; shift 2 ;;
        --disable)
            DISABLE=1; shift ;;
        --no-restart)
            RESTART=0; shift ;;
        -h|--help)
            cat <<'EOF'
Usage: sudo ./attach-kraken.sh --url http://cape.internal:8000 [options]

Options:
  --env-file PATH       Kraken env file (default: /etc/aegis/kraken.env)
  --url URL             CAPEv2 base URL, reachable from the Kraken container
  --token TOKEN         CAPEv2 API token (optional if CAPE API auth is off)
  --machine NAME        CAPEv2 VM/machine name (optional)
  --poll-seconds N      CAPEv2 task polling interval (default: 5)
  --timeout SECONDS     Overall detonation timeout (default: keep 120)
  --disable             Disable detonation without removing CAPE settings
  --no-restart          Update the env file; do not restart Kraken
EOF
            exit 0 ;;
        *)
            echo "attach-kraken: unknown option: $1" >&2
            exit 2 ;;
    esac
done

[ -f "$ENV_FILE" ] || { echo "attach-kraken: Kraken env file not found: $ENV_FILE" >&2; exit 1; }

set_env() {
    key="$1"
    value="$2"
    tmp="${ENV_FILE}.tmp.$$"
    awk -v k="$key" -v v="$value" '
        BEGIN { found = 0 }
        index($0, k "=") == 1 { print k "=" v; found = 1; next }
        { print }
        END { if (!found) print k "=" v }
    ' "$ENV_FILE" > "$tmp"
    chmod --reference="$ENV_FILE" "$tmp" 2>/dev/null || chmod 0600 "$tmp"
    mv "$tmp" "$ENV_FILE"
}

if [ "$DISABLE" -eq 1 ]; then
    set_env KRAKEN_DETONATION_ENABLED false
    set_env KRAKEN_DETONATION_PROVIDER native
    echo "Kraken CAPEv2 detonation disabled in $ENV_FILE"
else
    case "$URL" in
        http://*|https://*) ;;
        *) echo "attach-kraken: --url or CAPE_URL must start with http:// or https://" >&2; exit 2 ;;
    esac
    case "$URL" in
        *" "*|*"
"*) echo "attach-kraken: URL must not contain whitespace or newlines" >&2; exit 2 ;;
    esac
    case "$POLL" in
        ''|*[!0-9.]*) echo "attach-kraken: poll interval must be a number" >&2; exit 2 ;;
    esac
    set_env KRAKEN_DETONATION_ENABLED true
    set_env KRAKEN_DETONATION_PROVIDER cape
    set_env KRAKEN_CAPE_URL "${URL%/}"
    if [ "$TOKEN_SET" -eq 1 ]; then
        set_env KRAKEN_CAPE_API_TOKEN "$TOKEN"
    elif ! grep -q '^KRAKEN_CAPE_API_TOKEN=' "$ENV_FILE"; then
        set_env KRAKEN_CAPE_API_TOKEN ""
    fi
    if [ -n "$MACHINE" ] || ! grep -q '^KRAKEN_CAPE_MACHINE=' "$ENV_FILE"; then
        set_env KRAKEN_CAPE_MACHINE "$MACHINE"
    fi
    if [ "$POLL_SET" -eq 1 ] || ! grep -q '^KRAKEN_CAPE_POLL_INTERVAL_S=' "$ENV_FILE"; then
        set_env KRAKEN_CAPE_POLL_INTERVAL_S "$POLL"
    fi
    if [ -n "$TIMEOUT" ]; then
        set_env KRAKEN_DETONATION_TIMEOUT_S "$TIMEOUT"
    fi
    echo "Kraken CAPEv2 detonation configured in $ENV_FILE (URL: ${URL%/}; token: $([ -n "$TOKEN" ] && echo set || echo empty))"
fi

if [ "$RESTART" -eq 1 ] && [ "$ENV_FILE" = "/etc/aegis/kraken.env" ] \
    && [ "$(id -u)" -eq 0 ] && command -v aegisctl >/dev/null 2>&1; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        aegisctl restart kraken || {
            echo "attach-kraken: updated, but 'aegisctl restart kraken' failed" >&2
            exit 1
        }
    fi
else
    echo "Restart Kraken to apply: sudo aegisctl restart kraken"
fi
