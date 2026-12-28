#!/bin/sh
# Preflight from the Kraken server: check that the CAPEv2 API is reachable.
set -eu

URL="${CAPE_URL:-}"
TOKEN="${CAPE_API_TOKEN:-}"
TIMEOUT="${CAPE_TIMEOUT_S:-8}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --url) URL="$2"; shift 2 ;;
        --token) TOKEN="$2"; shift 2 ;;
        --timeout) TIMEOUT="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: CAPE_URL=http://cape.internal:8000 [CAPE_API_TOKEN=...] ./preflight.sh"
            exit 0 ;;
        *) echo "preflight: unknown option: $1" >&2; exit 2 ;;
    esac
done

case "$URL" in
    http://*|https://*) ;;
    *) echo "preflight: CAPE_URL must start with http:// or https://" >&2; exit 2 ;;
esac

command -v curl >/dev/null 2>&1 || { echo "preflight: curl is required" >&2; exit 1; }

set -- -sS -m "$TIMEOUT" -o /dev/null -w '%{http_code}' "$URL"
if [ -n "$TOKEN" ]; then
    set -- -H "Authorization: Token $TOKEN" "$@"
fi
# The endpoint path is intentionally a known APIv2 status URL; any HTTP answer
# proves the API is reachable and that the network path from Kraken works.
code="$(curl "$@" "${URL%/}/apiv2/tasks/status/0/" 2>/dev/null || true)"
case "$code" in
    2??) echo "CAPEv2 API reachable and accepted the request (HTTP $code)"; exit 0 ;;
    401|403) echo "CAPEv2 API reachable but rejected the token (HTTP $code)" >&2; exit 3 ;;
    ''|000) echo "CAPEv2 API not reachable at $URL" >&2; exit 1 ;;
    5??) echo "CAPEv2 API returned server error HTTP $code" >&2; exit 1 ;;
    *) echo "CAPEv2 API reachable (HTTP $code)"; exit 0 ;;
esac
