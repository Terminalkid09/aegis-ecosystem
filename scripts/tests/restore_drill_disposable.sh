#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Run the encrypted PostgreSQL + PKI restore drill against a disposable
# postgres:16-alpine container. The container, its database and its PKI fixture
# exist only for this drill; no live stack, database or PKI volume is touched.
# Requires Docker and bash; network is used only when gnupg must be installed
# inside the disposable image.
#
# Usage: bash scripts/tests/restore_drill_disposable.sh [--tag TAG]
# Output: docs/benchmarks/5.0/raw/q4-restore-drill-<TAG>.txt
#         docs/benchmarks/5.0/raw/q4-dr-drill-<TAG>.json
set -uo pipefail
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TAG="$(date -u +%Y%m%d-%H%M%S)"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --tag)
      [ "$#" -ge 2 ] || { echo "--tag needs a value" >&2; exit 2; }
      TAG="$2"; shift 2 ;;
    *)
      echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

NAME="aegis-drill-pg-${TAG}-$$"
RAW="$ROOT/docs/benchmarks/5.0/raw/q4-restore-drill-${TAG}.txt"
EVIDENCE="$ROOT/docs/benchmarks/5.0/raw/q4-dr-drill-${TAG}.json"
PASS="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
HOST_SCRIPTS="$ROOT/scripts"
if command -v cygpath >/dev/null 2>&1; then
  HOST_SCRIPTS="$(cygpath -m "$ROOT/scripts")"
fi

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

{
  echo "Q4 restore drill — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "host: Windows/Linux dev host, Docker"
  echo "database: disposable postgres:16-alpine container, 256 MiB / 0.5 CPU"
  echo "command: bash scripts/tests/restore_drill_disposable.sh --tag ${TAG}"
  echo "passphrase: ephemeral random value generated per run (not recorded)"
  echo "---"
} > "$RAW"

if ! docker run -d --rm --name "$NAME" --memory 256m --cpus 0.5 \
  -e POSTGRES_PASSWORD=drillpass -e POSTGRES_DB=postgres \
  -v "${HOST_SCRIPTS}:/repo/scripts:ro" \
  postgres:16-alpine >/dev/null; then
  echo "failed to start disposable postgres" >&2
  exit 1
fi

ready=0
for _ in $(seq 1 40); do
  if docker exec "$NAME" pg_isready -U postgres -d postgres >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "disposable postgres did not become ready" >&2
  exit 1
fi

if ! docker exec "$NAME" sh -c \
  'command -v gpg >/dev/null 2>&1 || apk add --no-cache gnupg >/dev/null' \
  >/dev/null 2>&1; then
  echo "could not install gpg in disposable container" >&2
  exit 1
fi

docker exec \
  -e DB_HOST=127.0.0.1 -e DB_PORT=5432 -e DB_USER=postgres \
  -e PGPASSWORD=drillpass -e ADMIN_DB=postgres \
  -e BACKUP_PASSPHRASE="$PASS" -e EVIDENCE_DIR=/tmp/drills \
  "$NAME" bash /repo/scripts/dr_drill.sh 2>&1 | tee -a "$RAW"
status=${PIPESTATUS[0]}

docker exec "$NAME" sh -c 'cat /tmp/drills/dr-*.json 2>/dev/null' > "$EVIDENCE" 2>/dev/null || true
if [ "$status" -eq 0 ] && [ ! -s "$EVIDENCE" ]; then
  echo "dr_drill passed but evidence JSON is missing" >&2
  status=1
fi
{
  echo "---"
  echo "dr_drill exit status: $status"
  echo "evidence json: $(basename "$EVIDENCE")"
  echo "cleanup: disposable container removed (docker rm -f); no live database or PKI volume touched"
} >> "$RAW"

exit "$status"
