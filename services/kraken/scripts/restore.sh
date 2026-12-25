#!/bin/bash
# Kraken restore script — decrypts and verifies a PostgreSQL backup, and
# optionally restores encrypted configuration and sample/object archives.
# Usage:
#   restore.sh [--yes] [--files <archive.tar.gz.gpg>]... <backup.sql.gz.gpg>
# Environment: BACKUP_PASSPHRASE_FILE, DB_PASSWORD/POSTGRES_PASSWORD,
# DB_HOST/DB_PORT/DB_USER/DB_NAME, optional RESTORE_DB_CONTAINER,
# RESTORE_APP_DIR (default /app).
set -euo pipefail

usage() {
    echo "Usage: $0 [--yes] [--files <archive.tar.gz.gpg>]... <backup_file.sql.gz.gpg>"
    echo "Requires BACKUP_PASSPHRASE_FILE and DB_PASSWORD/POSTGRES_PASSWORD."
    echo "RESTORE_YES=1 or --yes skips the interactive confirmation."
    exit 1
}

ASSUME_YES="${RESTORE_YES:-0}"
FILE_ARCHIVES=()
BACKUP_FILE=""
while [ $# -gt 0 ]; do
    case "$1" in
        --yes|-y) ASSUME_YES=1; shift ;;
        --files)
            shift
            [ $# -gt 0 ] || usage
            FILE_ARCHIVES+=("$1")
            shift
            ;;
        -h|--help) usage ;;
        *) BACKUP_FILE="$1"; shift ;;
    esac
done

if [ -z "$BACKUP_FILE" ]; then
    usage
fi

if [ ! -f "$BACKUP_FILE" ]; then
    echo "Error: Backup file not found: $BACKUP_FILE" >&2
    exit 1
fi
if [ ! -f "${BACKUP_FILE}.sha256" ]; then
    echo "Error: Checksum not found: ${BACKUP_FILE}.sha256" >&2
    exit 1
fi
: "${BACKUP_PASSPHRASE_FILE:?BACKUP_PASSPHRASE_FILE must point to a 0400 passphrase file}"
if [ ! -r "$BACKUP_PASSPHRASE_FILE" ]; then
    echo "Error: Passphrase file not readable." >&2
    exit 1
fi
for archive in "${FILE_ARCHIVES[@]}"; do
    if [ ! -f "$archive" ] || [ ! -f "${archive}.sha256" ]; then
        echo "Error: file archive or checksum missing: $archive" >&2
        exit 1
    fi
done

echo "=== Kraken Restore: $(date) ==="
echo "Restoring from: $BACKUP_FILE"

sha256sum -c "${BACKUP_FILE}.sha256"
for archive in "${FILE_ARCHIVES[@]}"; do
    sha256sum -c "${archive}.sha256"
done

if [ "$ASSUME_YES" != "1" ]; then
    read -r -p "This will DROP ALL EXISTING DATA in the database. Continue? (y/N) " confirm
    if [ "$confirm" != "y" ] && [ "$confirm" != "Y" ]; then
        echo "Restore cancelled."
        exit 0
    fi
fi

DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"
DB_USER="${DB_USER:-kraken}"
DB_NAME="${DB_NAME:-krakendb}"
DB_PASSWORD="${DB_PASSWORD:-${POSTGRES_PASSWORD:-}}"
: "${DB_PASSWORD:?DB_PASSWORD or POSTGRES_PASSWORD must be set}"
RESTORE_DB_CONTAINER="${RESTORE_DB_CONTAINER:-}"
RESTORE_APP_DIR="${RESTORE_APP_DIR:-/app}"
GPG_DECRYPT=(gpg --batch --yes --quiet --pinentry-mode loopback --decrypt \
    --passphrase-file "$BACKUP_PASSPHRASE_FILE")

run_psql() {
    if [ -n "$RESTORE_DB_CONTAINER" ]; then
        docker exec -i -e PGPASSWORD="$DB_PASSWORD" "$RESTORE_DB_CONTAINER" \
            psql -v ON_ERROR_STOP=1 -U "$DB_USER" -d "$DB_NAME" "$@"
    else
        PGPASSWORD="$DB_PASSWORD" psql -h "$DB_HOST" -p "$DB_PORT" \
            -v ON_ERROR_STOP=1 -U "$DB_USER" -d "$DB_NAME" "$@"
    fi
}

to_tar_path() {
    if command -v cygpath >/dev/null 2>&1; then
        cygpath -u "$1"
    else
        printf '%s' "$1"
    fi
}

TMP_DIR=$(mktemp -d)
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT
TMP_SQL="$TMP_DIR/backup.sql.gz"
"${GPG_DECRYPT[@]}" --output "$TMP_SQL" "$BACKUP_FILE"

echo "Dropping existing schema..."
run_psql -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"

echo "Restoring database..."
gunzip -c "$TMP_SQL" | run_psql

for archive in "${FILE_ARCHIVES[@]}"; do
    name=$(basename "$archive")
    echo "Restoring files from $name into $RESTORE_APP_DIR..."
    TMP_TAR="$TMP_DIR/$name"
    TMP_TAR="${TMP_TAR%.gpg}"
    "${GPG_DECRYPT[@]}" --output "$TMP_TAR" "$archive"
    mkdir -p "$RESTORE_APP_DIR"
    tar xzf "$TMP_TAR" -C "$(to_tar_path "$RESTORE_APP_DIR")"
done

echo "=== Restore complete ==="
