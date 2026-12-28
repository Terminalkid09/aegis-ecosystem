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

to_tar_path() {
    if command -v cygpath >/dev/null 2>&1; then
        cygpath -u "$1"
    else
        printf '%s' "$1"
    fi
}

# Verify the sidecar from the archive directory. New sidecars store only the
# archive basename (portable across hosts) and are checked in the archive
# directory with no fallback, so a bad hash or missing file fails closed. Only
# sidecars that reference another path use the legacy absolute-path check.
verify_checksum() {
    local file="$1"
    local posix_file dir base recorded_hash="" recorded_name=""
    posix_file=$(to_tar_path "$file")
    dir=$(dirname "$posix_file")
    base=$(basename "$posix_file")
    if [ ! -r "${posix_file}.sha256" ]; then
        echo "Checksum file not found: ${posix_file}.sha256" >&2
        return 1
    fi
    read -r recorded_hash recorded_name < "${posix_file}.sha256" || true
    recorded_name="${recorded_name%$'\r'}"
    recorded_name="${recorded_name#\*}"
    recorded_name="${recorded_name#\\}"
    if [ "$recorded_name" = "$base" ]; then
        ( cd "$dir" && sha256sum -c "${base}.sha256" )
    else
        sha256sum -c "${file}.sha256"
    fi
}

echo "=== Kraken Restore: $(date) ==="
echo "Restoring from: $BACKUP_FILE"

verify_checksum "$BACKUP_FILE"
for archive in "${FILE_ARCHIVES[@]}"; do
    verify_checksum "$archive"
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
OBJECT_STORE_BACKEND="${OBJECT_STORE_BACKEND:-local}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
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

TMP_DIR=$(mktemp -d)
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT
TMP_SQL="$TMP_DIR/backup.sql.gz"
STAGE_FILES="$TMP_DIR/files-stage"
S3_IMPORT_DIR="$TMP_DIR/s3-import"
S3_STAGED=0
mkdir -p "$STAGE_FILES"

# Decrypt and stage every file/S3 archive before changing the database. A
# corrupt or truncated archive therefore fails without touching DB or app dirs.
for archive in "${FILE_ARCHIVES[@]}"; do
    name=$(basename "$archive")
    TMP_TAR="$TMP_DIR/$name"
    TMP_TAR="${TMP_TAR%.gpg}"
    "${GPG_DECRYPT[@]}" --output "$TMP_TAR" "$archive"
    case "$name" in
        kraken_s3_*.tar.gz.gpg)
            echo "Validating S3 objects from $name..."
            if [ "$OBJECT_STORE_BACKEND" != "s3" ]; then
                echo "Error: S3 backup supplied but OBJECT_STORE_BACKEND is '$OBJECT_STORE_BACKEND' (expected s3)." >&2
                exit 1
            fi
            if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
                echo "Error: $PYTHON_BIN is required to restore S3 objects." >&2
                exit 1
            fi
            if [ ! -f "$SCRIPT_DIR/object_store_backup.py" ]; then
                echo "Error: object_store_backup.py is missing next to restore.sh" >&2
                exit 1
            fi
            mkdir -p "$S3_IMPORT_DIR"
            tar xzf "$TMP_TAR" -C "$(to_tar_path "$S3_IMPORT_DIR")"
            "$PYTHON_BIN" "$SCRIPT_DIR/object_store_backup.py" validate --input "$S3_IMPORT_DIR"
            S3_STAGED=1
            ;;
        *)
            echo "Staging files from $name..."
            tar xzf "$TMP_TAR" -C "$(to_tar_path "$STAGE_FILES")"
            ;;
    esac
done

"${GPG_DECRYPT[@]}" --output "$TMP_SQL" "$BACKUP_FILE"

echo "Restoring database in a single transaction..."
if ! { printf 'DROP SCHEMA public CASCADE;\nCREATE SCHEMA public;\n'; gunzip -c "$TMP_SQL"; } | run_psql --single-transaction; then
    echo "Error: database restore failed; the transaction was rolled back and existing data was kept." >&2
    exit 1
fi

if [ -n "$(ls -A "$STAGE_FILES" 2>/dev/null)" ]; then
    echo "Restoring staged files into $RESTORE_APP_DIR..."
    mkdir -p "$RESTORE_APP_DIR"
    cp -R "$STAGE_FILES"/. "$RESTORE_APP_DIR"/
fi

if [ "$S3_STAGED" = "1" ]; then
    echo "Restoring S3 objects..."
    "$PYTHON_BIN" "$SCRIPT_DIR/object_store_backup.py" import --input "$S3_IMPORT_DIR"
fi

echo "=== Restore complete ==="
