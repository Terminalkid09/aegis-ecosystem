#!/bin/bash
# Kraken backup script — PostgreSQL + configuration + sample/object storage,
# encrypted with GPG (AES256). The passphrase stays in a separate 0400 file
# outside BACKUP_DIR; it is never written into the backup bundle.
set -euo pipefail
umask 077

BACKUP_DIR="${BACKUP_DIR:-/backups}"
APP_DIR="${APP_DIR:-/app}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-30}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="${BACKUP_DIR}/kraken_backup_${TIMESTAMP}.sql.gz.gpg"
CONFIG_BACKUP="${BACKUP_DIR}/kraken_config_${TIMESTAMP}.tar.gz.gpg"
STORAGE_BACKUP="${BACKUP_DIR}/kraken_storage_${TIMESTAMP}.tar.gz.gpg"
S3_BACKUP="${BACKUP_DIR}/kraken_s3_${TIMESTAMP}.tar.gz.gpg"
OBJECT_STORE_BACKEND="${OBJECT_STORE_BACKEND:-local}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

: "${BACKUP_PASSPHRASE_FILE:?BACKUP_PASSPHRASE_FILE must point to a 0400 passphrase file}"
if [ ! -r "$BACKUP_PASSPHRASE_FILE" ]; then
    echo "FATAL: passphrase file is not readable: $BACKUP_PASSPHRASE_FILE" >&2
    exit 1
fi

DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"
DB_USER="${DB_USER:-kraken}"
DB_NAME="${DB_NAME:-krakendb}"
DB_PASSWORD="${DB_PASSWORD:-${POSTGRES_PASSWORD:-}}"
: "${DB_PASSWORD:?DB_PASSWORD or POSTGRES_PASSWORD must be set}"
# Optional container mode: run pg_dump inside a running PostgreSQL container
# when the host has no PostgreSQL client tools installed.
BACKUP_DB_CONTAINER="${BACKUP_DB_CONTAINER:-}"

GPG_CMD=(gpg --batch --yes --quiet --pinentry-mode loopback --symmetric \
    --cipher-algo AES256 --passphrase-file "$BACKUP_PASSPHRASE_FILE")
# MSYS/Git Bash: native Windows paths (C:/...) must become POSIX paths for tar.
to_tar_path() {
    if command -v cygpath >/dev/null 2>&1; then
        cygpath -u "$1"
    else
        printf '%s' "$1"
    fi
}

# The sidecar stores only the archive basename, so the encrypted archive and
# its checksum can be copied to another host or directory and verified there.
write_checksum() {
    local file="$1"
    local posix_file dir base
    posix_file=$(to_tar_path "$file")
    dir=$(dirname "$posix_file")
    base=$(basename "$posix_file")
    ( cd "$dir" && sha256sum -- "$base" ) > "${posix_file}.sha256"
}

mkdir -p "$BACKUP_DIR"
DB_TMP=$(mktemp "${BACKUP_DIR}/.db.XXXXXX")
CONFIG_TMP=$(mktemp "${BACKUP_DIR}/.config.XXXXXX")
STORAGE_TMP=$(mktemp "${BACKUP_DIR}/.storage.XXXXXX")
S3_TMP_DIR=""
S3_TMP_TAR=$(mktemp "${BACKUP_DIR}/.s3tar.XXXXXX")
cleanup() {
    rm -f "$DB_TMP" "$CONFIG_TMP" "$STORAGE_TMP" "$S3_TMP_TAR"
    if [ -n "$S3_TMP_DIR" ]; then
        rm -rf "$S3_TMP_DIR"
    fi
}
trap cleanup EXIT

run_db_dump() {
    if [ -n "$BACKUP_DB_CONTAINER" ]; then
        docker exec -e PGPASSWORD="$DB_PASSWORD" "$BACKUP_DB_CONTAINER" \
            pg_dump -U "$DB_USER" -d "$DB_NAME" --no-owner --no-acl
    else
        PGPASSWORD="$DB_PASSWORD" pg_dump -h "$DB_HOST" -p "$DB_PORT" \
            -U "$DB_USER" -d "$DB_NAME" --no-owner --no-acl
    fi
}

echo "=== Kraken Backup: $(date) ==="

echo "Backing up PostgreSQL database..."
run_db_dump | gzip > "$DB_TMP"
"${GPG_CMD[@]}" --output "$BACKUP_FILE" "$DB_TMP"
write_checksum "$BACKUP_FILE"
echo "Database backup: $BACKUP_FILE ($(du -h "$BACKUP_FILE" | cut -f1))"

echo "Backing up configuration files..."
CONFIG_PATHS=()
for path in .env data reports plugins; do
    if [ -e "$APP_DIR/$path" ]; then
        CONFIG_PATHS+=("$path")
    fi
done
if [ "${#CONFIG_PATHS[@]}" -eq 0 ]; then
    echo "FATAL: no configuration paths found under $APP_DIR" >&2
    exit 1
fi
tar czf "$(to_tar_path "$CONFIG_TMP")" -C "$(to_tar_path "$APP_DIR")" "${CONFIG_PATHS[@]}"
"${GPG_CMD[@]}" --output "$CONFIG_BACKUP" "$CONFIG_TMP"
write_checksum "$CONFIG_BACKUP"
echo "Config backup: $CONFIG_BACKUP"

# Sample/object storage configured outside APP_DIR (for example a mounted
# volume). Paths already under APP_DIR/data are inside the config archive.
APP_DIR_REAL=$(cd "$APP_DIR" 2>/dev/null && pwd || echo "$APP_DIR")
STORAGE_ARGS=()
STORAGE_COUNT=0
for path in "${FILE_ANALYSIS_STORAGE_DIR:-}" "${MALWARE_DIR:-}"; do
    [ -n "$path" ] && [ -d "$path" ] || continue
    PATH_REAL=$(cd "$path" && pwd)
    case "$PATH_REAL" in
        "$APP_DIR_REAL/data"|"$APP_DIR_REAL/data/"*) continue ;;
    esac
    parent=$(dirname "$PATH_REAL")
    base=$(basename "$PATH_REAL")
    STORAGE_ARGS+=(-C "$(to_tar_path "$parent")" "--transform=s,^${base},storage/${base}," "$base")
    STORAGE_COUNT=$((STORAGE_COUNT + 1))
done
if [ "$STORAGE_COUNT" -gt 0 ]; then
    echo "Backing up sample/object storage outside APP_DIR/data ($STORAGE_COUNT paths)..."
    tar czf "$(to_tar_path "$STORAGE_TMP")" "${STORAGE_ARGS[@]}"
    "${GPG_CMD[@]}" --output "$STORAGE_BACKUP" "$STORAGE_TMP"
    write_checksum "$STORAGE_BACKUP"
    echo "Storage backup: $STORAGE_BACKUP"
else
    echo "Sample/object storage is inside $APP_DIR/data or not configured; included in config backup."
fi

if [ "$OBJECT_STORE_BACKEND" = "s3" ]; then
    if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
        echo "FATAL: $PYTHON_BIN is required to back up S3 objects (OBJECT_STORE_BACKEND=s3)" >&2
        exit 1
    fi
    if [ ! -f "$SCRIPT_DIR/object_store_backup.py" ]; then
        echo "FATAL: object_store_backup.py is missing next to backup.sh" >&2
        exit 1
    fi
    echo "Backing up S3 object storage..."
    S3_TMP_DIR=$(mktemp -d "${BACKUP_DIR}/.s3.XXXXXX")
    "$PYTHON_BIN" "$SCRIPT_DIR/object_store_backup.py" export --output "$S3_TMP_DIR"
    tar czf "$(to_tar_path "$S3_TMP_TAR")" -C "$(to_tar_path "$S3_TMP_DIR")" manifest.json objects
    "${GPG_CMD[@]}" --output "$S3_BACKUP" "$S3_TMP_TAR"
    write_checksum "$S3_BACKUP"
    echo "S3 object backup: $S3_BACKUP ($(du -h "$S3_BACKUP" | cut -f1))"
else
    echo "Object store backend is $OBJECT_STORE_BACKEND; S3 object backup skipped."
fi

find "$BACKUP_DIR" -name "kraken_backup_*.gpg" -mtime +"$RETENTION_DAYS" -delete
find "$BACKUP_DIR" -name "kraken_config_*.gpg" -mtime +"$RETENTION_DAYS" -delete
find "$BACKUP_DIR" -name "kraken_storage_*.gpg" -mtime +"$RETENTION_DAYS" -delete
find "$BACKUP_DIR" -name "kraken_s3_*.gpg" -mtime +"$RETENTION_DAYS" -delete
find "$BACKUP_DIR" -name "kraken_*.gpg.sha256" -mtime +"$RETENTION_DAYS" -delete

echo "=== Backup complete ==="
