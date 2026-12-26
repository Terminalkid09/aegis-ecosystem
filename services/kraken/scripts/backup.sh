#!/bin/bash
# Kraken backup script — PostgreSQL + configuration + sample/object storage,
# encrypted with GPG (AES256). The passphrase stays in a separate 0400 file
# outside BACKUP_DIR; it is never written into the backup bundle or logs.
#
# Every run is staged under BACKUP_DIR and committed only after all archive
# checksums pass. A JSON status file (no secrets) records the last attempt,
# last valid backup, coverage, checksums, schedule and RPO target; see
# scripts/backup_status.py and `GET /api/v1/ops/backup-status`.
set -euo pipefail
umask 077

BACKUP_DIR="${BACKUP_DIR:-/backups}"
APP_DIR="${APP_DIR:-/app}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-30}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
STARTED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
STARTED_EPOCH=$(date +%s)
BACKUP_ATTEMPT="${BACKUP_ATTEMPT:-1}"
BACKUP_RETRY_ATTEMPTS="${BACKUP_RETRY_ATTEMPTS:-1}"
BACKUP_RETRY_DELAY_SECONDS="${BACKUP_RETRY_DELAY_SECONDS:-10}"
BACKUP_RPO_SECONDS="${BACKUP_RPO_SECONDS:-86400}"
BACKUP_SCHEDULE="${BACKUP_SCHEDULE:-0 2 * * *}"
BACKUP_STATUS_FILE="${BACKUP_STATUS_FILE:-${BACKUP_DIR}/kraken_backup_status.json}"

DB_FILE_NAME="kraken_backup_${TIMESTAMP}.sql.gz.gpg"
CONFIG_FILE_NAME="kraken_config_${TIMESTAMP}.tar.gz.gpg"
STORAGE_FILE_NAME="kraken_storage_${TIMESTAMP}.tar.gz.gpg"
S3_FILE_NAME="kraken_s3_${TIMESTAMP}.tar.gz.gpg"

OBJECT_STORE_BACKEND="${OBJECT_STORE_BACKEND:-local}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

FAIL_STAGE="preflight"
FAIL_CODE="preflight_failed"
STATUS_WRITTEN=0
STAGE_DIR=""
DB_TMP=""
CONFIG_TMP=""
STORAGE_TMP=""
S3_TMP_DIR=""
S3_TMP_TAR=""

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

on_exit() {
    local rc="${1:-1}"
    local finished_at finished_epoch duration
    set +e
    if [ -n "${STAGE_DIR:-}" ] && [ -d "$STAGE_DIR" ]; then
        rm -rf "$STAGE_DIR"
    fi
    if [ -n "${S3_TMP_DIR:-}" ] && [ -d "$S3_TMP_DIR" ]; then
        rm -rf "$S3_TMP_DIR"
    fi
    if [ "$rc" -ne 0 ] && [ "${STATUS_WRITTEN:-0}" != "1" ]; then
        finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
        finished_epoch=$(date +%s)
        duration=$((finished_epoch - STARTED_EPOCH))
        if [ "$duration" -lt 0 ]; then duration=0; fi
        if command -v "$PYTHON_BIN" >/dev/null 2>&1 && [ -f "$SCRIPT_DIR/backup_status.py" ]; then
            if ! "$PYTHON_BIN" "$SCRIPT_DIR/backup_status.py" record-failure \
                --status-file "$BACKUP_STATUS_FILE" \
                --started-at "$STARTED_AT" --finished-at "$finished_at" \
                --duration-seconds "$duration" --attempt "$BACKUP_ATTEMPT" \
                --rpo-target-seconds "$BACKUP_RPO_SECONDS" --schedule "$BACKUP_SCHEDULE" \
                --error-stage "$FAIL_STAGE" --error-code "$FAIL_CODE"; then
                echo "WARNING: backup failure could not be written to status file" >&2
            fi
        fi
        echo "ALERT: Kraken backup failed at stage=${FAIL_STAGE} code=${FAIL_CODE} attempt=${BACKUP_ATTEMPT}; RPO target may be missed." >&2
        if [ "$BACKUP_ATTEMPT" -lt "$BACKUP_RETRY_ATTEMPTS" ]; then
            echo "Retrying backup: next attempt $((BACKUP_ATTEMPT + 1))/${BACKUP_RETRY_ATTEMPTS}" >&2
            if [ "$BACKUP_RETRY_DELAY_SECONDS" != "0" ]; then
                sleep "$BACKUP_RETRY_DELAY_SECONDS" || true
            fi
            trap - EXIT
            exec env BACKUP_ATTEMPT=$((BACKUP_ATTEMPT + 1)) bash "${BASH_SOURCE[0]}"
        fi
    fi
    exit "$rc"
}
trap 'on_exit $?' EXIT

# ── Preflight ───────────────────────────────────────────────────────────────
if ! [[ "$BACKUP_RETRY_ATTEMPTS" =~ ^[1-9][0-9]*$ ]]; then
    echo "FATAL: BACKUP_RETRY_ATTEMPTS must be a positive integer" >&2
    FAIL_STAGE="preflight"
    FAIL_CODE="preflight_failed"
    exit 1
fi
if ! [[ "$BACKUP_ATTEMPT" =~ ^[1-9][0-9]*$ ]]; then
    echo "FATAL: BACKUP_ATTEMPT must be a positive integer" >&2
    FAIL_STAGE="preflight"
    FAIL_CODE="preflight_failed"
    exit 1
fi
if ! [[ "$BACKUP_RETRY_DELAY_SECONDS" =~ ^[0-9]+$ ]]; then
    echo "FATAL: BACKUP_RETRY_DELAY_SECONDS must be a non-negative integer" >&2
    FAIL_STAGE="preflight"
    FAIL_CODE="preflight_failed"
    exit 1
fi
if ! [[ "$BACKUP_RPO_SECONDS" =~ ^[1-9][0-9]*$ ]]; then
    echo "FATAL: BACKUP_RPO_SECONDS must be a positive integer" >&2
    FAIL_STAGE="preflight"
    FAIL_CODE="preflight_failed"
    exit 1
fi
if [ -z "${BACKUP_PASSPHRASE_FILE:-}" ] || [ ! -r "$BACKUP_PASSPHRASE_FILE" ]; then
    echo "FATAL: BACKUP_PASSPHRASE_FILE must point to a readable 0400 passphrase file" >&2
    FAIL_STAGE="preflight"
    FAIL_CODE="preflight_failed"
    exit 1
fi
DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"
DB_USER="${DB_USER:-kraken}"
DB_NAME="${DB_NAME:-krakendb}"
DB_PASSWORD="${DB_PASSWORD:-${POSTGRES_PASSWORD:-}}"
if [ -z "$DB_PASSWORD" ]; then
    echo "FATAL: DB_PASSWORD or POSTGRES_PASSWORD must be set" >&2
    FAIL_STAGE="preflight"
    FAIL_CODE="preflight_failed"
    exit 1
fi
# Optional container mode: run pg_dump inside a running PostgreSQL container
# when the host has no PostgreSQL client tools installed.
BACKUP_DB_CONTAINER="${BACKUP_DB_CONTAINER:-}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    echo "FATAL: $PYTHON_BIN is required to write the backup status file" >&2
    FAIL_STAGE="preflight"
    FAIL_CODE="preflight_failed"
    exit 1
fi
if [ ! -f "$SCRIPT_DIR/backup_status.py" ]; then
    echo "FATAL: backup_status.py is missing next to backup.sh" >&2
    FAIL_STAGE="preflight"
    FAIL_CODE="preflight_failed"
    exit 1
fi
if ! mkdir -p "$BACKUP_DIR"; then
    echo "FATAL: cannot create BACKUP_DIR" >&2
    FAIL_STAGE="preflight"
    FAIL_CODE="status_write_failed"
    exit 1
fi
STAGE_DIR=$(mktemp -d "${BACKUP_DIR}/.stage.XXXXXX")
DB_TMP=$(mktemp "${STAGE_DIR}/.db.XXXXXX")
CONFIG_TMP=$(mktemp "${STAGE_DIR}/.config.XXXXXX")
STORAGE_TMP=$(mktemp "${STAGE_DIR}/.storage.XXXXXX")
S3_TMP_TAR=$(mktemp "${STAGE_DIR}/.s3tar.XXXXXX")
BACKUP_FILE="${STAGE_DIR}/${DB_FILE_NAME}"
CONFIG_BACKUP="${STAGE_DIR}/${CONFIG_FILE_NAME}"
STORAGE_BACKUP="${STAGE_DIR}/${STORAGE_FILE_NAME}"
S3_BACKUP="${STAGE_DIR}/${S3_FILE_NAME}"

GPG_CMD=(gpg --batch --yes --quiet --pinentry-mode loopback --symmetric \
    --cipher-algo AES256 --passphrase-file "$BACKUP_PASSPHRASE_FILE")

run_db_dump() {
    if [ -n "$BACKUP_DB_CONTAINER" ]; then
        docker exec -e PGPASSWORD="$DB_PASSWORD" "$BACKUP_DB_CONTAINER" \
            pg_dump -U "$DB_USER" -d "$DB_NAME" --no-owner --no-acl
    else
        PGPASSWORD="$DB_PASSWORD" pg_dump -h "$DB_HOST" -p "$DB_PORT" \
            -U "$DB_USER" -d "$DB_NAME" --no-owner --no-acl
    fi
}

echo "=== Kraken Backup: $(date) (attempt ${BACKUP_ATTEMPT}/${BACKUP_RETRY_ATTEMPTS}) ==="

# ── Database ────────────────────────────────────────────────────────────────
FAIL_STAGE="database_dump"; FAIL_CODE="db_dump_failed"
echo "Backing up PostgreSQL database..."
run_db_dump | gzip > "$DB_TMP"
FAIL_STAGE="database_encrypt"; FAIL_CODE="db_dump_failed"
"${GPG_CMD[@]}" --output "$BACKUP_FILE" "$DB_TMP"
write_checksum "$BACKUP_FILE"
echo "Database backup: $DB_FILE_NAME"

# ── Configuration ───────────────────────────────────────────────────────────
FAIL_STAGE="config_backup"; FAIL_CODE="config_backup_failed"
echo "Backing up configuration files..."
CONFIG_PATHS=()
for path in .env data reports plugins; do
    if [ -e "$APP_DIR/$path" ]; then
        CONFIG_PATHS+=("$path")
    fi
done
if [ "${#CONFIG_PATHS[@]}" -eq 0 ]; then
    echo "FATAL: no configuration paths found under APP_DIR" >&2
    exit 1
fi
tar czf "$(to_tar_path "$CONFIG_TMP")" -C "$(to_tar_path "$APP_DIR")" "${CONFIG_PATHS[@]}"
FAIL_STAGE="config_encrypt"; FAIL_CODE="config_backup_failed"
"${GPG_CMD[@]}" --output "$CONFIG_BACKUP" "$CONFIG_TMP"
write_checksum "$CONFIG_BACKUP"
echo "Config backup: $CONFIG_FILE_NAME"

# ── Local sample/object storage ─────────────────────────────────────────────
# Paths already under APP_DIR/data are inside the config archive. A configured
# path that is missing fails the run instead of silently producing a partial
# backup.
FAIL_STAGE="storage_backup"; FAIL_CODE="storage_backup_failed"
APP_DIR_REAL=$(cd "$APP_DIR" 2>/dev/null && pwd || echo "$APP_DIR")
STORAGE_ARGS=()
STORAGE_COUNT=0
STORAGE_IN_CONFIG=0
for path in "${FILE_ANALYSIS_STORAGE_DIR:-}" "${MALWARE_DIR:-}"; do
    [ -n "$path" ] || continue
    if [ ! -d "$path" ]; then
        echo "FATAL: configured storage directory is missing" >&2
        FAIL_CODE="storage_path_missing"
        exit 1
    fi
    PATH_REAL=$(cd "$path" && pwd)
    case "$PATH_REAL" in
        "$APP_DIR_REAL/data"|"$APP_DIR_REAL/data/"*)
            STORAGE_IN_CONFIG=1
            continue
            ;;
    esac
    parent=$(dirname "$PATH_REAL")
    base=$(basename "$PATH_REAL")
    STORAGE_ARGS+=(-C "$(to_tar_path "$parent")" "--transform=s,^${base},storage/${base}," "$base")
    STORAGE_COUNT=$((STORAGE_COUNT + 1))
done
if [ "$STORAGE_COUNT" -gt 0 ]; then
    echo "Backing up sample/object storage outside APP_DIR/data ($STORAGE_COUNT paths)..."
    tar czf "$(to_tar_path "$STORAGE_TMP")" "${STORAGE_ARGS[@]}"
    FAIL_STAGE="storage_encrypt"; FAIL_CODE="storage_backup_failed"
    "${GPG_CMD[@]}" --output "$STORAGE_BACKUP" "$STORAGE_TMP"
    write_checksum "$STORAGE_BACKUP"
    echo "Storage backup: $STORAGE_FILE_NAME"
else
    echo "Sample/object storage is inside APP_DIR/data or not configured; included in config backup."
fi
if [ "$STORAGE_COUNT" -gt 0 ] && [ "$STORAGE_IN_CONFIG" -eq 1 ]; then
    STORAGE_MODE="archive_and_in_config"
elif [ "$STORAGE_COUNT" -gt 0 ]; then
    STORAGE_MODE="archive"
elif [ "$STORAGE_IN_CONFIG" -eq 1 ]; then
    STORAGE_MODE="in_config"
else
    STORAGE_MODE="not_configured"
fi

# ── S3 objects ──────────────────────────────────────────────────────────────
if [ "$OBJECT_STORE_BACKEND" = "s3" ]; then
    FAIL_STAGE="s3_export"; FAIL_CODE="s3_export_failed"
    if [ ! -f "$SCRIPT_DIR/object_store_backup.py" ]; then
        echo "FATAL: object_store_backup.py is missing next to backup.sh" >&2
        exit 1
    fi
    echo "Backing up S3 object storage..."
    S3_TMP_DIR=$(mktemp -d "${STAGE_DIR}/.s3.XXXXXX")
    "$PYTHON_BIN" "$SCRIPT_DIR/object_store_backup.py" export --output "$S3_TMP_DIR"
    FAIL_STAGE="s3_archive"; FAIL_CODE="s3_export_failed"
    tar czf "$(to_tar_path "$S3_TMP_TAR")" -C "$(to_tar_path "$S3_TMP_DIR")" manifest.json objects
    FAIL_STAGE="s3_encrypt"; FAIL_CODE="s3_export_failed"
    "${GPG_CMD[@]}" --output "$S3_BACKUP" "$S3_TMP_TAR"
    write_checksum "$S3_BACKUP"
    S3_MODE="included"
    echo "S3 object backup: $S3_FILE_NAME"
else
    S3_MODE="skipped_backend_local"
    echo "Object store backend is $OBJECT_STORE_BACKEND; S3 object backup skipped."
fi

# ── Verify staged archives, then commit atomically in one directory ─────────
FAIL_STAGE="archive_verify"; FAIL_CODE="archive_verify_failed"
for staged in "$STAGE_DIR"/kraken_*.gpg; do
    [ -e "$staged" ] || continue
    staged_base=$(basename "$staged")
    if ! ( cd "$(to_tar_path "$STAGE_DIR")" && sha256sum -c "${staged_base}.sha256" ); then
        echo "FATAL: staged archive checksum verification failed" >&2
        exit 1
    fi
done
FAIL_STAGE="commit_backup"; FAIL_CODE="status_write_failed"
for staged in "$STAGE_DIR"/kraken_*.gpg "$STAGE_DIR"/kraken_*.gpg.sha256; do
    [ -e "$staged" ] || continue
    mv "$staged" "$BACKUP_DIR/"
done

# ── Retention of old archives ───────────────────────────────────────────────
FAIL_STAGE="retention"; FAIL_CODE="retention_failed"
find "$BACKUP_DIR" -name "kraken_backup_*.gpg" -mtime +"$RETENTION_DAYS" -delete
find "$BACKUP_DIR" -name "kraken_config_*.gpg" -mtime +"$RETENTION_DAYS" -delete
find "$BACKUP_DIR" -name "kraken_storage_*.gpg" -mtime +"$RETENTION_DAYS" -delete
find "$BACKUP_DIR" -name "kraken_s3_*.gpg" -mtime +"$RETENTION_DAYS" -delete
find "$BACKUP_DIR" -name "kraken_*.gpg.sha256" -mtime +"$RETENTION_DAYS" -delete

# ── Record the validated successful backup ──────────────────────────────────
FAIL_STAGE="record_status"; FAIL_CODE="status_write_failed"
FINISHED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
FINISHED_EPOCH=$(date +%s)
DURATION=$((FINISHED_EPOCH - STARTED_EPOCH))
if [ "$DURATION" -lt 0 ]; then DURATION=0; fi
"$PYTHON_BIN" "$SCRIPT_DIR/backup_status.py" record-success \
    --status-file "$BACKUP_STATUS_FILE" --archive-dir "$BACKUP_DIR" \
    --timestamp "$TIMESTAMP" --started-at "$STARTED_AT" --finished-at "$FINISHED_AT" \
    --duration-seconds "$DURATION" --attempt "$BACKUP_ATTEMPT" \
    --rpo-target-seconds "$BACKUP_RPO_SECONDS" --schedule "$BACKUP_SCHEDULE" \
    --storage-mode "$STORAGE_MODE" --s3-mode "$S3_MODE"
STATUS_WRITTEN=1
echo "=== Backup complete ==="
