#!/usr/bin/env python3
"""Backup and restore Kraken analysis objects stored in an S3-compatible bucket.

Used by ``scripts/backup.sh`` and ``scripts/restore.sh``.  The helper reads the
same ``OBJECT_STORE_*`` environment variables as the application, exports every
object under the configured prefix into a plain directory (a manifest plus
content-addressed files), and imports it back with checksum, size and prefix
verification.  Encryption and outer checksums are applied by the shell scripts.

Layout of the exported directory::

    manifest.json                 bucket/prefix, objects list with sha256/size
    objects/<sha256(key)>.bin     raw object bytes

The helper never prints credentials and refuses an empty prefix, keys outside
the configured prefix, duplicate keys and manifest paths that escape the
export directory.

Usage:
    python object_store_backup.py export --output DIR
    python object_store_backup.py import --input DIR
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional

MANIFEST_NAME = "manifest.json"
FORMAT = "kraken-object-store-backup-v1"
DEFAULT_PREFIX = "kraken-samples"
MAX_PAGES = 1000
MAX_OBJECTS = 100_000
_HEX64 = set("0123456789abcdef")


class BackupError(RuntimeError):
    """Object-store backup or restore could not be completed safely."""


def normalize_prefix(value: Optional[str]) -> str:
    prefix = (value if value is not None else DEFAULT_PREFIX).strip("/")
    if not prefix:
        raise BackupError("OBJECT_STORE_S3_PREFIX must not be empty for object-store backup")
    if "\\" in prefix or ".." in prefix.split("/"):
        raise BackupError("OBJECT_STORE_S3_PREFIX contains invalid path segments")
    return prefix


def _s3_env(env: Dict[str, str]) -> Dict[str, str]:
    backend = (env.get("OBJECT_STORE_BACKEND") or "local").strip().lower()
    if backend != "s3":
        raise BackupError("OBJECT_STORE_BACKEND must be s3 for object-store backup/restore")
    bucket = (env.get("OBJECT_STORE_S3_BUCKET") or "").strip()
    if not bucket:
        raise BackupError("OBJECT_STORE_S3_BUCKET is required for the S3 backend")
    raw_ssl = env.get("OBJECT_STORE_S3_USE_SSL")
    use_ssl = True if raw_ssl is None or not str(raw_ssl).strip() else (
        str(raw_ssl).strip().lower() not in ("0", "false", "no", "off")
    )
    return {
        "bucket": bucket,
        "prefix": normalize_prefix(env.get("OBJECT_STORE_S3_PREFIX")),
        "endpoint": (env.get("OBJECT_STORE_S3_ENDPOINT") or "").strip(),
        "access_key": env.get("OBJECT_STORE_S3_ACCESS_KEY") or "",
        "secret_key": env.get("OBJECT_STORE_S3_SECRET_KEY") or "",
        "region": env.get("OBJECT_STORE_S3_REGION") or "us-east-1",
        "use_ssl": use_ssl,
    }


def make_client(config: Dict[str, Any]):
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:  # pragma: no cover - deployment check
        raise BackupError("boto3 is required for S3 object-store backup/restore") from exc
    kwargs: Dict[str, Any] = {
        "region_name": config["region"] or None,
        "use_ssl": bool(config["use_ssl"]),
        "config": Config(
            s3={"addressing_style": "path"},
            connect_timeout=10,
            read_timeout=120,
            retries={"max_attempts": 3, "mode": "standard"},
        ),
    }
    if config["endpoint"]:
        kwargs["endpoint_url"] = config["endpoint"]
    if config["access_key"]:
        kwargs["aws_access_key_id"] = config["access_key"]
    if config["secret_key"]:
        kwargs["aws_secret_access_key"] = config["secret_key"]
    return boto3.client("s3", **kwargs)


def object_file_name(key: str) -> str:
    return f"objects/{hashlib.sha256(key.encode('utf-8')).hexdigest()}.bin"


def key_within_prefix(key: str, prefix: str) -> bool:
    if not isinstance(key, str) or not key or key.startswith("/"):
        return False
    if "\x00" in key or "\\" in key:
        return False
    parts = key.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    return key.startswith(prefix + "/")


def _error_code(exc: Exception) -> str:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        if code:
            return str(code)
    return type(exc).__name__


def _file_digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _list_keys(client, bucket: str, prefix: str) -> list[str]:
    keys: list[str] = []
    token: Optional[str] = None
    for _page in range(MAX_PAGES):
        kwargs: Dict[str, Any] = {"Bucket": bucket, "Prefix": prefix + "/"}
        if token:
            kwargs["ContinuationToken"] = token
        try:
            response = client.list_objects_v2(**kwargs)
        except Exception as exc:
            raise BackupError(f"S3 object listing failed: {_error_code(exc)}") from exc
        for item in response.get("Contents") or []:
            key = item.get("Key")
            if not isinstance(key, str):
                continue
            if not key_within_prefix(key, prefix):
                raise BackupError("listed S3 key is outside the configured prefix")
            keys.append(key)
            if len(keys) > MAX_OBJECTS:
                raise BackupError(f"S3 listing exceeded {MAX_OBJECTS} objects")
        if not response.get("IsTruncated"):
            return sorted(keys)
        token = response.get("NextContinuationToken")
        if not token:
            raise BackupError("S3 listing is truncated without a continuation token")
    raise BackupError("S3 listing exceeded the page bound")


def export_objects(client, bucket: str, prefix: str, output: str | Path,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    target = Path(output)
    if target.exists() and any(target.iterdir()):
        raise BackupError("export output directory must be empty")
    target.mkdir(parents=True, exist_ok=True)
    objects_dir = target / "objects"
    objects_dir.mkdir(exist_ok=True)

    entries: list[Dict[str, Any]] = []
    total_bytes = 0
    for key in _list_keys(client, bucket, prefix):
        file_name = object_file_name(key)
        destination = target / file_name
        try:
            client.download_file(bucket, key, str(destination))
        except Exception as exc:
            destination.unlink(missing_ok=True)
            raise BackupError(f"S3 download failed for {key}: {_error_code(exc)}") from exc
        if destination.is_symlink() or not destination.is_file():
            raise BackupError("downloaded object is not a regular file")
        sha256, size = _file_digest(destination)
        total_bytes += size
        entries.append({
            "key": key,
            "file": file_name,
            "size": size,
            "sha256": sha256,
        })

    manifest = {
        "format": FORMAT,
        "backend": "s3",
        "bucket": bucket,
        "prefix": prefix,
        "created_at": (now or datetime.now(timezone.utc)).isoformat(),
        "object_count": len(entries),
        "total_bytes": total_bytes,
        "objects": entries,
    }
    tmp_manifest = target / (MANIFEST_NAME + ".tmp")
    tmp_manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp_manifest, target / MANIFEST_NAME)
    return {
        "action": "export",
        "objects": len(entries),
        "bytes": total_bytes,
        "bucket": bucket,
        "prefix": prefix,
        "manifest_file": MANIFEST_NAME,
    }


def _read_manifest(root: Path) -> Dict[str, Any]:
    manifest_path = root / MANIFEST_NAME
    try:
        info = manifest_path.lstat()
    except OSError as exc:
        raise BackupError("backup manifest is missing") from exc
    if not stat.S_ISREG(info.st_mode) or manifest_path.is_symlink():
        raise BackupError("backup manifest is not a regular file")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BackupError("backup manifest is not valid JSON") from exc
    if not isinstance(manifest, dict):
        raise BackupError("backup manifest must be a JSON object")
    return manifest


def _validate_import(root: Path, bucket: str, prefix: str) -> tuple[Dict[str, Any], list[Dict[str, Any]]]:
    manifest = _read_manifest(root)
    if manifest.get("format") != FORMAT or manifest.get("backend") != "s3":
        raise BackupError("unsupported backup manifest format")
    if manifest.get("bucket") != bucket:
        raise BackupError("backup manifest bucket does not match OBJECT_STORE_S3_BUCKET")
    if manifest.get("prefix") != prefix:
        raise BackupError("backup manifest prefix does not match OBJECT_STORE_S3_PREFIX")
    entries = manifest.get("objects")
    if not isinstance(entries, list):
        raise BackupError("backup manifest objects must be a list")
    object_count = manifest.get("object_count")
    if (not isinstance(object_count, int) or isinstance(object_count, bool)
            or object_count != len(entries)):
        raise BackupError("backup manifest object_count does not match objects list")
    if len(entries) > MAX_OBJECTS:
        raise BackupError(f"backup manifest exceeds {MAX_OBJECTS} objects")
    objects_dir = (root / "objects").resolve()

    seen_keys: set[str] = set()
    seen_files: set[str] = set()
    validated: list[Dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise BackupError("backup manifest entry must be an object")
        key = entry.get("key")
        file_name = entry.get("file")
        size = entry.get("size")
        sha256 = entry.get("sha256")
        if not key_within_prefix(key, prefix):
            raise BackupError("backup manifest key is outside the configured prefix")
        if key in seen_keys:
            raise BackupError("backup manifest contains a duplicate key")
        if not isinstance(file_name, str) or file_name != object_file_name(key):
            raise BackupError("backup manifest file name does not match the object key")
        if file_name in seen_files:
            raise BackupError("backup manifest contains a duplicate file")
        if not isinstance(sha256, str) or len(sha256) != 64 or any(c not in _HEX64 for c in sha256):
            raise BackupError("backup manifest sha256 is invalid")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise BackupError("backup manifest size is invalid")
        raw_path = root / file_name
        if raw_path.is_symlink() or not raw_path.is_file():
            raise BackupError("backup object file is missing or is a symlink")
        path = raw_path.resolve()
        if path.parent != objects_dir:
            raise BackupError("backup object file escapes the backup directory")
        actual_sha, actual_size = _file_digest(path)
        if actual_sha != sha256 or actual_size != size:
            raise BackupError(f"backup object checksum or size mismatch for {key}")
        seen_keys.add(key)
        seen_files.add(file_name)
        validated.append({"key": key, "path": path, "size": size})

    return manifest, validated


def validate_import(bucket: str, prefix: str, source: str | Path) -> Dict[str, Any]:
    """Validate manifest and every object file without contacting S3."""
    root = Path(source)
    manifest, validated = _validate_import(root, bucket, prefix)
    return {
        "action": "validate",
        "valid": True,
        "objects": len(validated),
        "bytes": sum(int(item["size"]) for item in validated),
        "bucket": bucket,
        "prefix": prefix,
        "format": manifest.get("format"),
    }


def import_objects(client, bucket: str, prefix: str, source: str | Path) -> Dict[str, Any]:
    root = Path(source)
    _manifest, validated = _validate_import(root, bucket, prefix)
    restored_bytes = 0
    for item in validated:
        key = item["key"]
        try:
            client.upload_file(str(item["path"]), bucket, key)
        except Exception as exc:
            raise BackupError(f"S3 upload failed for {key}: {_error_code(exc)}") from exc
        try:
            head = client.head_object(Bucket=bucket, Key=key)
        except Exception as exc:
            raise BackupError(f"S3 head verification failed for {key}: {_error_code(exc)}") from exc
        if int(head.get("ContentLength", -1)) != item["size"]:
            raise BackupError(f"restored object size verification failed for {key}")
        restored_bytes += item["size"]
    return {
        "action": "import",
        "objects": len(validated),
        "bytes": restored_bytes,
        "bucket": bucket,
        "prefix": prefix,
    }


def main(argv: Optional[Iterable[str]] = None,
         env: Optional[Dict[str, str]] = None,
         client_factory: Optional[Callable[[Dict[str, Any]], Any]] = None) -> int:
    parser = argparse.ArgumentParser(description="Kraken S3 object-store backup helper")
    sub = parser.add_subparsers(dest="command", required=True)
    export_cmd = sub.add_parser("export", help="download objects under the prefix into a directory")
    export_cmd.add_argument("--output", required=True)
    import_cmd = sub.add_parser("import", help="upload verified backup objects back to S3")
    import_cmd.add_argument("--input", required=True)
    validate_cmd = sub.add_parser("validate", help="validate a backup directory without uploading")
    validate_cmd.add_argument("--input", required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)

    current_env = dict(os.environ if env is None else env)
    try:
        config = _s3_env(current_env)
        if args.command == "validate":
            summary = validate_import(config["bucket"], config["prefix"], args.input)
        else:
            factory = client_factory or make_client
            client = factory(config)
            if args.command == "export":
                summary = export_objects(client, config["bucket"], config["prefix"], args.output)
            else:
                summary = import_objects(client, config["bucket"], config["prefix"], args.input)
    except BackupError as exc:
        print(f"object-store-backup: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - defensive, never print env
        print(f"object-store-backup: unexpected error: {type(exc).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
