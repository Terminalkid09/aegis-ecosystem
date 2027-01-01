"""Shared decoy estate identity for the nine protocol sensors.

The previous implementation used one hard-coded fake company for every
installation.  The estate is now generated once per instance with a CSPRNG and
persisted under ``DATA_DIR/estate/deception_estate.json`` (mode 0600 on POSIX).
The API and every sensor read the same estate: inside the API process from the
shared data volume, and in a separate sensor container through the
authenticated internal endpoint before listeners start.

``KRAKEN_ESTATE_SEED`` can pin a deterministic estate for tests or lab runs;
``KRAKEN_ESTATE_PATH`` overrides the storage location.  This is decoy data, not
a real network inventory and not a promise of full fingerprint parity (TLS,
DNS PTR and kernel timing are not emulated; see the operator view).
"""
from __future__ import annotations

import asyncio
import json
import os
import stat
import secrets
from pathlib import Path
from typing import Any

from honeypot.estate import generate_estate, harden_estate

__all__ = [
    "EstateError",
    "DOMAIN",
    "NETBIOS_DOMAIN",
    "ORG",
    "OS_BASELINE",
    "KERNEL",
    "DC_HOST",
    "VAULT_HOST",
    "HOSTNAMES",
    "apply_estate",
    "current",
    "estate_path",
    "local_only",
    "reload",
    "reset_estate",
    "short_hostname",
    "sensor_host",
    "sync_from_api",
]

DOMAIN = ""
NETBIOS_DOMAIN = ""
ORG = ""
OS_BASELINE = ""
KERNEL = ""
DC_HOST = ""
VAULT_HOST = ""
HOSTNAMES: dict[str, str] = {}

_ESTATE: dict[str, Any] | None = None


class EstateError(RuntimeError):
    """Raised when the persisted or synchronized decoy estate is invalid."""


def _data_dir() -> Path:
    raw = os.environ.get("DATA_DIR")
    if raw is None:
        try:
            from app.core.config import settings

            raw = str(settings.DATA_DIR)
        except Exception:
            raw = "/app/data"
    path = Path(raw)
    if raw == "/app/data" and os.name != "nt" and not Path("/app").exists():
        # Standalone host scripts (VM builder/provisioning) must not create
        # /app/data outside the container.
        return Path(__file__).resolve().parents[1] / "data"
    return path


def estate_path() -> Path:
    override = os.environ.get("KRAKEN_ESTATE_PATH", "").strip()
    if override:
        return Path(override).expanduser()
    return _data_dir() / "estate" / "deception_estate.json"


def local_only() -> bool:
    return os.environ.get("KRAKEN_ESTATE_LOCAL_ONLY", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _seed() -> bytes | None:
    raw = os.environ.get("KRAKEN_ESTATE_SEED", "")
    return raw.encode("utf-8") if raw else None


def _write_estate(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _read_estate(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        harden_estate(data)
    except (OSError, ValueError, TypeError) as exc:
        raise EstateError(
            f"invalid decoy estate at {path.name}: {type(exc).__name__}"
        ) from exc
    return data


def _load_or_create(path: Path | None = None, *, seed: bytes | str | None = None) -> dict[str, Any]:
    target = path or estate_path()
    if target.is_file():
        return _read_estate(target)
    data = generate_estate(seed if seed is not None else _seed())
    _write_estate(target, data)
    return data


def _refresh_globals(data: dict[str, Any]) -> None:
    global DOMAIN, NETBIOS_DOMAIN, ORG, OS_BASELINE, KERNEL, DC_HOST, VAULT_HOST, HOSTNAMES
    DOMAIN = str(data["domain"])
    NETBIOS_DOMAIN = str(data["netbios_domain"])
    ORG = str(data["org"])
    OS_BASELINE = str(data["os"]["baseline"])
    KERNEL = str(data["os"]["kernel"])
    HOSTNAMES = {
        key: str(value)
        for key, value in data["hosts"].items()
        if key in {
            "ssh", "http", "ftp", "telnet", "smtp", "mysql", "redis", "smb",
            "rdp", "http_secondary", "dc", "vault",
        }
    }
    DC_HOST = str(data["hosts"]["dc"])
    VAULT_HOST = str(data["hosts"]["vault"])


def apply_estate(
    data: dict[str, Any], *, persist: bool = True, path: Path | None = None,
) -> dict[str, Any]:
    """Validate and install an estate, optionally persisting it atomically."""
    try:
        harden_estate(data)
    except ValueError as exc:
        raise EstateError(str(exc)) from exc
    if persist:
        _write_estate(path or estate_path(), data)
    global _ESTATE
    _ESTATE = data
    _refresh_globals(data)
    return data


def current() -> dict[str, Any]:
    global _ESTATE
    if _ESTATE is None:
        _ESTATE = _load_or_create()
        _refresh_globals(_ESTATE)
    return _ESTATE


def reload(
    *, path: Path | None = None, seed: bytes | str | None = None, create: bool = True,
) -> dict[str, Any]:
    target = path or estate_path()
    if target.is_file():
        data = _read_estate(target)
    elif create:
        data = _load_or_create(target, seed=seed)
    else:
        raise EstateError(f"decoy estate file not found: {target.name}")
    global _ESTATE
    _ESTATE = data
    _refresh_globals(data)
    return data


def reset_estate(
    seed: bytes | str | None = None, *, persist: bool = True, path: Path | None = None,
) -> dict[str, Any]:
    """Create a fresh estate; used by tests and lab resets."""
    data = generate_estate(seed)
    return apply_estate(data, persist=persist, path=path)


def short_hostname(sensor: str) -> str:
    return str(current()["short_hosts"][sensor])


def sensor_host(sensor: str) -> str:
    return str(current()["hosts"][sensor])


async def sync_from_api(
    api_base: str,
    headers: dict[str, str],
    *,
    timeout: float = 5.0,
    retries: int = 4,
) -> dict[str, Any]:
    """Fetch the active instance estate before starting container listeners.

    No response body is logged: it contains decoy-only internal credentials
    (Redis password, guest password) that must not leak into console logs.
    """
    import httpx

    url = f"{api_base.rstrip('/')}/ops/deception/estate"
    last_error: Exception | None = None
    for attempt in range(max(1, retries)):
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                response = await client.get(url, headers=headers)
            if response.status_code == 200:
                payload = response.json()
                return apply_estate(payload, persist=True)
            if 400 <= response.status_code < 500 and response.status_code != 429:
                raise EstateError(
                    f"estate sync rejected: HTTP {response.status_code}"
                )
            last_error = EstateError(f"HTTP {response.status_code}")
        except EstateError:
            raise
        except Exception as exc:  # network/timeout/JSON errors
            last_error = exc
        if attempt + 1 < retries:
            await asyncio.sleep(min(1.0 * (attempt + 1), 3.0))
    raise EstateError(
        f"estate sync failed: {type(last_error).__name__ if last_error else 'unknown'}"
    )


# Populate module-level convenience attributes on first import.
current()
