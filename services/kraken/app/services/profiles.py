"""Closed, data-only sensor profiles for the Kraken deception lab.

A profile is the single source of truth for which listeners start, on which
ports, and with which protocol settings.  The loader rejects unknown keys and
missing protocol settings so a typo cannot silently leave a listener running
with an unintended default.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import yaml

from app.core.config import settings

KRAKEN_ROOT = Path(__file__).resolve().parents[2]
PROFILES_DIR = KRAKEN_ROOT / "profiles"
PROFILE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

SERVICE_NAMES = (
    "ssh", "http", "ftp", "telnet", "smb", "rdp", "smtp", "mysql", "redis",
)
# Exact settings keys each service must declare.  Services with no settings
# must carry an empty mapping (or omit the optional ``settings`` key).
SERVICE_SETTINGS: dict[str, tuple[str, ...]] = {
    "ssh": (),
    "http": (),
    "ftp": ("pasv_min_port", "pasv_max_port", "pasv_advertise_host"),
    "telnet": (),
    "smb": ("engine", "share_name", "server_name"),
    "rdp": (),
    "smtp": (),
    "mysql": (),
    "redis": (),
}


class ProfileError(ValueError):
    """Invalid or unknown sensor profile."""


@dataclass(frozen=True)
class ServiceProfile:
    name: str
    port: int
    settings: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Profile:
    name: str
    description: str
    services: dict[str, ServiceProfile]


def _closed_keys(
    mapping: Any,
    *,
    where: str,
    required: tuple[str, ...],
    optional: tuple[str, ...] = (),
) -> None:
    if not isinstance(mapping, Mapping):
        raise ProfileError(f"{where}: expected a mapping")
    allowed = set(required) | set(optional)
    unknown = set(mapping) - allowed
    if unknown:
        raise ProfileError(f"{where}: unknown key(s): {', '.join(sorted(unknown))}")
    missing = set(required) - set(mapping)
    if missing:
        raise ProfileError(f"{where}: missing key(s): {', '.join(sorted(missing))}")


def _require_int(
    value: Any, *, where: str, minimum: int, maximum: int
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ProfileError(f"{where}: expected an integer")
    if not minimum <= value <= maximum:
        raise ProfileError(f"{where}: must be between {minimum} and {maximum}")
    return value


def _require_str(value: Any, *, where: str, max_length: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProfileError(f"{where}: expected a non-empty string")
    if len(value) > max_length:
        raise ProfileError(f"{where}: exceeds {max_length} characters")
    return value


def _validate_settings(service: str, raw: Any, where: str) -> dict[str, Any]:
    if raw is None:
        raw = {}
    expected = SERVICE_SETTINGS[service]
    _closed_keys(raw, where=where, required=expected, optional=(()))
    if service == "ftp":
        pasv_min = _require_int(
            raw["pasv_min_port"], where=f"{where}.pasv_min_port",
            minimum=1024, maximum=65535,
        )
        pasv_max = _require_int(
            raw["pasv_max_port"], where=f"{where}.pasv_max_port",
            minimum=1024, maximum=65535,
        )
        if pasv_min > pasv_max:
            raise ProfileError(f"{where}: pasv_min_port must be <= pasv_max_port")
        host = raw["pasv_advertise_host"]
        if not isinstance(host, str) or len(host) > 253:
            raise ProfileError(f"{where}.pasv_advertise_host: expected a string")
        return {
            "pasv_min_port": pasv_min,
            "pasv_max_port": pasv_max,
            "pasv_advertise_host": host,
        }
    if service == "smb":
        engine = raw["engine"]
        if engine not in ("impacket", "raw"):
            raise ProfileError(f"{where}.engine: must be 'impacket' or 'raw'")
        share_name = _require_str(
            raw["share_name"], where=f"{where}.share_name", max_length=128
        )
        server_name = _require_str(
            raw["server_name"], where=f"{where}.server_name", max_length=128
        )
        if share_name.lower() == "auto":
            share_name = "auto"
        if server_name.lower() == "auto":
            server_name = "auto"
        return {
            "engine": engine,
            "share_name": share_name,
            "server_name": server_name,
        }
    return {}


def _profile_path(name_or_path: str, profile_dir: Path | None) -> Path:
    base = Path(profile_dir) if profile_dir is not None else PROFILES_DIR
    text = str(name_or_path)
    if text.endswith((".yaml", ".yml")) or "/" in text or "\\" in text:
        return Path(text)
    if not PROFILE_NAME_RE.fullmatch(text):
        raise ProfileError(f"invalid profile name: {name_or_path!r}")
    return base / f"{text}.yaml"


def load_profile(name_or_path: str, profile_dir: Path | None = None) -> Profile:
    """Load and validate a profile.  ``name_or_path`` is a name or YAML path."""
    path = _profile_path(name_or_path, profile_dir)
    if not path.is_file():
        raise ProfileError(f"unknown profile: {name_or_path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ProfileError(f"{path}: invalid YAML: {exc}") from exc
    where = f"profile {path.name}"
    _closed_keys(
        data, where=where,
        required=("name", "description", "services"),
        optional=(),
    )
    name = data["name"]
    if not isinstance(name, str) or not PROFILE_NAME_RE.fullmatch(name):
        raise ProfileError(f"{where}.name: invalid profile name")
    if path.name not in (f"{name}.yaml", f"{name}.yml"):
        raise ProfileError(f"{where}.name: must match the file name ({path.stem})")
    description = data["description"]
    if not isinstance(description, str) or not description.strip():
        raise ProfileError(f"{where}.description: expected a non-empty string")
    raw_services = data["services"]
    if not isinstance(raw_services, list) or not raw_services:
        raise ProfileError(f"{where}.services: expected a non-empty list")

    services: dict[str, ServiceProfile] = {}
    ports: set[int] = set()
    for index, entry in enumerate(raw_services):
        item_where = f"{where}.services[{index}]"
        _closed_keys(
            entry, where=item_where,
            required=("name", "port"),
            optional=("settings",),
        )
        service_name = entry["name"]
        if service_name not in SERVICE_NAMES:
            raise ProfileError(
                f"{item_where}.name: must be one of {', '.join(SERVICE_NAMES)}"
            )
        if service_name in services:
            raise ProfileError(f"{item_where}.name: duplicate service {service_name}")
        port = _require_int(
            entry["port"], where=f"{item_where}.port", minimum=1, maximum=65535
        )
        if port in ports:
            raise ProfileError(f"{item_where}.port: duplicate port {port}")
        settings_map = _validate_settings(
            service_name, entry.get("settings", {}), f"{item_where}.settings"
        )
        services[service_name] = ServiceProfile(
            name=service_name, port=port, settings=settings_map
        )
        ports.add(port)
    return Profile(name=name, description=description, services=services)


def apply_profile_settings(profile: Profile) -> None:
    """Push profile ports and protocol settings into the shared settings object.

    Sensors such as FTP and SMB read some values from ``settings``; doing this
    here keeps the profile as the only source and guarantees undeclared
    services are never configured or started.
    """
    for service in profile.services.values():
        setattr(
            settings,
            f"{service.name.upper()}_SENSOR_PORT",
            service.port,
        )
        if service.name == "ftp":
            settings.FTP_PASV_MIN_PORT, settings.FTP_PASV_MAX_PORT = (
                service.settings["pasv_min_port"],
                service.settings["pasv_max_port"],
            )
            settings.FTP_PASV_ADVERTISE_HOST = service.settings[
                "pasv_advertise_host"
            ]
        elif service.name == "smb":
            settings.SMB_SENSOR_ENGINE = service.settings["engine"]
            if str(service.settings["share_name"]).lower() != "auto":
                settings.SMB_SHARE_NAME = service.settings["share_name"]
            if str(service.settings["server_name"]).lower() != "auto":
                settings.SMB_SERVER_NAME = service.settings["server_name"]
