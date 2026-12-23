"""Closed, data-only topology schema v2 for the native Kraken lab.

Wave 7 K1: networks, virtual hosts, services on custom ports (for example SSH
on 2017), banners, credentials policy and assertions.  Unknown keys fail
validation and there is no scripting layer.  The schema describes a native
simulation: virtual IPs are metadata, listeners bind only loopback aliases and
never route or forward traffic.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import yaml

TOPOLOGY_VERSION = 2
LAB_ROOT = Path(__file__).resolve().parents[2]
TEMPLATES_DIR = LAB_ROOT / "lab_topologies"

TOPOLOGY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
HOST_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
NETWORK_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")

# Native lightweight protocols implemented by the lab runtime.  SMB/RDP stay
# on the container sensor path (profiles), not in the native simulation.
LAB_SERVICES = ("ssh", "http", "telnet", "ftp")
CREDENTIALS_POLICIES = ("accept_any", "deny")
# Actions emitted by the runtime; assertions may require specific ones instead
# of counting a bare TCP connect as a successful red-team checkpoint.
LAB_ACTIONS = (
    "service_connect",
    "tcp_probe",
    "http_request",
    "ssh_client_banner",
    "login_attempt",
    "telnet_command",
    "ftp_command",
)

MAX_NETWORKS = 4
MAX_HOSTS = 8
MAX_SERVICES_PER_HOST = 4
MAX_TOTAL_LISTENERS = 16
MAX_ASSERTIONS = 16
MAX_ASSERTION_ACTIONS = 8
MAX_BANNER = 256
MIN_PORT = 1024
MAX_PORT = 65535

# RFC1918 only: loopback, link-local, CGNAT and public ranges are refused.
_PRIVATE_BLOCKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


class TopologyError(ValueError):
    """Invalid topology definition."""


@dataclass(frozen=True)
class NetworkSpec:
    name: str
    subnet: str
    cidr: ipaddress.IPv4Network


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    port: int
    banner: str | None = None
    credentials_policy: str = "accept_any"


@dataclass(frozen=True)
class HostSpec:
    name: str
    network: str
    ip: str
    os: str
    roles: tuple[str, ...]
    services: tuple[ServiceSpec, ...]


@dataclass(frozen=True)
class Assertion:
    host: str
    service: str
    min_events: int
    actions: tuple[str, ...] = ()


@dataclass(frozen=True)
class Topology:
    name: str
    description: str
    networks: tuple[NetworkSpec, ...]
    hosts: tuple[HostSpec, ...]
    assertions: tuple[Assertion, ...] = field(default_factory=tuple)

    @property
    def listener_count(self) -> int:
        return sum(len(host.services) for host in self.hosts)

    def service(self, host_name: str, service_name: str) -> ServiceSpec:
        for host in self.hosts:
            if host.name == host_name:
                for service in host.services:
                    if service.name == service_name:
                        return service
        raise KeyError(f"{host_name}/{service_name}")


def _closed_keys(
    mapping: Any,
    *,
    where: str,
    required: tuple[str, ...],
    optional: tuple[str, ...] = (),
) -> None:
    if not isinstance(mapping, Mapping):
        raise TopologyError(f"{where}: expected a mapping")
    allowed = set(required) | set(optional)
    unknown = set(mapping) - allowed
    if unknown:
        raise TopologyError(f"{where}: unknown key(s): {', '.join(sorted(unknown))}")
    missing = set(required) - set(mapping)
    if missing:
        raise TopologyError(f"{where}: missing key(s): {', '.join(sorted(missing))}")


def _require_int(value: Any, *, where: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TopologyError(f"{where}: expected an integer")
    if not minimum <= value <= maximum:
        raise TopologyError(f"{where}: must be between {minimum} and {maximum}")
    return value


def _require_str(value: Any, *, where: str, max_length: int, pattern: re.Pattern | None = None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TopologyError(f"{where}: expected a non-empty string")
    if len(value) > max_length:
        raise TopologyError(f"{where}: exceeds {max_length} characters")
    text = value.strip()
    if pattern is not None and not pattern.fullmatch(text):
        raise TopologyError(f"{where}: invalid value {text!r}")
    return text


def _banner(value: Any, where: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise TopologyError(f"{where}: expected a non-empty string")
    text = value.strip()
    if len(text) > MAX_BANNER:
        raise TopologyError(f"{where}: exceeds {MAX_BANNER} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise TopologyError(f"{where}: control characters are not allowed")
    return text


def validate_topology_data(data: Any, *, where: str = "topology") -> Topology:
    _closed_keys(
        data,
        where=where,
        required=("topology_version", "name", "networks", "hosts"),
        optional=("description", "assertions"),
    )
    assert isinstance(data, Mapping)
    version = data["topology_version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != TOPOLOGY_VERSION:
        raise TopologyError(f"{where}.topology_version: only {TOPOLOGY_VERSION} is supported")
    name = _require_str(data["name"], where=f"{where}.name", max_length=64, pattern=TOPOLOGY_NAME_RE)
    description = data.get("description", "")
    if not isinstance(description, str) or len(description) > 1000:
        raise TopologyError(f"{where}.description: expected a string up to 1000 characters")

    raw_networks = data["networks"]
    if not isinstance(raw_networks, list) or not raw_networks:
        raise TopologyError(f"{where}.networks: expected a non-empty list")
    if len(raw_networks) > MAX_NETWORKS:
        raise TopologyError(f"{where}.networks: at most {MAX_NETWORKS} networks are allowed")
    networks: list[NetworkSpec] = []
    seen_network_names: set[str] = set()
    for index, entry in enumerate(raw_networks):
        item_where = f"{where}.networks[{index}]"
        _closed_keys(entry, where=item_where, required=("name", "subnet"))
        net_name = _require_str(
            entry["name"], where=f"{item_where}.name", max_length=32, pattern=NETWORK_NAME_RE
        )
        if net_name in seen_network_names:
            raise TopologyError(f"{item_where}.name: duplicate network {net_name!r}")
        seen_network_names.add(net_name)
        subnet_text = entry["subnet"]
        if not isinstance(subnet_text, str):
            raise TopologyError(f"{item_where}.subnet: expected a CIDR string")
        try:
            cidr = ipaddress.IPv4Network(subnet_text, strict=True)
        except ValueError as exc:
            raise TopologyError(f"{item_where}.subnet: invalid network: {exc}") from exc
        if not any(cidr.subnet_of(block) for block in _PRIVATE_BLOCKS):
            raise TopologyError(
                f"{item_where}.subnet: only RFC1918 private IPv4 networks are allowed"
            )
        if not 16 <= cidr.prefixlen <= 29:
            raise TopologyError(f"{item_where}.subnet: prefix length must be /16 to /29")
        for existing in networks:
            if cidr.overlaps(existing.cidr):
                raise TopologyError(
                    f"{item_where}.subnet: overlaps network {existing.name!r} ({existing.subnet})"
                )
        networks.append(NetworkSpec(name=net_name, subnet=str(cidr), cidr=cidr))

    network_map = {network.name: network for network in networks}
    raw_hosts = data["hosts"]
    if not isinstance(raw_hosts, list) or not raw_hosts:
        raise TopologyError(f"{where}.hosts: expected a non-empty list")
    if len(raw_hosts) > MAX_HOSTS:
        raise TopologyError(f"{where}.hosts: at most {MAX_HOSTS} hosts are allowed")
    hosts: list[HostSpec] = []
    seen_host_names: set[str] = set()
    seen_ips: set[ipaddress.IPv4Address] = set()
    total_listeners = 0
    for index, entry in enumerate(raw_hosts):
        item_where = f"{where}.hosts[{index}]"
        _closed_keys(
            entry,
            where=item_where,
            required=("name", "network", "ip", "services"),
            optional=("os", "roles"),
        )
        host_name = _require_str(
            entry["name"], where=f"{item_where}.name", max_length=64, pattern=HOST_NAME_RE
        )
        if host_name in seen_host_names:
            raise TopologyError(f"{item_where}.name: duplicate host {host_name!r}")
        seen_host_names.add(host_name)
        network_name = entry["network"]
        if network_name not in network_map:
            raise TopologyError(f"{item_where}.network: unknown network {network_name!r}")
        network = network_map[network_name]
        ip_text = entry["ip"]
        if not isinstance(ip_text, str):
            raise TopologyError(f"{item_where}.ip: expected an IPv4 address")
        try:
            ip = ipaddress.IPv4Address(ip_text)
        except ValueError as exc:
            raise TopologyError(f"{item_where}.ip: invalid IPv4 address: {exc}") from exc
        if ip not in network.cidr:
            raise TopologyError(f"{item_where}.ip: {ip} is outside network {network.subnet}")
        if ip in (network.cidr.network_address, network.cidr.broadcast_address):
            raise TopologyError(f"{item_where}.ip: network or broadcast address is not allowed")
        if ip in seen_ips:
            raise TopologyError(f"{item_where}.ip: duplicate host IP {ip}")
        seen_ips.add(ip)
        os_name = entry.get("os", "linux")
        if not isinstance(os_name, str) or not os_name.strip() or len(os_name) > 32:
            raise TopologyError(f"{item_where}.os: expected a string up to 32 characters")
        raw_roles = entry.get("roles", [])
        if not isinstance(raw_roles, list) or len(raw_roles) > 4:
            raise TopologyError(f"{item_where}.roles: expected a list of up to 4 roles")
        roles: list[str] = []
        for role_index, role in enumerate(raw_roles):
            roles.append(_require_str(
                role,
                where=f"{item_where}.roles[{role_index}]",
                max_length=32,
                pattern=TOPOLOGY_NAME_RE,
            ))

        raw_services = entry["services"]
        if not isinstance(raw_services, list) or not raw_services:
            raise TopologyError(f"{item_where}.services: expected a non-empty list")
        if len(raw_services) > MAX_SERVICES_PER_HOST:
            raise TopologyError(
                f"{item_where}.services: at most {MAX_SERVICES_PER_HOST} services per host"
            )
        services: list[ServiceSpec] = []
        seen_service_names: set[str] = set()
        seen_ports: set[int] = set()
        for service_index, raw_service in enumerate(raw_services):
            service_where = f"{item_where}.services[{service_index}]"
            _closed_keys(
                raw_service,
                where=service_where,
                required=("name", "port"),
                optional=("banner", "credentials_policy"),
            )
            service_name = raw_service["name"]
            if service_name not in LAB_SERVICES:
                raise TopologyError(
                    f"{service_where}.name: must be one of {', '.join(LAB_SERVICES)}"
                )
            if service_name in seen_service_names:
                raise TopologyError(f"{service_where}.name: duplicate service {service_name!r}")
            seen_service_names.add(service_name)
            port = _require_int(
                raw_service["port"],
                where=f"{service_where}.port",
                minimum=MIN_PORT,
                maximum=MAX_PORT,
            )
            if port in seen_ports:
                raise TopologyError(f"{service_where}.port: duplicate port {port} on {host_name}")
            seen_ports.add(port)
            policy = raw_service.get("credentials_policy", "accept_any")
            if policy not in CREDENTIALS_POLICIES:
                raise TopologyError(
                    f"{service_where}.credentials_policy: must be one of "
                    f"{', '.join(CREDENTIALS_POLICIES)}"
                )
            services.append(ServiceSpec(
                name=service_name,
                port=port,
                banner=_banner(raw_service.get("banner"), f"{service_where}.banner"),
                credentials_policy=policy,
            ))
        total_listeners += len(services)
        hosts.append(HostSpec(
            name=host_name,
            network=network_name,
            ip=str(ip),
            os=os_name.strip(),
            roles=tuple(roles),
            services=tuple(services),
        ))
    if total_listeners > MAX_TOTAL_LISTENERS:
        raise TopologyError(
            f"{where}.hosts: at most {MAX_TOTAL_LISTENERS} listeners are allowed "
            f"(found {total_listeners})"
        )

    raw_assertions = data.get("assertions", [])
    if not isinstance(raw_assertions, list) or len(raw_assertions) > MAX_ASSERTIONS:
        raise TopologyError(f"{where}.assertions: expected a list of up to {MAX_ASSERTIONS} items")
    assertions: list[Assertion] = []
    seen_assertions: set[tuple[str, str]] = set()
    host_map = {host.name: host for host in hosts}
    for index, entry in enumerate(raw_assertions):
        item_where = f"{where}.assertions[{index}]"
        _closed_keys(
            entry,
            where=item_where,
            required=("host", "service", "min_events"),
            optional=("actions",),
        )
        host_name = entry["host"]
        service_name = entry["service"]
        if host_name not in host_map:
            raise TopologyError(f"{item_where}.host: unknown host {host_name!r}")
        if service_name not in [service.name for service in host_map[host_name].services]:
            raise TopologyError(
                f"{item_where}.service: host {host_name!r} has no service {service_name!r}"
            )
        key = (host_name, service_name)
        if key in seen_assertions:
            raise TopologyError(f"{item_where}: duplicate assertion for {host_name}/{service_name}")
        seen_assertions.add(key)
        min_events = _require_int(
            entry["min_events"], where=f"{item_where}.min_events", minimum=0, maximum=10000
        )
        raw_actions = entry.get("actions", [])
        if not isinstance(raw_actions, list) or len(raw_actions) > MAX_ASSERTION_ACTIONS:
            raise TopologyError(
                f"{item_where}.actions: expected a list of up to {MAX_ASSERTION_ACTIONS} actions"
            )
        actions: list[str] = []
        for action_index, action in enumerate(raw_actions):
            if action not in LAB_ACTIONS:
                raise TopologyError(
                    f"{item_where}.actions[{action_index}]: must be one of {', '.join(LAB_ACTIONS)}"
                )
            if action in actions:
                raise TopologyError(f"{item_where}.actions: duplicate action {action!r}")
            actions.append(action)
        assertions.append(Assertion(
            host=host_name,
            service=service_name,
            min_events=min_events,
            actions=tuple(actions),
        ))

    return Topology(
        name=name,
        description=description.strip(),
        networks=tuple(networks),
        hosts=tuple(hosts),
        assertions=tuple(assertions),
    )


def load_topology_file(path: str | Path) -> Topology:
    topology_path = Path(path)
    try:
        data = yaml.safe_load(topology_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise TopologyError(f"{topology_path}: cannot load topology: {exc}") from exc
    return validate_topology_data(data, where=f"topology {topology_path.name}")


def load_template(name: str, templates_dir: Path | None = None) -> Topology:
    if not TOPOLOGY_NAME_RE.fullmatch(str(name)):
        raise TopologyError(f"invalid template name: {name!r}")
    base = Path(templates_dir) if templates_dir is not None else TEMPLATES_DIR
    path = base / f"{name}.yaml"
    if not path.is_file():
        raise TopologyError(f"unknown lab template: {name}")
    return load_topology_file(path)


def list_templates(templates_dir: Path | None = None) -> list[dict[str, Any]]:
    base = Path(templates_dir) if templates_dir is not None else TEMPLATES_DIR
    if not base.is_dir():
        return []
    templates = []
    for path in sorted(base.glob("*.yaml")):
        try:
            topology = load_topology_file(path)
        except TopologyError:
            continue
        templates.append({
            "name": topology.name,
            "description": topology.description,
            "hosts": len(topology.hosts),
            "networks": len(topology.networks),
            "listeners": topology.listener_count,
            "services": sorted({s.name for h in topology.hosts for s in h.services}),
        })
    return templates


def topology_to_dict(topology: Topology) -> dict[str, Any]:
    return {
        "topology_version": TOPOLOGY_VERSION,
        "name": topology.name,
        "description": topology.description,
        "networks": [{"name": n.name, "subnet": n.subnet} for n in topology.networks],
        "hosts": [
            {
                "name": host.name,
                "network": host.network,
                "ip": host.ip,
                "os": host.os,
                "roles": list(host.roles),
                "services": [
                    {
                        "name": service.name,
                        "port": service.port,
                        "banner": service.banner,
                        "credentials_policy": service.credentials_policy,
                    }
                    for service in host.services
                ],
            }
            for host in topology.hosts
        ],
        "assertions": [
            {
                "host": a.host,
                "service": a.service,
                "min_events": a.min_events,
                "actions": list(a.actions),
            }
            for a in topology.assertions
        ],
    }
