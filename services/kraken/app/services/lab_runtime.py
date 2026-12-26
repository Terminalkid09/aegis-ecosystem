"""Native lightweight multi-host lab runtime (Wave 7 K2/K3).

Each virtual host is mapped to a unique loopback alias (127.77.0.x) and its
declared services listen on their custom ports.  The runtime is a simulation:
it binds loopback only, never routes packets, never opens outbound connections,
and never exposes the host or Brain network.  It records bounded attacker
actions in memory and exports them as evidence.
"""
from __future__ import annotations

import asyncio
import html
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any

from loguru import logger

from app.services.lab_topology import (
    HostSpec,
    ServiceSpec,
    Topology,
    topology_to_dict,
)

MAX_EVENTS = 500
MAX_LINE = 512
MAX_HTTP_HEAD = 8192
HTTP_HEAD_TIMEOUT = 3.0
MAX_COMMANDS = 10
MAX_CONCURRENT_CONNECTIONS = 64
MAX_CONNECTIONS_PER_LISTENER = 16
MAX_RUN_SECONDS = 900
LOOPBACK_PREFIX = "127.77.0"
WARNING = (
    "Native simulation only: in-process handlers share the Kraken API process "
    "and bind loopback aliases 127.77.0.x reachable by local processes on this "
    "host. Virtual IPs are metadata. No guest VM/container, no OS, CPU, RAM or "
    "storage isolation, no routing or outbound traffic, and no snapshot/reset "
    "beyond closing listeners and cancelling handlers on stop. Not a substitute "
    "for a VM-backed high-interaction sandbox."
)
ISOLATION = {
    "bind": "127.77.0.x loopback aliases only",
    "routing": False,
    "outbound": False,
    "guest_isolation": False,
    "process_isolation": False,
    "network_namespace_isolation": False,
    "filesystem_isolation": False,
    "shared_host_loopback": True,
    "host_process_access": False,
    "cpu_ram_storage_limits": False,
    "lab_default": "off",
    "reset": "stop closes listeners and cancels handlers; evidence is persisted as LabRun; no guest snapshot or reset exists",
}


class LabError(RuntimeError):
    """Lab cannot start or is in an invalid state."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _clean(value: str, limit: int = 256) -> str:
    text = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(value))
    return text[:limit]


class LabRuntime:
    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self.running = False
        self.run_id: str | None = None
        self.template: str | None = None
        self.topology: Topology | None = None
        self.started_at: datetime | None = None
        self.stopped_at: datetime | None = None
        self._servers: list[asyncio.AbstractServer] = []
        self._listeners: list[dict[str, Any]] = []
        self._client_tasks: set[asyncio.Task[Any]] = set()
        self._events: deque[dict[str, Any]] = deque(maxlen=MAX_EVENTS)
        self._seq = 0
        self._connections_total = 0
        self._active_connections = 0
        self._connections_rejected = 0
        self._generation = 0
        self._ttl_task: asyncio.Task[Any] | None = None
        self._finalized_run_id: str | None = None
        self._last_run: dict[str, Any] | None = None
        self._last_evidence: dict[str, Any] | None = None

    # ── lifecycle ────────────────────────────────────────────────────────────
    async def start(
        self,
        topology: Topology,
        *,
        template: str | None = None,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        async with self._lock:
            if self.running:
                raise LabError("Lab is already running; stop it before starting another topology")
            self._servers = []
            self._client_tasks = set()
            self._events = deque(maxlen=MAX_EVENTS)
            self._seq = 0
            self._connections_total = 0
            self._active_connections = 0
            self._connections_rejected = 0
            self._generation += 1
            generation = self._generation
            self._ttl_task = None
            self._finalized_run_id = None
            self._listeners = []
            self.template = template
            self.topology = topology
            self.run_id = run_id or f"lab-native-{uuid.uuid4().hex[:10]}"
            self.started_at = _utcnow()
            self.stopped_at = None
            self._last_evidence = None
            try:
                for host_index, host in enumerate(topology.hosts):
                    bind_host = f"{LOOPBACK_PREFIX}.{host_index + 1}"
                    for service in host.services:
                        listener = {
                            "host": host.name,
                            "virtual_ip": host.ip,
                            "network": host.network,
                            "service": service.name,
                            "port": service.port,
                            "virtual_port": service.port,
                            "bind_host": bind_host,
                            "bind_port": service.port,
                            "banner": service.banner,
                            "credentials_policy": service.credentials_policy,
                            "connections": 0,
                            "events": 0,
                            "active_connections": 0,
                            "rejected_connections": 0,
                            "state": "starting",
                        }
                        callback = self._make_callback(host, service, listener, generation)
                        try:
                            server = await asyncio.start_server(
                                callback, host=bind_host, port=service.port, reuse_address=True
                            )
                        except OSError as exc:
                            detail = getattr(exc, "strerror", None) or str(exc)
                            raise LabError(
                                f"Cannot bind {host.name}/{service.name} on "
                                f"{bind_host}:{service.port}: {detail}"
                            ) from exc
                        self._servers.append(server)
                        listener["state"] = "listening"
                        self._listeners.append(listener)
                self.running = True
                self._ttl_task = asyncio.create_task(
                    self._ttl_watchdog(self.run_id, generation, float(MAX_RUN_SECONDS))
                )
                logger.info(
                    "Native lab {!r} started run={} hosts={} listeners={} ttl={}s",
                    topology.name, self.run_id, len(topology.hosts), len(self._listeners),
                    MAX_RUN_SECONDS,
                )
            except Exception:
                self._generation += 1
                servers, self._servers = self._servers, []
                for server in servers:
                    server.close()
                for server in servers:
                    try:
                        await asyncio.wait_for(server.wait_closed(), timeout=2.0)
                    except Exception:
                        pass
                self._listeners = []
                self.topology = None
                self.run_id = None
                self.started_at = None
                self.running = False
                self._active_connections = 0
                self._connections_rejected = 0
                raise
            return self.status()

    async def stop(self, *, status: str = "completed") -> dict[str, Any]:
        async with self._lock:
            if not self.running:
                snapshot = self.events()
                out = self.status()
                out["was_running"] = False
                out["events_snapshot"] = snapshot
                out["topology_name"] = self.topology.name if self.topology else None
                out["run_id"] = self.run_id or (self._last_run["run_id"] if self._last_run else None)
                return out
            self._generation += 1
            self.running = False
            ttl_task, self._ttl_task = self._ttl_task, None
            if ttl_task is not None and ttl_task is not asyncio.current_task():
                ttl_task.cancel()
                await asyncio.gather(ttl_task, return_exceptions=True)
            servers, self._servers = self._servers, []
            for server in servers:
                server.close()
            for server in servers:
                try:
                    await asyncio.wait_for(server.wait_closed(), timeout=2.0)
                except Exception:
                    pass
            tasks = list(self._client_tasks)
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            self._client_tasks = set()
            self._active_connections = 0
            self.stopped_at = _utcnow()
            for listener in self._listeners:
                listener["state"] = "stopped"
                listener["active_connections"] = 0
            assertions = self._evaluate_assertions()
            evidence = self.evidence(status=status, assertions=assertions)
            self._last_evidence = evidence
            events_snapshot = self.events()
            topology_name = self.topology.name if self.topology else None
            self._last_run = {
                "run_id": self.run_id,
                "topology": self.topology.name if self.topology else None,
                "template": self.template,
                "status": status,
                "started_at": self.started_at.isoformat() if self.started_at else None,
                "stopped_at": self.stopped_at.isoformat() if self.stopped_at else None,
                "hosts": len(self.topology.hosts) if self.topology else 0,
                "listeners": len(self._listeners),
                "connections": self._connections_total,
                "events": len(self._events),
                "assertions_passed": all(a["passed"] for a in assertions) if assertions else True,
            }
            logger.info(
                "Native lab {!r} stopped run={} connections={} events={}",
                self.topology.name if self.topology else "?",
                self.run_id, self._connections_total, len(self._events),
            )
            return {
                "running": False,
                "run_id": self._last_run["run_id"],
                "status": status,
                "was_running": True,
                "events_snapshot": events_snapshot,
                "topology_name": topology_name,
                "assertions": assertions,
                "last_run": self._last_run,
            }

    async def shutdown(self) -> None:
        if self.running:
            await self.stop(status="aborted")

    def claim_finalization(self, run_id: str | None) -> bool:
        """Return True once per run id for DB finalization/reconciliation."""
        if not run_id or self._finalized_run_id == run_id:
            return False
        self._finalized_run_id = run_id
        return True

    def release_finalization(self, run_id: str | None) -> None:
        """Release a claim after a failed DB commit so a retry can finalize."""
        if run_id and self._finalized_run_id == run_id:
            self._finalized_run_id = None

    async def _ttl_watchdog(self, run_id: str, generation: int, seconds: float) -> None:
        try:
            await asyncio.sleep(max(0.0, seconds))
        except asyncio.CancelledError:
            return
        if self.running and self.run_id == run_id and self._generation == generation:
            logger.info("Native lab run={} reached TTL {}s; auto-stopping", run_id, seconds)
            try:
                await self.stop(status="expired")
            except Exception as exc:  # pragma: no cover - defensive log only
                logger.warning("Native lab TTL stop failed: {}", type(exc).__name__)

    # ── status/evidence ──────────────────────────────────────────────────────
    def status(self) -> dict[str, Any]:
        if self.running and self.topology is not None:
            return {
                "running": True,
                "run_id": self.run_id,
                "status": "running",
                "template": self.template,
                "topology": {
                    "name": self.topology.name,
                    "description": self.topology.description,
                    "networks": [
                        {"name": n.name, "subnet": n.subnet} for n in self.topology.networks
                    ],
                    "hosts": [
                        {
                            "name": host.name,
                            "network": host.network,
                            "ip": host.ip,
                            "os": host.os,
                            "roles": list(host.roles),
                            "services": [
                                {
                                    "name": s.name,
                                    "port": s.port,
                                    "banner": s.banner,
                                    "credentials_policy": s.credentials_policy,
                                }
                                for s in host.services
                            ],
                        }
                        for host in self.topology.hosts
                    ],
                },
                "listeners": [dict(listener) for listener in self._listeners],
                "resource_usage": {
                    "hosts": len(self.topology.hosts),
                    "listeners": len(self._listeners),
                    "max_listeners": 16,
                    "connections_total": self._connections_total,
                    "connections_active": self._active_connections,
                    "connections_rejected": self._connections_rejected,
                    "max_concurrent_connections": MAX_CONCURRENT_CONNECTIONS,
                    "max_connections_per_listener": MAX_CONNECTIONS_PER_LISTENER,
                    "max_run_seconds": MAX_RUN_SECONDS,
                    "max_http_head_seconds": HTTP_HEAD_TIMEOUT,
                    "deadline": (
                        (self.started_at + timedelta(seconds=MAX_RUN_SECONDS)).isoformat()
                        if self.started_at else None
                    ),
                    "events_captured": len(self._events),
                    "events_capacity": MAX_EVENTS,
                },
                "isolation": dict(ISOLATION),
                "started_at": self.started_at.isoformat() if self.started_at else None,
                "stopped_at": None,
                "assertions": self._evaluate_assertions(),
                "warning": WARNING,
                "last_run": self._last_run,
            }
        listeners = [dict(listener) for listener in self._listeners]
        return {
            "running": False,
            "run_id": self._last_run["run_id"] if self._last_run else None,
            "status": "stopped",
            "template": self._last_run["template"] if self._last_run else None,
            "topology": (
                {
                    "name": self.topology.name,
                    "description": self.topology.description,
                    "networks": [
                        {"name": n.name, "subnet": n.subnet} for n in self.topology.networks
                    ],
                    "hosts": [
                        {
                            "name": host.name, "network": host.network, "ip": host.ip,
                            "os": host.os, "roles": list(host.roles),
                            "services": [
                                {
                                    "name": s.name, "port": s.port, "banner": s.banner,
                                    "credentials_policy": s.credentials_policy,
                                }
                                for s in host.services
                            ],
                        }
                        for host in self.topology.hosts
                    ],
                }
                if self.topology is not None else None
            ),
            "listeners": listeners,
            "resource_usage": {
                "hosts": len(self.topology.hosts) if self.topology else 0,
                "listeners": len(listeners),
                "max_listeners": 16,
                "connections_total": self._connections_total,
                "connections_active": 0,
                "connections_rejected": self._connections_rejected,
                "max_concurrent_connections": MAX_CONCURRENT_CONNECTIONS,
                "max_connections_per_listener": MAX_CONNECTIONS_PER_LISTENER,
                "max_run_seconds": MAX_RUN_SECONDS,
                "max_http_head_seconds": HTTP_HEAD_TIMEOUT,
                "deadline": None,
                "events_captured": len(self._events),
                "events_capacity": MAX_EVENTS,
            },
            "isolation": dict(ISOLATION),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "stopped_at": self.stopped_at.isoformat() if self.stopped_at else None,
            "assertions": self._evaluate_assertions(),
            "warning": WARNING,
            "last_run": self._last_run,
        }

    def events(self) -> list[dict[str, Any]]:
        return [dict(event) for event in self._events]

    def evidence(
        self,
        *,
        status: str | None = None,
        assertions: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        assertions = assertions if assertions is not None else self._evaluate_assertions()
        return {
            "run_id": self.run_id,
            "topology": self.topology.name if self.topology else None,
            "template": self.template,
            "status": status or ("running" if self.running else "stopped"),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "stopped_at": self.stopped_at.isoformat() if self.stopped_at else None,
            "warning": WARNING,
            "topology_definition": topology_to_dict(self.topology) if self.topology else None,
            "listeners": [
                {
                    "host": l["host"], "virtual_ip": l["virtual_ip"],
                    "service": l["service"], "port": l["port"],
                    "bind_host": l["bind_host"], "bind_port": l["bind_port"],
                    "connections": l["connections"], "events": l["events"],
                    "credentials_policy": l["credentials_policy"],
                }
                for l in self._listeners
            ],
            "assertions": assertions,
            "events": self.events(),
        }

    def _evaluate_assertions(self) -> list[dict[str, Any]]:
        if self.topology is None:
            return []
        results = []
        for assertion in self.topology.assertions:
            observed = sum(
                1
                for event in self._events
                if str(event.get("host")) == assertion.host
                and str(event.get("service")) == assertion.service
                and (
                    not assertion.actions
                    or str(event.get("action")) in assertion.actions
                )
            )
            results.append({
                "host": assertion.host,
                "service": assertion.service,
                "min_events": assertion.min_events,
                "actions": list(assertion.actions),
                "observed": observed,
                "passed": observed >= assertion.min_events,
            })
        return results

    # ── connections and protocol simulation ──────────────────────────────────
    def _make_callback(
        self,
        host: HostSpec,
        service: ServiceSpec,
        listener: dict[str, Any],
        generation: int,
    ):
        def callback(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            if not self.running or self._generation != generation:
                try:
                    writer.close()
                except Exception:
                    pass
                return
            if self._active_connections >= MAX_CONCURRENT_CONNECTIONS:
                self._connections_rejected += 1
                listener["rejected_connections"] += 1
                try:
                    writer.close()
                except Exception:
                    pass
                return
            if listener["active_connections"] >= MAX_CONNECTIONS_PER_LISTENER:
                self._connections_rejected += 1
                listener["rejected_connections"] += 1
                try:
                    writer.close()
                except Exception:
                    pass
                return
            self._active_connections += 1
            listener["active_connections"] += 1
            task = asyncio.create_task(
                self._handle_connection(host, service, listener, reader, writer)
            )
            self._client_tasks.add(task)
            task.add_done_callback(self._client_tasks.discard)
        return callback

    def _record(
        self,
        host: HostSpec,
        service: ServiceSpec,
        listener: dict[str, Any],
        peer_ip: str,
        action: str,
        detail: str,
        *,
        username: str | None = None,
        session_id: str | None = None,
        peer_port: int = 0,
    ) -> None:
        self._seq += 1
        event: dict[str, Any] = {
            "seq": self._seq,
            "ts": _utcnow().isoformat(),
            "session_id": session_id,
            "host": host.name,
            "virtual_ip": host.ip,
            "network": host.network,
            "service": service.name,
            "port": service.port,
            "bind_host": listener["bind_host"],
            "peer_ip": _clean(peer_ip, 64),
            "peer_port": peer_port,
            "action": action,
            "detail": _clean(detail, 512),
        }
        if username is not None:
            event["username"] = _clean(username, 128)
        self._events.append(event)
        listener["events"] += 1

    async def _handle_connection(
        self,
        host: HostSpec,
        service: ServiceSpec,
        listener: dict[str, Any],
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        peer_ip = str(peer[0]) if isinstance(peer, (tuple, list)) and peer else "unknown"
        peer_port = 0
        if isinstance(peer, (tuple, list)) and len(peer) > 1:
            try:
                peer_port = int(peer[1])
            except (TypeError, ValueError):
                peer_port = 0
        session_id = f"lab-{uuid.uuid4().hex[:16]}"
        listener["connections"] += 1
        self._connections_total += 1
        self._record(
            host, service, listener, peer_ip, "service_connect", "connection opened",
            session_id=session_id, peer_port=peer_port,
        )
        try:
            if service.name == "http":
                await self._handle_http(
                    host, service, listener, peer_ip, peer_port, session_id, reader, writer
                )
            elif service.name == "ssh":
                await self._handle_ssh(
                    host, service, listener, peer_ip, peer_port, session_id, reader, writer
                )
            elif service.name == "telnet":
                await self._handle_telnet(
                    host, service, listener, peer_ip, peer_port, session_id, reader, writer
                )
            elif service.name == "ftp":
                await self._handle_ftp(
                    host, service, listener, peer_ip, peer_port, session_id, reader, writer
                )
        except (asyncio.TimeoutError, ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        except Exception as exc:
            logger.debug("Lab handler {}/{} ended: {}", host.name, service.name, type(exc).__name__)
        finally:
            self._active_connections = max(0, self._active_connections - 1)
            listener["active_connections"] = max(0, listener["active_connections"] - 1)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _send(self, writer: asyncio.StreamWriter, data: str | bytes) -> bool:
        try:
            if isinstance(data, str):
                data = data.encode("utf-8", "replace")
            writer.write(data)
            await asyncio.wait_for(writer.drain(), timeout=2.0)
            return True
        except Exception:
            return False

    async def _read_line(self, reader: asyncio.StreamReader, timeout: float = 3.0) -> str | None:
        try:
            raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            return None
        if not raw:
            return None
        return raw[:MAX_LINE].decode("utf-8", "ignore").strip()

    async def _handle_http(
        self, host: HostSpec, service: ServiceSpec, listener: dict[str, Any],
        peer_ip: str, peer_port: int, session_id: str,
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    ) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + float(HTTP_HEAD_TIMEOUT)
        raw = b""
        try:
            while len(raw) < MAX_HTTP_HEAD and b"\r\n\r\n" not in raw:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                chunk = await asyncio.wait_for(
                    reader.read(min(1024, MAX_HTTP_HEAD - len(raw))), timeout=remaining
                )
                if not chunk:
                    break
                raw += chunk
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        complete = b"\r\n\r\n" in raw
        text = raw[:MAX_HTTP_HEAD].decode("utf-8", "ignore")
        lines = text.split("\r\n")
        request_line = lines[0].strip() if lines and lines[0] else ""
        host_header = ""
        for line in lines[1:]:
            if line.lower().startswith("host:"):
                host_header = line.split(":", 1)[1].strip()
                break
        if not (complete and request_line):
            detail = "empty HTTP connection" if not raw else "incomplete HTTP head"
            self._record(
                host, service, listener, peer_ip, "tcp_probe", detail,
                session_id=session_id, peer_port=peer_port,
            )
            return
        detail = request_line[:300] + (f" host={host_header}" if host_header else "")
        self._record(
            host, service, listener, peer_ip, "http_request", detail,
            session_id=session_id, peer_port=peer_port,
        )
        banner = service.banner or "Apache/2.4.57 (Ubuntu)"
        safe_name = html.escape(host.name, quote=True)
        safe_ip = html.escape(host.ip, quote=True)
        safe_os = html.escape(host.os, quote=True)
        body = (
            f"<!DOCTYPE html><html><head><title>{safe_name}</title></head>"
            f"<body><h1>{safe_name}</h1><p>{safe_ip} · {safe_os}</p></body></html>"
        ).encode("utf-8")
        head = (
            "HTTP/1.1 200 OK\r\n"
            f"Server: {banner}\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        )
        await self._send(writer, head.encode("utf-8") + body)

    async def _handle_ssh(
        self, host: HostSpec, service: ServiceSpec, listener: dict[str, Any],
        peer_ip: str, peer_port: int, session_id: str,
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    ) -> None:
        banner = service.banner or "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
        if not await self._send(writer, f"SSH-2.0-{banner}\r\n"):
            return
        try:
            raw = await asyncio.wait_for(reader.read(256), timeout=0.5)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            return
        if raw:
            client_banner = raw.split(b"\r\n", 1)[0][:128].decode("utf-8", "ignore")
            self._record(
                host, service, listener, peer_ip, "ssh_client_banner",
                client_banner or "client banner received",
                session_id=session_id, peer_port=peer_port,
            )

    async def _handle_telnet(
        self, host: HostSpec, service: ServiceSpec, listener: dict[str, Any],
        peer_ip: str, peer_port: int, session_id: str,
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    ) -> None:
        banner = service.banner or "Ubuntu 22.04.3 LTS"
        if not await self._send(writer, f"{banner}\r\n{host.name} login: "):
            return
        username = await self._read_line(reader)
        if username is None:
            return
        if not await self._send(writer, "Password: "):
            return
        password = await self._read_line(reader)
        if password is None:
            return
        if service.credentials_policy != "accept_any":
            self._record(
                host, service, listener, peer_ip, "login_attempt", "authentication denied",
                username=username, session_id=session_id, peer_port=peer_port,
            )
            await self._send(writer, "\r\nLogin incorrect\r\n")
            return
        self._record(
            host, service, listener, peer_ip, "login_attempt", "authentication accepted",
            username=username, session_id=session_id, peer_port=peer_port,
        )
        if not await self._send(writer, f"\r\nWelcome to {banner}\r\n$ "):
            return
        for _ in range(MAX_COMMANDS):
            command = await self._read_line(reader, timeout=2.0)
            if command is None or command.lower() in ("exit", "logout", "quit"):
                break
            if not command:
                await self._send(writer, "$ ")
                continue
            self._record(
                host, service, listener, peer_ip, "telnet_command", command,
                session_id=session_id, peer_port=peer_port,
            )
            await self._send(writer, f"{command}: command not found\r\n$ ")

    async def _handle_ftp(
        self, host: HostSpec, service: ServiceSpec, listener: dict[str, Any],
        peer_ip: str, peer_port: int, session_id: str,
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    ) -> None:
        banner = service.banner or "vsFTPd 3.0.5"
        if not await self._send(writer, f"220 {banner}\r\n"):
            return
        username = "anonymous"
        for _ in range(MAX_COMMANDS):
            line = await self._read_line(reader)
            if line is None:
                break
            parts = line.split(" ", 1)
            command = parts[0].upper() if parts else ""
            argument = parts[1].strip() if len(parts) > 1 else ""
            if command == "USER":
                username = argument or username
                await self._send(writer, "331 Password required\r\n")
            elif command == "PASS":
                if service.credentials_policy == "accept_any":
                    self._record(
                        host, service, listener, peer_ip, "login_attempt",
                        "authentication accepted", username=username,
                        session_id=session_id, peer_port=peer_port,
                    )
                    if not await self._send(writer, "230 Login successful\r\n"):
                        return
                else:
                    self._record(
                        host, service, listener, peer_ip, "login_attempt",
                        "authentication denied", username=username,
                        session_id=session_id, peer_port=peer_port,
                    )
                    await self._send(writer, "530 Login incorrect\r\n")
                    return
            elif command == "QUIT":
                await self._send(writer, "221 Goodbye\r\n")
                return
            elif command:
                self._record(
                    host, service, listener, peer_ip, "ftp_command", line,
                    session_id=session_id, peer_port=peer_port,
                )
                await self._send(writer, "502 Command not implemented\r\n")


lab_runtime = LabRuntime()
