#!/usr/bin/env python3
"""Allowlisted Docker API proxy for Kraken control and sandbox broker.

Only the small subset of Docker Engine API calls needed by the activation
controller and sandbox broker is forwarded over the Unix socket.  Sandbox
creation is validated against the fixed sandbox policy, and container-targeted
calls are checked against the fixed activation names or the
``kraken.managed=true`` label.  Everything else is denied.
"""
from __future__ import annotations

import collections
import http.client
import json
import logging
import os
import re
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DOCKER_SOCKET = os.getenv("DOCKER_SOCKET", "/var/run/docker.sock")
LISTEN_HOST = os.getenv("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("LISTEN_PORT", "2375"))
SANDBOX_IMAGES = {
    item.strip()
    for item in os.getenv("SANDBOX_IMAGES", os.getenv("SANDBOX_IMAGE", "kraken_sandbox")).split(",")
    if item.strip()
}
ACTIVATION_NAMES = {
    item.strip()
    for item in os.getenv(
        "ACTIVATION_CONTAINERS",
        "aegis-kraken-sensors,aegis-kraken-rdp,aegis-kraken-broker",
    ).split(",")
    if item.strip()
}
MAX_BODY_BYTES = 1 << 20
MAX_TRACKED_EXECS = 1024
UPSTREAM_TIMEOUT_S = float(os.getenv("UPSTREAM_TIMEOUT_S", "60"))

# Exact values mirrored from app/services/sandbox_policy.py.  The proxy does
# not accept "within range" limits: the broker has one fixed sandbox profile
# and any other value would widen the host contract.
SANDBOX_MEMORY_BYTES = 128 * 1024 * 1024
SANDBOX_PIDS_LIMIT = 64
SANDBOX_CPU_PERIOD = 100000
SANDBOX_CPU_QUOTA = 25000
SANDBOX_SECURITY_OPT = ["no-new-privileges:true"]
SANDBOX_TMPFS = {
    "/tmp": "rw,noexec,nosuid,size=64m,mode=1777",
    "/home/sandbox": "rw,noexec,nosuid,size=64m,uid=1000,gid=1000,mode=0700",
}
SANDBOX_ARCHIVE_PREFIXES = ("/tmp/", "/var/tmp/", "/root/", "/home/sandbox/")
# The broker wraps each exec command in `timeout N sh -c <quoted>` before it
# reaches the proxy; the 512-char request limit can expand under shell quoting,
# so the proxy accepts the bounded wrapper while still requiring the fixed
# ["sh", "-c", script] form.
MAX_EXEC_COMMAND_CHARS = 4096

_VERSION_PREFIX = re.compile(r"^/v[0-9]+\.[0-9]+(?=/|$)")
_REF = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
_EXEC_ID = r"[0-9a-f]{12,128}"
_SANDBOX_NAME = re.compile(r"^kraken_sb_[A-Za-z0-9_-]{1,50}$")
_SANDBOX_SESSION = re.compile(r"^[A-Za-z0-9_-]{8,64}$")

_ALLOWED_CREATE_TOP = {
    "Hostname", "Domainname", "ExposedPorts", "User", "Tty", "OpenStdin",
    "StdinOnce", "AttachStdin", "AttachStdout", "AttachStderr", "Env", "Cmd",
    "Image", "Volumes", "NetworkDisabled", "Entrypoint", "WorkingDir",
    "HostConfig", "NetworkingConfig", "MacAddress", "Labels", "StopSignal",
    "Healthcheck", "StopTimeout", "Runtime",
}
_NULL_OR_FALSE_CREATE_TOP = {
    "Hostname", "Domainname", "ExposedPorts", "User", "Cmd", "Env", "Volumes",
    "Entrypoint", "WorkingDir", "NetworkingConfig", "MacAddress", "Healthcheck",
    "Runtime", "StopSignal", "StopTimeout",
    "Tty", "OpenStdin", "StdinOnce", "AttachStdin", "AttachStdout",
    "AttachStderr", "NetworkDisabled",
}
_ALLOWED_HOST_CONFIG = {
    "Memory", "ReadonlyRootfs", "NetworkMode", "CapDrop", "SecurityOpt",
    "CpuQuota", "CpuPeriod", "Tmpfs", "PidsLimit",
}
_ALLOWED_EXEC_KEYS = {
    "Container", "Tty", "AttachStdin", "AttachStdout", "AttachStderr",
    "Privileged", "User", "Cmd", "Detach", "Env", "WorkingDir", "detachKeys",
}

_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade",
}


class ProxyDenied(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _parse_query(raw_query: str) -> dict[str, str]:
    parsed = urllib.parse.parse_qs(raw_query, keep_blank_values=True)
    result: dict[str, str] = {}
    for key, values in parsed.items():
        if len(values) != 1:
            raise ProxyDenied(400, f"duplicate query parameter: {key}")
        result[key] = values[0]
    return result


def _normalize_path(raw_path: str) -> tuple[str, str]:
    if not raw_path.startswith("/") or "\\" in raw_path or "//" in raw_path:
        raise ProxyDenied(400, "invalid request path")
    parsed = urllib.parse.urlsplit(raw_path)
    path = parsed.path
    if "%" in path or "/../" in f"{path}/" or path.endswith("/.."):
        raise ProxyDenied(400, "invalid request path")
    match = _VERSION_PREFIX.match(path)
    if match:
        return match.group(0), path[match.end():] or "/"
    return "", path


def _json_body(body: bytes, *, required: bool = True) -> dict:
    if not body:
        if required:
            raise ProxyDenied(400, "JSON body required")
        return {}
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProxyDenied(400, "invalid JSON body") from exc
    if not isinstance(data, dict):
        raise ProxyDenied(400, "JSON object required")
    return data


def _validate_archive_path(path: str) -> None:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "\x00" in path
        or "\\" in path
        or "//" in path
    ):
        raise ProxyDenied(403, "archive path is not allowed")
    segments = path.split("/")
    if ".." in segments or "." in segments:
        raise ProxyDenied(403, "archive path is not allowed")
    if not any(
        path.startswith(prefix) and len(path) > len(prefix)
        for prefix in SANDBOX_ARCHIVE_PREFIXES
    ):
        raise ProxyDenied(403, "archive path is outside the sandbox capture prefixes")


def validate_create_payload(
    query: dict[str, str], body: bytes, allowed_images: set[str] | None = None
) -> None:
    if set(query) - {"name"}:
        raise ProxyDenied(403, "unsupported create query parameter")
    name = query.get("name", "")
    if not _SANDBOX_NAME.match(name):
        raise ProxyDenied(403, "sandbox container name is not allowed")
    data = _json_body(body)
    if set(data) - _ALLOWED_CREATE_TOP:
        raise ProxyDenied(403, "unsupported container create field")
    for key in _NULL_OR_FALSE_CREATE_TOP:
        value = data.get(key)
        if value not in (None, False):
            raise ProxyDenied(403, f"container create field is not allowed: {key}")
    if data.get("Env") not in (None, []):
        raise ProxyDenied(403, "container create field is not allowed: Env")
    image = data.get("Image")
    allowed = allowed_images if allowed_images is not None else (SANDBOX_IMAGES or {"kraken_sandbox"})
    if image not in allowed:
        raise ProxyDenied(403, "image is not an allowed sandbox image")
    labels = data.get("Labels")
    if not isinstance(labels, dict) or set(labels) != {"kraken.managed", "kraken.session"}:
        raise ProxyDenied(403, "sandbox labels are required")
    if labels.get("kraken.managed") != "true":
        raise ProxyDenied(403, "sandbox must be labelled kraken.managed=true")
    session = labels.get("kraken.session")
    if not isinstance(session, str) or not _SANDBOX_SESSION.match(session):
        raise ProxyDenied(403, "sandbox must carry a valid session label")
    host = data.get("HostConfig")
    if not isinstance(host, dict) or set(host) - _ALLOWED_HOST_CONFIG:
        raise ProxyDenied(403, "unsupported sandbox HostConfig field")
    if host.get("NetworkMode") != "none":
        raise ProxyDenied(403, "sandbox network_mode must be none")
    if host.get("CapDrop") != ["ALL"]:
        raise ProxyDenied(403, "sandbox must drop all capabilities")
    security = host.get("SecurityOpt")
    if security != SANDBOX_SECURITY_OPT:
        raise ProxyDenied(403, "sandbox SecurityOpt must be exactly no-new-privileges:true")
    if host.get("ReadonlyRootfs") is not True:
        raise ProxyDenied(403, "sandbox rootfs must be read-only")
    if host.get("Memory") != SANDBOX_MEMORY_BYTES or isinstance(host.get("Memory"), bool):
        raise ProxyDenied(403, "sandbox memory must equal the fixed sandbox policy")
    if host.get("PidsLimit") != SANDBOX_PIDS_LIMIT or isinstance(host.get("PidsLimit"), bool):
        raise ProxyDenied(403, "sandbox pids must equal the fixed sandbox policy")
    if host.get("CpuPeriod") != SANDBOX_CPU_PERIOD or isinstance(host.get("CpuPeriod"), bool):
        raise ProxyDenied(403, "sandbox CPU period must equal the fixed sandbox policy")
    if host.get("CpuQuota") != SANDBOX_CPU_QUOTA or isinstance(host.get("CpuQuota"), bool):
        raise ProxyDenied(403, "sandbox CPU quota must equal the fixed sandbox policy")
    if host.get("Tmpfs") != SANDBOX_TMPFS:
        raise ProxyDenied(403, "sandbox tmpfs must equal the fixed sandbox policy")


def validate_exec_payload(body: bytes, container_ref: str | None = None) -> None:
    data = _json_body(body)
    if set(data) - _ALLOWED_EXEC_KEYS:
        raise ProxyDenied(403, "unsupported exec create field")
    container = data.get("Container")
    if not isinstance(container, str) or (
        container_ref is not None and container != container_ref
    ):
        raise ProxyDenied(403, "exec Container must match the request path")
    if data.get("Privileged") not in (None, False):
        raise ProxyDenied(403, "privileged exec is not allowed")
    if data.get("Tty") not in (None, False):
        raise ProxyDenied(403, "exec TTY is not allowed")
    if data.get("Detach") not in (None, False):
        raise ProxyDenied(403, "detached exec is not allowed")
    if data.get("AttachStdin") not in (None, False):
        raise ProxyDenied(403, "exec stdin is not allowed")
    if data.get("User") not in (None, ""):
        raise ProxyDenied(403, "custom exec user is not allowed")
    if data.get("Env") not in (None, []):
        raise ProxyDenied(403, "custom exec environment is not allowed")
    if data.get("WorkingDir") not in (None, ""):
        raise ProxyDenied(403, "custom exec working directory is not allowed")
    if data.get("detachKeys") not in (None, ""):
        raise ProxyDenied(403, "custom exec detach keys are not allowed")
    cmd = data.get("Cmd")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(item, str) for item in cmd):
        raise ProxyDenied(400, "exec Cmd must be a non-empty list of strings")
    if len(cmd) != 3 or cmd[0] != "sh" or cmd[1] != "-c" or not cmd[2]:
        raise ProxyDenied(403, "exec Cmd must use the broker shell wrapper")
    if len(cmd[2]) > MAX_EXEC_COMMAND_CHARS or "\x00" in cmd[2]:
        raise ProxyDenied(403, "exec command exceeds the broker contract")


def rewrite_containers_query(raw_query: str) -> str:
    query = _parse_query(raw_query)
    if set(query) - {"all", "filters", "limit", "size", "trunc_cmd"}:
        raise ProxyDenied(403, "unsupported container list query parameter")
    raw_filters = query.get("filters")
    filters: dict = {}
    if raw_filters:
        try:
            filters = json.loads(raw_filters)
        except ValueError as exc:
            raise ProxyDenied(400, "invalid filters JSON") from exc
    if not isinstance(filters, dict) or set(filters) - {"label"}:
        raise ProxyDenied(403, "unsupported container list filter")
    labels = filters.get("label", [])
    if isinstance(labels, str):
        labels = [labels]
    if not isinstance(labels, list) or not all(isinstance(item, str) for item in labels):
        raise ProxyDenied(400, "invalid label filter")
    for label in labels:
        if not (label == "kraken.managed=true" or label.startswith("kraken.session=")):
            raise ProxyDenied(403, "only managed sandbox filters are allowed")
    if "kraken.managed=true" not in labels:
        labels.append("kraken.managed=true")
    clean = {"label": labels}
    rebuilt = {"filters": json.dumps(clean, separators=(",", ":"))}
    bool_values = ("0", "1", "true", "false", "True", "False")
    for key in ("all", "size", "trunc_cmd"):
        if key in query:
            if query[key] not in bool_values:
                raise ProxyDenied(400, f"invalid {key} parameter")
            rebuilt[key] = query[key]
    if "limit" in query:
        if not re.fullmatch(r"-1|[0-9]+", query["limit"]):
            raise ProxyDenied(400, "invalid limit parameter")
        rebuilt["limit"] = query["limit"]
    return urllib.parse.urlencode(rebuilt)


def _is_safe_sandbox(attrs: dict, allowed_images: set[str]) -> bool:
    config = attrs.get("Config") or {}
    labels = config.get("Labels") or {}
    host = attrs.get("HostConfig") or {}
    if labels.get("kraken.managed") != "true":
        return False
    if not isinstance(labels.get("kraken.session"), str) or not _SANDBOX_SESSION.match(
        labels["kraken.session"]
    ):
        return False
    if config.get("Image") not in allowed_images:
        return False
    if host.get("NetworkMode") != "none" or host.get("ReadonlyRootfs") is not True:
        return False
    if host.get("Privileged") not in (None, False):
        return False
    if host.get("CapDrop") != ["ALL"] or host.get("CapAdd"):
        return False
    if host.get("Binds") or host.get("Devices") or host.get("Mounts"):
        return False
    if host.get("DeviceRequests"):
        return False
    if host.get("PidMode") or host.get("IpcMode") not in (None, "", "private"):
        return False
    if host.get("UsernsMode") not in (None, "", "private"):
        return False
    if host.get("UTSMode") not in (None, ""):
        return False
    if host.get("CgroupnsMode") not in (None, "", "private"):
        return False
    if host.get("CgroupParent"):
        return False
    if host.get("PortBindings") or host.get("PublishAllPorts"):
        return False
    if host.get("ExtraHosts") or host.get("Links") or host.get("ExternalLinks"):
        return False
    if host.get("Dns") or host.get("DnsOptions") or host.get("DnsSearch"):
        return False
    if host.get("GroupAdd") or host.get("Sysctls") or host.get("Ulimits"):
        return False
    if host.get("AutoRemove"):
        return False
    if host.get("Runtime") not in (None, "", "runc"):
        return False
    restart = host.get("RestartPolicy")
    if isinstance(restart, dict):
        if restart.get("Name") not in (None, "", "no"):
            return False
    elif restart not in (None, ""):
        return False
    if host.get("SecurityOpt") != SANDBOX_SECURITY_OPT:
        return False
    if host.get("Memory") != SANDBOX_MEMORY_BYTES or isinstance(host.get("Memory"), bool):
        return False
    if host.get("PidsLimit") != SANDBOX_PIDS_LIMIT or isinstance(host.get("PidsLimit"), bool):
        return False
    if host.get("CpuPeriod") != SANDBOX_CPU_PERIOD or isinstance(host.get("CpuPeriod"), bool):
        return False
    if host.get("CpuQuota") != SANDBOX_CPU_QUOTA or isinstance(host.get("CpuQuota"), bool):
        return False
    if host.get("Tmpfs") != SANDBOX_TMPFS:
        return False
    return True


def _container_kind(
    ref: str,
    inspect_fn,
    activation_names: set[str],
    allowed_images: set[str] | None = None,
) -> str:
    if ref in activation_names:
        return "activation"
    if inspect_fn is None:
        raise ProxyDenied(403, "container is not managed by Kraken")
    try:
        attrs = inspect_fn(ref)
    except ProxyDenied:
        raise
    images = SANDBOX_IMAGES if allowed_images is None else allowed_images
    if isinstance(attrs, dict) and _is_safe_sandbox(attrs, images):
        return "sandbox"
    raise ProxyDenied(403, "container is not managed by Kraken")


def decide(
    method: str,
    raw_path: str,
    raw_query: str,
    body: bytes,
    inspect_fn=None,
    *,
    sandbox_images: set[str] | None = None,
    activation_names: set[str] | None = None,
    exec_ids: set[str] | None = None,
) -> dict:
    method = method.upper()
    images = SANDBOX_IMAGES if sandbox_images is None else sandbox_images
    names = ACTIVATION_NAMES if activation_names is None else activation_names
    issued = exec_ids if exec_ids is not None else set()

    if raw_query:
        query = _parse_query(raw_query)
    else:
        query = {}
    version_prefix, path = _normalize_path(raw_path)
    target = raw_path

    if path == "/_ping" and method in ("GET", "HEAD"):
        return {"action": "ping", "target": target, "track_exec": False}
    if path == "/version" and method == "GET":
        return {"action": "version", "target": target, "track_exec": False}

    if path == "/containers/json" and method == "GET":
        new_query = rewrite_containers_query(raw_query)
        target = f"{version_prefix}{path}?{new_query}"
        return {"action": "list_sandboxes", "target": target, "track_exec": False}

    if path == "/containers/create" and method == "POST":
        validate_create_payload(query, body, images)
        return {"action": "create_sandbox", "target": target, "track_exec": False}

    match = re.fullmatch(rf"/containers/({_REF})/json", path)
    if match and method == "GET":
        _container_kind(match.group(1), inspect_fn, names, images)
        return {"action": "inspect_container", "target": target, "track_exec": False}

    match = re.fullmatch(rf"/containers/({_REF})/(start|stop)", path)
    if match and method == "POST":
        if set(query) - ({"t"} if match.group(2) == "stop" else set()):
            raise ProxyDenied(403, "unsupported container action parameter")
        if match.group(2) == "stop" and "t" in query and not query["t"].isdigit():
            raise ProxyDenied(400, "invalid stop timeout")
        _container_kind(match.group(1), inspect_fn, names, images)
        return {"action": match.group(2), "target": target, "track_exec": False}

    match = re.fullmatch(rf"/containers/({_REF})", path)
    if match and method == "DELETE":
        if _container_kind(match.group(1), inspect_fn, names, images) != "sandbox":
            raise ProxyDenied(403, "only sandbox containers can be deleted")
        if set(query) - {"force", "v", "link"}:
            raise ProxyDenied(403, "unsupported container delete parameter")
        return {"action": "delete_sandbox", "target": target, "track_exec": False}

    match = re.fullmatch(rf"/containers/({_REF})/(changes|archive)", path)
    if match and method == "GET":
        if _container_kind(match.group(1), inspect_fn, names, images) != "sandbox":
            raise ProxyDenied(403, "only sandbox containers expose diff/archive")
        if match.group(2) == "changes" and query:
            raise ProxyDenied(403, "unsupported changes query parameter")
        if match.group(2) == "archive":
            if set(query) != {"path"}:
                raise ProxyDenied(403, "archive requires only a path parameter")
            _validate_archive_path(query["path"])
        return {"action": match.group(2), "target": target, "track_exec": False}

    match = re.fullmatch(rf"/containers/({_REF})/exec", path)
    if match and method == "POST":
        if query:
            raise ProxyDenied(403, "unsupported exec query parameter")
        if _container_kind(match.group(1), inspect_fn, names, images) != "sandbox":
            raise ProxyDenied(403, "exec is allowed only in sandbox containers")
        validate_exec_payload(body, match.group(1))
        return {"action": "exec_create", "target": target, "track_exec": True}

    match = re.fullmatch(rf"/exec/({_EXEC_ID})/start", path)
    if match and method == "POST":
        if match.group(1) not in issued:
            raise ProxyDenied(403, "exec instance was not issued by this proxy")
        if query:
            raise ProxyDenied(403, "unsupported exec start query parameter")
        data = _json_body(body, required=False)
        if set(data) - {"Detach", "Tty"}:
            raise ProxyDenied(403, "unsupported exec start field")
        if data.get("Detach") not in (None, False) or data.get("Tty") not in (None, False):
            raise ProxyDenied(403, "only attached non-TTY exec is allowed")
        return {"action": "exec_start", "target": target, "track_exec": False}

    match = re.fullmatch(rf"/exec/({_EXEC_ID})/json", path)
    if match and method == "GET":
        if match.group(1) not in issued:
            raise ProxyDenied(403, "exec instance was not issued by this proxy")
        if query:
            raise ProxyDenied(403, "unsupported exec inspect query parameter")
        return {"action": "exec_inspect", "target": target, "track_exec": False}

    raise ProxyDenied(403, f"endpoint is not allowed: {method} {path}")


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, socket_path: str = DOCKER_SOCKET):
        super().__init__(address, handler)
        self.socket_path = socket_path
        self._lock = threading.Lock()
        self._exec_ids: collections.deque[str] = collections.deque(maxlen=MAX_TRACKED_EXECS)
        self._exec_set: set[str] = set()

    def exec_ids_snapshot(self) -> set[str]:
        with self._lock:
            return set(self._exec_set)

    def register_exec_id(self, exec_id: str) -> None:
        if not re.fullmatch(_EXEC_ID, exec_id):
            return
        with self._lock:
            if len(self._exec_ids) == self._exec_ids.maxlen:
                self._exec_set.discard(self._exec_ids[0])
            self._exec_ids.append(exec_id)
            self._exec_set.add(exec_id)


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "kraken-docker-socket-proxy/1.0"

    def log_message(self, fmt, *args):
        logging.info("%s - %s", self.address_string(), fmt % args)

    def handle_one_request(self) -> None:
        try:
            super().handle_one_request()
        except (ConnectionResetError, BrokenPipeError):
            self.close_connection = True

    def _send_json(self, status: int, message: str) -> None:
        payload = json.dumps({"message": message}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _read_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise ProxyDenied(400, "chunked request bodies are not supported")
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b""
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ProxyDenied(400, "invalid Content-Length") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ProxyDenied(413, "request body too large")
        body = self.rfile.read(length) if length else b""
        if len(body) != length:
            raise ProxyDenied(400, "incomplete request body")
        return body

    def _inspect_upstream(self, ref: str) -> dict:
        conn = UnixHTTPConnection(self.server.socket_path, UPSTREAM_TIMEOUT_S)
        try:
            conn.request("GET", f"/containers/{ref}/json", headers={"Host": "docker"})
            response = conn.getresponse()
            raw = response.read(1_048_576)
        except OSError as exc:
            raise ProxyDenied(503, "Docker daemon is unavailable") from exc
        finally:
            conn.close()
        if response.status != 200:
            raise ProxyDenied(403, "container is not managed by Kraken")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProxyDenied(502, "Docker daemon returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise ProxyDenied(502, "Docker daemon returned invalid inspect data")
        return data

    def _handle(self) -> None:
        try:
            body = self._read_body()
            route = decide(
                self.command,
                self.path,
                urllib.parse.urlsplit(self.path).query,
                body,
                self._inspect_upstream,
                exec_ids=self.server.exec_ids_snapshot(),
            )
        except ProxyDenied as exc:
            self.close_connection = True
            self._send_json(exc.status, exc.message)
            return
        try:
            self._forward(route, body)
        except ProxyDenied as exc:
            self.close_connection = True
            self._send_json(exc.status, exc.message)
        except Exception:
            logging.exception("proxy upstream failure")
            self.close_connection = True
            try:
                self._send_json(502, "Docker proxy upstream error")
            except Exception:
                pass

    def _wants_upgrade(self) -> bool:
        connection = self.headers.get("Connection", "")
        tokens = {token.strip().lower() for token in connection.split(",")}
        return self.headers.get("Upgrade", "").lower() == "tcp" and "upgrade" in tokens

    def _forward_upgraded(self, route: dict, body: bytes) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(UPSTREAM_TIMEOUT_S)
        self.close_connection = True
        try:
            try:
                sock.connect(self.server.socket_path)
            except OSError as exc:
                raise ProxyDenied(503, "Docker daemon is unavailable") from exc
            head_lines = [
                f"POST {route['target']} HTTP/1.1",
                "Host: docker",
                "Connection: Upgrade",
                "Upgrade: tcp",
            ]
            content_type = self.headers.get("Content-Type")
            if content_type:
                head_lines.append(f"Content-Type: {content_type}")
            head_lines.append(f"Content-Length: {len(body)}")
            sock.sendall(("\r\n".join(head_lines) + "\r\n\r\n").encode("iso-8859-1") + body)
            raw = b""
            while b"\r\n\r\n" not in raw:
                if len(raw) > 65536:
                    raise ProxyDenied(502, "Docker daemon returned oversized headers")
                try:
                    chunk = sock.recv(4096)
                except OSError as exc:
                    raise ProxyDenied(503, "Docker daemon is unavailable") from exc
                if not chunk:
                    raise ProxyDenied(502, "Docker daemon closed the upgraded connection")
                raw += chunk
            head, rest = raw.split(b"\r\n\r\n", 1)
            lines = head.decode("iso-8859-1").split("\r\n")
            status_parts = lines[0].split(" ", 2)
            try:
                status = int(status_parts[1])
            except (IndexError, ValueError) as exc:
                raise ProxyDenied(502, "Docker daemon returned an invalid status line") from exc
            if status != 101:
                upstream_headers = []
                for line in lines[1:]:
                    if ":" in line:
                        name, value = line.split(":", 1)
                        upstream_headers.append((name.strip(), value.strip()))
                while True:
                    try:
                        chunk = sock.recv(65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    rest += chunk
                self.close_connection = True
                self.send_response(status, status_parts[2] if len(status_parts) > 2 else "")
                for name, value in upstream_headers:
                    if name.lower() not in _HOP_BY_HOP and name.lower() != "content-length":
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(rest)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(rest)
                return
            self.connection.sendall(
                b"HTTP/1.1 101 UPGRADED\r\n"
                b"Content-Type: application/vnd.docker.raw-stream\r\n"
                b"Connection: Upgrade\r\nUpgrade: tcp\r\n\r\n"
            )
            if rest:
                self.connection.sendall(rest)
            # AttachStdin is forbidden above, so the client sends no further
            # bytes after the upgrade request; relay daemon output until EOF.
            try:
                while True:
                    data = sock.recv(65536)
                    if not data:
                        break
                    self.connection.sendall(data)
            except OSError:
                pass
        finally:
            sock.close()

    def _forward(self, route: dict, body: bytes) -> None:
        if route.get("action") == "exec_start" and self._wants_upgrade():
            self._forward_upgraded(route, body)
            return
        conn = UnixHTTPConnection(self.server.socket_path, UPSTREAM_TIMEOUT_S)
        try:
            headers = {"Host": "docker"}
            for name in ("Content-Type", "Accept"):
                value = self.headers.get(name)
                if value:
                    headers[name] = value
            if body:
                headers["Content-Length"] = str(len(body))
            try:
                conn.request(self.command, route["target"], body=body or None, headers=headers)
                response = conn.getresponse()
            except OSError as exc:
                raise ProxyDenied(503, "Docker daemon is unavailable") from exc

            if route.get("track_exec"):
                raw = response.read(65536)
                if response.status == 201:
                    try:
                        parsed = json.loads(raw.decode("utf-8"))
                        if isinstance(parsed, dict) and isinstance(parsed.get("Id"), str):
                            self.server.register_exec_id(parsed["Id"])
                    except (UnicodeDecodeError, ValueError):
                        pass
                self._send_buffered(response, raw)
                return
            self._send_streaming(response)
        finally:
            conn.close()

    def _copy_response_headers(self, response, *, content_length=None, chunked=False):
        self.send_response(response.status, response.reason)
        skip = {"content-length", "transfer-encoding"} | _HOP_BY_HOP
        for name, value in response.getheaders():
            if name.lower() in skip:
                continue
            self.send_header(name, value)
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        elif content_length is not None:
            self.send_header("Content-Length", str(content_length))
        self.send_header("Connection", "keep-alive")

    def _send_buffered(self, response, raw: bytes) -> None:
        self._copy_response_headers(response, content_length=len(raw))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _send_streaming(self, response) -> None:
        no_body = self.command == "HEAD" or response.status in (204, 304)
        if response.length is not None:
            self._copy_response_headers(response, content_length=response.length)
            self.end_headers()
            remaining = 0 if no_body else response.length
            while remaining > 0:
                chunk = response.read(min(65536, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)
            return
        if no_body:
            self._copy_response_headers(response, content_length=0)
            self.end_headers()
            return
        self._copy_response_headers(response, chunked=True)
        self.end_headers()
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii"))
            self.wfile.write(chunk)
            self.wfile.write(b"\r\n")
        self.wfile.write(b"0\r\n\r\n")

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle
    do_DELETE = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_OPTIONS = _handle


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    server = ProxyServer((LISTEN_HOST, LISTEN_PORT), ProxyHandler, DOCKER_SOCKET)
    logging.info("listening on %s:%s", LISTEN_HOST, LISTEN_PORT)
    server.serve_forever()


if __name__ == "__main__":
    main()
