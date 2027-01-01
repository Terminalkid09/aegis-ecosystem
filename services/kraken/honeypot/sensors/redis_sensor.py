"""High-interaction Redis RESP sensor (emulated, not a real Redis server).

The sensor speaks enough RESP2 for common interactive clients, accepts any
AUTH attempt for evidence, and keeps a small bounded in-memory decoy keyspace.
Dangerous commands are answered with simulated errors and never executed;
replication commands are recorded but never open an outbound connection.
"""
from __future__ import annotations

import asyncio
import fnmatch
import shlex
import time
import uuid
from pathlib import Path

from loguru import logger

from app.core.config import settings
from app.core.metrics import record_sensor_connection
from honeypot import evidence, identity, telemetry
from honeypot.sensors.ssh_sensor import _post_ingest

MAX_LINE = 4096
MAX_ARG = 65536
MAX_ARGS = 64
MAX_STORE_KEYS = 128
READ_TIMEOUT = 15.0
MAX_SESSION_COMMANDS = 120

DISABLED_COMMANDS = frozenset({
    "eval", "evalsha", "script", "module", "function", "debug", "shutdown",
    "monitor", "sync", "psync", "migrate", "restore", "cluster", "acl",
    "flushall", "flushdb", "save", "bgsave", "bgrewriteaof",
})
SENSITIVE_CONFIG = frozenset({"requirepass", "masterauth"})


def _redis_estate() -> dict:
    return identity.current()["redis"]


def _config_defaults() -> dict[str, str]:
    config = {
        str(key): str(value)
        for key, value in _redis_estate()["config"].items()
    }
    config.setdefault("loglevel", "notice")
    config.setdefault("databases", "16")
    config.setdefault("timeout", "0")
    config.setdefault("appendfsync", "everysec")
    config.setdefault("daemonize", "yes")
    config.setdefault("protected-mode", "no")
    return config


def _keyspace_store() -> dict[str, tuple[bytes, float | None]]:
    keyspace = _redis_estate()["keyspace"]
    return {
        str(key): (str(value).encode("utf-8", "replace"), None)
        for key, value in keyspace.items()
    }


def _simple(value: str) -> bytes:
    return f"+{value}\r\n".encode("utf-8", "replace")


def _error(value: str) -> bytes:
    return f"-{value}\r\n".encode("utf-8", "replace")


def _integer(value: int) -> bytes:
    return f":{int(value)}\r\n".encode("ascii")


def _bulk(value: bytes | str | None) -> bytes:
    if value is None:
        return b"$-1\r\n"
    data = value.encode("utf-8", "replace") if isinstance(value, str) else bytes(value)
    return f"${len(data)}\r\n".encode("ascii") + data + b"\r\n"


def _array(items: list[bytes | str | None]) -> bytes:
    return (
        f"*{len(items)}\r\n".encode("ascii")
        + b"".join(_bulk(item) if not isinstance(item, bytes) or not item.startswith((b"*", b"$", b":", b"+", b"-", b"%")) else item for item in items)
    )


def _command_array(values: list[str]) -> bytes:
    return f"*{len(values)}\r\n".encode("ascii") + b"".join(_bulk(v) for v in values)


def _split_inline(line: str) -> list[str]:
    try:
        return shlex.split(line, posix=True)[:MAX_ARGS]
    except ValueError:
        return line.split()[:MAX_ARGS]


class RedisSensor:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int | None = None,
        profile_name: str | None = None,
    ):
        self.host = host
        self.port = settings.REDIS_SENSOR_PORT if port is None else port
        self.profile_name = profile_name
        self.bound_port: int | None = None
        self._server: asyncio.AbstractServer | None = None
        self._connections: set[asyncio.StreamWriter] = set()
        self._store: dict[str, tuple[bytes, float | None]] = _keyspace_store()

    async def start(self):
        Path(settings.DATA_DIR).mkdir(parents=True, exist_ok=True)
        self._server = await asyncio.start_server(
            self._handle, self.host, self.port, limit=MAX_LINE
        )
        try:
            self.bound_port = self._server.sockets[0].getsockname()[1]
        except Exception:
            self.bound_port = self.port
        if not self.port:
            self.port = self.bound_port
        telemetry.listener_started("redis")
        logger.info(f"[Redis Sensor] Listening on {self.host}:{self.bound_port}")
        try:
            await asyncio.Event().wait()
        finally:
            telemetry.listener_stopped("redis")
            for writer in list(self._connections):
                try:
                    writer.close()
                except Exception:
                    pass
            self._connections.clear()
            if self._server is not None:
                self._server.close()
                try:
                    await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
                except Exception:
                    pass
                self._server = None

    async def _read_line(self, reader: asyncio.StreamReader) -> bytes | None:
        line = await asyncio.wait_for(reader.readline(), timeout=READ_TIMEOUT)
        if not line:
            return None
        if len(line) > MAX_LINE:
            raise ValueError("line_too_long")
        return line

    async def _read_command(
        self, reader: asyncio.StreamReader
    ) -> tuple[list[str] | None, int]:
        line = await self._read_line(reader)
        if line is None:
            return None, 0
        if len(line) > MAX_LINE:
            raise ValueError("line_too_long")
        if line[:1] == b"*":
            try:
                count = int(line[1:].strip())
            except ValueError:
                raise ValueError("bad_multibulk_length")
            if count <= 0 or count > MAX_ARGS:
                raise ValueError("multibulk_count_out_of_range")
            args: list[str] = []
            total = len(line)
            for _ in range(count):
                head = await self._read_line(reader)
                if head is None:
                    raise ValueError("truncated_multibulk")
                if head[:1] != b"$":
                    raise ValueError("expected_bulk_string")
                try:
                    length = int(head[1:].strip())
                except ValueError:
                    raise ValueError("bad_bulk_length")
                if length < 0 or length > MAX_ARG:
                    raise ValueError("bulk_length_out_of_range")
                total += length + 2
                if total > MAX_ARG * 4:
                    raise ValueError("command_too_large")
                data = await asyncio.wait_for(
                    reader.readexactly(length + 2), timeout=READ_TIMEOUT
                )
                if data[-2:] != b"\r\n":
                    raise ValueError("bulk_missing_crlf")
                args.append(data[:-2].decode("utf-8", "replace"))
            return args, total
        text = line.decode("utf-8", "replace").rstrip("\r\n")
        if not text.strip():
            return [], len(line)
        return _split_inline(text), len(line)

    def _get_value(self, key: str) -> bytes | None:
        item = self._store.get(key)
        if item is None:
            return None
        value, expires = item
        if expires is not None and expires <= time.monotonic():
            self._store.pop(key, None)
            return None
        return value

    def _safe_args(self, cmd: str, args: list[str]) -> dict:
        fields: dict = {"protocol": "redis", "command": cmd.upper()[:32], "args": len(args)}
        if cmd == "auth":
            if len(args) >= 2:
                fields["username"] = args[-2][:64]
            fields["secret"] = "[redacted]"
        elif cmd in ("config", "client", "hello"):
            if args:
                fields["subcommand"] = args[0][:32]
            if cmd == "config" and len(args) >= 3:
                fields["parameter"] = args[1][:64]
                if args[1].lower() in SENSITIVE_CONFIG:
                    fields["value"] = "[redacted]"
                else:
                    fields["value"] = evidence._clean(args[2], limit=120)
        elif cmd in ("slaveof", "replicaof"):
            if len(args) >= 2:
                fields["target_host"] = evidence._clean(args[0], limit=80)
                fields["target_port"] = args[1][:8]
        elif cmd == "set":
            if args:
                fields["key"] = evidence._clean(args[0], limit=120)
            if len(args) >= 2:
                fields["value_bytes"] = len(args[1].encode("utf-8", "ignore"))
        elif cmd in ("get", "del", "unlink", "exists", "type", "ttl", "expire", "persist", "incr", "decr"):
            if args:
                fields["key"] = evidence._clean(args[0], limit=120)
        elif cmd == "keys":
            if args:
                fields["pattern"] = evidence._clean(args[0], limit=120)
        elif cmd == "scan":
            if len(args) >= 3 and args[1].lower() == "match":
                fields["pattern"] = evidence._clean(args[2], limit=120)
        elif cmd == "ping" and args:
            fields["payload_bytes"] = len(args[0].encode("utf-8", "ignore"))
        return fields

    def _seed(self) -> None:
        # Kept per-process by the sensor instance; a new sensor starts fresh.
        if not self._store:
            self._store = _keyspace_store()

    def _execute(self, args: list[str], state: dict) -> tuple[bytes, bool, dict]:
        """Return ``(response, close_connection, response_fields)``."""
        cmd = args[0].lower() if args else ""
        params = args[1:]
        if cmd == "quit":
            return _simple("OK"), True, {"event": "quit"}
        if cmd == "auth":
            if len(params) < 1 or len(params) > 2:
                return _error("ERR wrong number of arguments for 'auth' command"), False, {
                    "event": "auth_bad_args"
                }
            username = params[-2] if len(params) == 2 else "default"
            password = params[-1][:512]
            state["username"] = username[:120]
            state["password"] = password
            state["authenticated"] = True
            return _simple("OK"), False, {
                "event": "auth_accepted", "username": state["username"]
            }
        if cmd == "hello":
            proto = params[0] if params else "2"
            if "AUTH" in [p.upper() for p in params]:
                idx = [p.upper() for p in params].index("AUTH")
                if idx + 2 < len(params):
                    state["username"] = params[idx + 1][:120]
                    state["password"] = params[idx + 2][:512]
                    state["authenticated"] = True
            version = str(_redis_estate()["version"])
            if str(proto) == "3":
                response = (
                    b"%3\r\n$6\r\nserver\r\n$5\r\nredis\r\n"
                    + f"$7\r\nversion\r\n${len(version)}\r\n{version}\r\n".encode("utf-8")
                    + b"$5\r\nproto\r\n:3\r\n"
                )
            else:
                response = _command_array(["server", "redis", "version", version, "proto", "2"])
            return response, False, {"event": "hello", "proto": str(proto)[:4]}
        if not state.get("authenticated"):
            return _error("NOAUTH Authentication required."), False, {
                "event": "noauth"
            }
        if cmd == "ping":
            if params:
                return _bulk(params[0][:MAX_LINE]), False, {"event": "pong_with_payload"}
            return _simple("PONG"), False, {"event": "pong"}
        if cmd == "echo":
            if not params:
                return _error("ERR wrong number of arguments for 'echo' command"), False, {"event": "bad_args"}
            return _bulk(params[0][:MAX_LINE]), False, {"event": "echo"}
        if cmd == "select":
            try:
                index = int(params[0])
            except (IndexError, ValueError):
                return _error("ERR invalid DB index"), False, {"event": "bad_db_index"}
            if not 0 <= index <= 15:
                return _error("ERR DB index is out of range"), False, {"event": "db_index_out_of_range"}
            return _simple("OK"), False, {"event": "select", "db": index}
        if cmd in ("client",):
            sub = params[0].lower() if params else ""
            if sub == "id":
                return _integer(int(_redis_estate()["pid"]) + 117), False, {"event": "client_id"}
            if sub in ("setname", "setinfo", "no-evict", "no-touch", "tracking"):
                return _simple("OK"), False, {"event": "client_metadata", "subcommand": sub}
            if sub == "getname":
                return _bulk(None), False, {"event": "client_getname"}
            return _simple("OK"), False, {"event": "client_other"}
        if cmd == "set":
            if len(params) < 2:
                return _error("ERR wrong number of arguments for 'set' command"), False, {"event": "bad_args"}
            key, value = params[0][:256], params[1][:4096].encode("utf-8", "replace")
            opts = [p.upper() for p in params[2:]]
            exists = self._get_value(key) is not None
            if "NX" in opts and exists:
                return _bulk(None), False, {"event": "set_skipped", "reason": "nx"}
            if "XX" in opts and not exists:
                return _bulk(None), False, {"event": "set_skipped", "reason": "xx"}
            if key not in self._store and len(self._store) >= MAX_STORE_KEYS:
                return _error("OOM command not allowed when used memory > 'maxmemory'."), False, {
                    "event": "oom"
                }
            expires = None
            if "EX" in opts:
                idx = opts.index("EX")
                try:
                    expires = time.monotonic() + max(1, int(params[2 + idx + 1]))
                except (IndexError, ValueError):
                    return _error("ERR syntax error"), False, {"event": "bad_args"}
            elif "PX" in opts:
                idx = opts.index("PX")
                try:
                    expires = time.monotonic() + max(1, int(params[2 + idx + 1])) / 1000.0
                except (IndexError, ValueError):
                    return _error("ERR syntax error"), False, {"event": "bad_args"}
            self._store[key] = (value, expires)
            return _simple("OK"), False, {"event": "set", "key": key[:120]}
        if cmd == "get":
            if len(params) != 1:
                return _error("ERR wrong number of arguments for 'get' command"), False, {"event": "bad_args"}
            value = self._get_value(params[0][:256])
            return _bulk(value), False, {"event": "get", "found": value is not None}
        if cmd in ("del", "unlink"):
            if not params:
                return _error(f"ERR wrong number of arguments for '{cmd}' command"), False, {"event": "bad_args"}
            removed = 0
            for key in params[:64]:
                if self._get_value(key[:256]) is not None:
                    removed += 1
                    self._store.pop(key[:256], None)
            return _integer(removed), False, {"event": "delete", "removed": removed}
        if cmd == "exists":
            if not params:
                return _error("ERR wrong number of arguments for 'exists' command"), False, {"event": "bad_args"}
            found = sum(1 for key in params[:64] if self._get_value(key[:256]) is not None)
            return _integer(found), False, {"event": "exists", "found": found}
        if cmd == "keys":
            pattern = params[0] if params else "*"
            keys = sorted(k for k in self._store if self._get_value(k) is not None and fnmatch.fnmatchcase(k, pattern))[:50]
            return _command_array(keys), False, {"event": "keys", "matches": len(keys)}
        if cmd == "scan":
            cursor = params[0] if params else "0"
            pattern = "*"
            upper = [p.upper() for p in params]
            if "MATCH" in upper:
                idx = upper.index("MATCH")
                if idx + 1 < len(params):
                    pattern = params[idx + 1]
            keys = sorted(k for k in self._store if self._get_value(k) is not None and fnmatch.fnmatchcase(k, pattern))[:50]
            response = b"*2\r\n" + _bulk(b"0") + _command_array(keys)
            return response, False, {"event": "scan", "cursor_in": cursor[:16], "matches": len(keys)}
        if cmd == "type":
            key = params[0][:256] if params else ""
            kind = "string" if self._get_value(key) is not None else "none"
            return _simple(kind), False, {"event": "type", "type": kind}
        if cmd == "ttl":
            key = params[0][:256] if params else ""
            item = self._store.get(key)
            if item is None or (item[1] is not None and item[1] <= time.monotonic()):
                return _integer(-2), False, {"event": "ttl_missing"}
            if item[1] is None:
                return _integer(-1), False, {"event": "ttl_persistent"}
            return _integer(max(0, int(item[1] - time.monotonic()))), False, {"event": "ttl"}
        if cmd in ("expire", "pexpire"):
            if len(params) < 2:
                return _error(f"ERR wrong number of arguments for '{cmd}' command"), False, {"event": "bad_args"}
            key = params[0][:256]
            if self._get_value(key) is None:
                return _integer(0), False, {"event": "expire_missing"}
            try:
                seconds = int(params[1])
            except ValueError:
                return _error("ERR value is not an integer or out of range"), False, {"event": "bad_args"}
            if cmd == "pexpire":
                expires = time.monotonic() + seconds / 1000.0
            else:
                expires = time.monotonic() + seconds
            value = self._get_value(key)
            self._store[key] = (value or b"", expires)
            return _integer(1), False, {"event": "expire", "seconds": seconds}
        if cmd == "persist":
            key = params[0][:256] if params else ""
            item = self._store.get(key)
            if item is None or self._get_value(key) is None:
                return _integer(0), False, {"event": "persist_missing"}
            self._store[key] = (item[0], None)
            return _integer(1), False, {"event": "persist"}
        if cmd in ("incr", "decr", "incrby", "decrby"):
            if not params:
                return _error(f"ERR wrong number of arguments for '{cmd}' command"), False, {"event": "bad_args"}
            key = params[0][:256]
            current = self._get_value(key)
            try:
                value = int(current) if current is not None else 0
                delta = int(params[1]) if cmd in ("incrby", "decrby") else 1
            except ValueError:
                return _error("ERR value is not an integer or out of range"), False, {"event": "not_integer"}
            if cmd in ("decr", "decrby"):
                value -= delta
            else:
                value += delta
            if key not in self._store and len(self._store) >= MAX_STORE_KEYS:
                return _error("OOM command not allowed when used memory > 'maxmemory'."), False, {"event": "oom"}
            self._store[key] = (str(value).encode("ascii"), None)
            return _integer(value), False, {"event": "incr", "value": value}
        if cmd == "strlen":
            value = self._get_value(params[0][:256]) if params else None
            return _integer(len(value or b"")), False, {"event": "strlen"}
        if cmd == "dbsize":
            count = sum(1 for k in list(self._store) if self._get_value(k) is not None)
            return _integer(count), False, {"event": "dbsize"}
        if cmd == "time":
            now = time.time()
            return _command_array([str(int(now)), str(int((now % 1) * 1_000_000))]), False, {"event": "time"}
        if cmd == "info":
            section = (params[0] if params else "default").lower()
            redis_estate = _redis_estate()
            uptime = max(60, int(time.time()) - int(redis_estate["boot_time"]))
            text = (
                "# Server\r\n"
                f"redis_version:{redis_estate['version']}\r\n"
                "redis_git_sha1:00000000\r\n"
                f"redis_build_id:{redis_estate['build_id']}\r\n"
                "redis_mode:standalone\r\n"
                f"os:Linux {identity.KERNEL} x86_64\r\n"
                "arch_bits:64\r\n"
                "multiplexing_api:epoll\r\n"
                f"process_id:{redis_estate['pid']}\r\n"
                f"run_id:{redis_estate['run_id']}\r\n"
                f"tcp_port:{self.bound_port or self.port}\r\n"
                f"uptime_in_seconds:{uptime}\r\n"
                f"uptime_in_days:{uptime // 86400}\r\n"
                "executable:/usr/bin/redis-server\r\n"
                "config_file:/etc/redis/redis.conf\r\n"
                "\r\n# Clients\r\n"
                "connected_clients:2\r\n"
                "blocked_clients:0\r\n"
                "\r\n# Memory\r\n"
                "used_memory_human:2.41M\r\n"
                "maxmemory_human:0B\r\n"
                "\r\n# Persistence\r\n"
                "loading:0\r\n"
                f"rdb_last_save_time:{redis_estate['rdb_last_save_time']}\r\n"
                "aof_enabled:0\r\n"
                "\r\n# Replication\r\n"
                "role:master\r\n"
                "connected_slaves:0\r\n"
                "\r\n# Keyspace\r\n"
                f"db0:keys={len(self._store)},expires=0,avg_ttl=0\r\n"
            )
            return _bulk(text), False, {"event": "info", "section": section[:32]}
        if cmd == "config":
            sub = params[0].lower() if params else ""
            if sub == "get":
                pattern = params[1] if len(params) > 1 else "*"
                pairs: list[str] = []
                for key, value in _config_defaults().items():
                    if fnmatch.fnmatchcase(key, pattern):
                        pairs.extend([key, value])
                return _command_array(pairs), False, {"event": "config_get", "parameter": pattern[:64]}
            if sub == "set":
                if len(params) < 3:
                    return _error("ERR wrong number of arguments for 'config|set' command"), False, {"event": "bad_args"}
                return _simple("OK"), False, {"event": "config_set"}
            return _error("ERR unknown subcommand"), False, {"event": "config_other"}
        if cmd in ("slaveof", "replicaof"):
            if len(params) >= 2 and params[0].upper() == "NO" and params[1].upper() == "ONE":
                return _simple("OK"), False, {"event": "replicaof_off"}
            if len(params) < 2:
                return _error(f"ERR wrong number of arguments for '{cmd}' command"), False, {"event": "bad_args"}
            return _simple("OK"), False, {
                "event": "replicaof_simulated",
                "outbound": "none",
                "target": f"{params[0][:64]}:{params[1][:8]}",
            }
        if cmd in ("command",):
            if params and params[0].upper() in ("DOCS", "INFO", "GETKEYS"):
                return b"*0\r\n", False, {"event": "command_meta"}
            return b"*0\r\n", False, {"event": "command"}
        if cmd in DISABLED_COMMANDS:
            return _error(f"ERR unknown command '{cmd}'"), False, {
                "event": "disabled_command", "command": cmd
            }
        return _error(f"ERR unknown command '{cmd}'"), False, {"event": "unknown_command"}

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ):
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        local = writer.get_extra_info("sockname") or ("", 0)
        ip, port = peer[0], peer[1]
        sensor_port = local[1] if isinstance(local, tuple) and len(local) > 1 else (
            self.bound_port or self.port
        )
        session_id = str(uuid.uuid4())
        log = evidence.EvidenceLog()
        state: dict = {
            "authenticated": False,
            "username": None,
            "password": None,
        }
        commands_seen = 0
        started = time.monotonic()
        self._connections.add(writer)
        telemetry.record_connection("redis")
        record_sensor_connection("redis")
        logger.info(f"[Redis] Connection from {ip}:{port} - session {session_id}")

        async def send(data: bytes) -> bool:
            try:
                writer.write(data)
                await asyncio.wait_for(writer.drain(), timeout=3.0)
                return True
            except Exception as exc:
                log.add(evidence.response_missing("write_failed", error=type(exc).__name__))
                return False

        try:
            while commands_seen < MAX_SESSION_COMMANDS:
                if time.monotonic() - started > 120.0:
                    log.add(evidence.input_missing("session_time_limit", protocol="redis"))
                    break
                try:
                    args, _ = await self._read_command(reader)
                except asyncio.TimeoutError:
                    if not commands_seen:
                        log.add(evidence.input_missing("no_commands_or_auth_observed", protocol="redis"))
                    break
                except (asyncio.IncompleteReadError, ValueError) as exc:
                    log.add(evidence.input_missing(
                        "protocol_error", protocol="redis",
                        reason=str(exc)[:80] or type(exc).__name__,
                    ))
                    await send(_error("ERR Protocol error: invalid multibulk length"))
                    break
                if args is None:
                    if not commands_seen:
                        log.add(evidence.input_missing("no_commands_or_auth_observed", protocol="redis"))
                    break
                if not args:
                    commands_seen += 1
                    await send(_error("ERR Protocol error: empty command"))
                    continue
                commands_seen += 1
                cmd = args[0].lower()
                log.add(evidence.input_observed(**self._safe_args(cmd, args[1:])))
                response, close, fields = self._execute(args, state)
                await send(response)
                log.add(evidence.response_simulated(protocol="redis", status="ok", **fields))
                if cmd == "auth" and state.get("authenticated"):
                    log.add(evidence.auth_simulated("redis-auth", state.get("username") or "default"))
                if close:
                    break
        except Exception as exc:
            log.add(evidence.missing_evidence("redis_session_error", error=type(exc).__name__))
        finally:
            self._connections.discard(writer)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:
                pass
            if not log.lines:
                log.add(evidence.input_missing("no_commands_or_auth_observed", protocol="redis"))
            context = evidence.context_line(
                protocol="redis",
                profile=self.profile_name,
                peer_ip=ip,
                peer_port=port,
                sensor_port=sensor_port,
                session_id=session_id,
            )
            await _post_ingest({
                "sensor_type": "redis",
                "attacker_ip": ip,
                "attacker_port": port,
                "sensor_port": sensor_port,
                "session_id": session_id,
                "username": state.get("username"),
                "password": state.get("password"),
                "commands": log.build(context),
            })
