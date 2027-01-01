"""High-interaction MySQL wire-protocol sensor (emulated, not a real server).

The sensor completes the MySQL 4.1 handshake, accepts any login attempt for
evidence, and answers a small set of reconnaissance queries with explicitly
labelled simulated result sets. It never executes SQL and never connects to a
real database.
"""
from __future__ import annotations

import asyncio
import os
import struct
import time
import uuid
from pathlib import Path

from loguru import logger

from app.core.config import settings
from app.core.metrics import record_sensor_connection
from honeypot import evidence, identity, telemetry
from honeypot.sensors.ssh_sensor import _post_ingest

MAX_PACKET = 262144
READ_TIMEOUT = 15.0
MAX_SESSION_COMMANDS = 120

CLIENT_LONG_PASSWORD = 0x00000001
CLIENT_FOUND_ROWS = 0x00000002
CLIENT_LONG_FLAG = 0x00000004
CLIENT_CONNECT_WITH_DB = 0x00000008
CLIENT_NO_SCHEMA = 0x00000010
CLIENT_PROTOCOL_41 = 0x00000200
CLIENT_TRANSACTIONS = 0x00002000
CLIENT_SECURE_CONNECTION = 0x00008000
CLIENT_MULTI_STATEMENTS = 0x00010000
CLIENT_MULTI_RESULTS = 0x00020000
CLIENT_PS_MULTI_RESULTS = 0x00040000
CLIENT_PLUGIN_AUTH = 0x00080000
CLIENT_CONNECT_ATTRS = 0x00100000
CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA = 0x00200000

SERVER_CAPABILITIES = (
    CLIENT_LONG_PASSWORD
    | CLIENT_FOUND_ROWS
    | CLIENT_LONG_FLAG
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_NO_SCHEMA
    | CLIENT_PROTOCOL_41
    | CLIENT_TRANSACTIONS
    | CLIENT_SECURE_CONNECTION
    | CLIENT_MULTI_STATEMENTS
    | CLIENT_MULTI_RESULTS
    | CLIENT_PS_MULTI_RESULTS
    | CLIENT_PLUGIN_AUTH
    | CLIENT_CONNECT_ATTRS
    | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
)

def _mysql_estate() -> dict:
    return identity.current()["mysql"]


def _tables_by_db(estate: dict) -> dict[str, tuple[str, ...]]:
    tables = {
        str(db): tuple(str(name) for name in names)
        for db, names in estate["system_tables"].items()
    }
    tables[str(estate["placeholder_db"])] = tuple(
        str(name) for name in estate["app_tables"]
    )
    return tables


def _column_type(column: str) -> str:
    lowered = column.lower()
    if lowered == "id" or lowered.endswith("_id"):
        return "int"
    if lowered.endswith("_at") or lowered.endswith("_time"):
        return "datetime"
    if lowered in {"amount", "total", "base_salary"}:
        return "decimal(12,2)"
    return "varchar(255)"


def _describe_table(table_data: dict, table: str) -> tuple[list[str], list[tuple]] | None:
    data = table_data.get(table)
    if not data:
        return None
    rows = []
    for column in data["columns"]:
        lowered = str(column).lower()
        key = "PRI" if lowered == "id" else ""
        extra = "auto_increment" if lowered == "id" else ""
        rows.append((str(column), _column_type(str(column)), "NO" if key else "YES", key, None, extra))
    return ["Field", "Type", "Null", "Key", "Default", "Extra"], rows


def _lenenc_int(value: int) -> bytes:
    if value < 0xFB:
        return bytes([value])
    if value < 0x10000:
        return b"\xfc" + value.to_bytes(2, "little")
    if value < 0x1000000:
        return b"\xfd" + value.to_bytes(3, "little")
    return b"\xfe" + value.to_bytes(8, "little")


def _lenenc_str(value: bytes) -> bytes:
    return _lenenc_int(len(value)) + value


def _read_lenenc_int(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("truncated lenenc")
    first = data[offset]
    offset += 1
    if first < 0xFB:
        return first, offset
    if first == 0xFC and offset + 2 <= len(data):
        return int.from_bytes(data[offset:offset + 2], "little"), offset + 2
    if first == 0xFD and offset + 3 <= len(data):
        return int.from_bytes(data[offset:offset + 3], "little"), offset + 3
    if first == 0xFE and offset + 8 <= len(data):
        return int.from_bytes(data[offset:offset + 8], "little"), offset + 8
    raise ValueError("unsupported lenenc")


def _packet(seq: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "little") + bytes([seq & 0xFF]) + payload


def _ok_packet(seq: int) -> bytes:
    return _packet(seq, b"\x00\x00\x00\x02\x00\x00\x00")


def _err_packet(seq: int, code: int, state: str, message: str) -> bytes:
    return _packet(
        seq,
        b"\xff"
        + int(code).to_bytes(2, "little")
        + b"#"
        + state.encode("ascii")[:5]
        + message.encode("utf-8", "replace")[:512],
    )


def _column_definition(seq: int, name: str, charset: int = 45) -> bytes:
    payload = b"".join([
        _lenenc_str(b"def"),
        _lenenc_str(b""),
        _lenenc_str(b""),
        _lenenc_str(b""),
        _lenenc_str(name.encode("utf-8", "replace")[:64]),
        _lenenc_str(b""),
        b"\x0c",
        struct.pack("<H", charset),
        struct.pack("<I", 1024),
        b"\xfd",  # MYSQL_TYPE_VAR_STRING
        b"\x00\x00",
        b"\x00",
        b"\x00\x00",
    ])
    return _packet(seq, payload)


def _result_set_packets(columns: list[str], rows: list[tuple]) -> bytes:
    seq = 1
    out = [_packet(seq, _lenenc_int(len(columns)))]
    seq = (seq + 1) & 0xFF
    for name in columns:
        out.append(_column_definition(seq, name))
        seq = (seq + 1) & 0xFF
    out.append(_packet(seq, b"\xfe\x00\x00\x02\x00"))
    seq = (seq + 1) & 0xFF
    for row in rows:
        parts = []
        for value in row:
            if value is None:
                parts.append(b"\xfb")
            else:
                parts.append(_lenenc_str(str(value).encode("utf-8", "replace")))
        out.append(_packet(seq, b"".join(parts)))
        seq = (seq + 1) & 0xFF
    out.append(_packet(seq, b"\xfe\x00\x00\x02\x00"))
    return b"".join(out)


def _safe_query(query: str, limit: int = 300) -> str:
    """Mask literal passwords in captured SQL before it enters evidence."""
    import re

    text = query[:4096]
    text = re.sub(
        r"(?i)(identified\s+by\s+)(['\"])(.*?)(['\"])",
        r"\1\2***\4",
        text,
    )
    text = re.sub(
        r"(?i)(password\s*(?:=|\()\s*)(['\"])(.*?)(['\"]|\))",
        lambda m: f"{m.group(1)}{m.group(2)}***{m.group(4)}",
        text,
    )
    return evidence._clean(text, limit=limit)


class MySQLSensor:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int | None = None,
        profile_name: str | None = None,
    ):
        self.host = host
        self.port = settings.MYSQL_SENSOR_PORT if port is None else port
        self.profile_name = profile_name
        self.bound_port: int | None = None
        self._server: asyncio.AbstractServer | None = None
        self._connections: set[asyncio.StreamWriter] = set()

    async def start(self):
        Path(settings.DATA_DIR).mkdir(parents=True, exist_ok=True)
        self._server = await asyncio.start_server(
            self._handle, self.host, self.port, limit=MAX_PACKET
        )
        try:
            self.bound_port = self._server.sockets[0].getsockname()[1]
        except Exception:
            self.bound_port = self.port
        if not self.port:
            self.port = self.bound_port
        telemetry.listener_started("mysql")
        logger.info(f"[MySQL Sensor] Listening on {self.host}:{self.bound_port}")
        try:
            await asyncio.Event().wait()
        finally:
            telemetry.listener_stopped("mysql")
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

    async def _read_packet(
        self, reader: asyncio.StreamReader
    ) -> tuple[int, bytes]:
        header = await asyncio.wait_for(reader.readexactly(4), timeout=READ_TIMEOUT)
        length = int.from_bytes(header[:3], "little")
        seq = header[3]
        if length > MAX_PACKET:
            raise ValueError("packet_too_large")
        payload = await asyncio.wait_for(reader.readexactly(length), timeout=READ_TIMEOUT)
        return seq, payload

    def _handshake_payload(self) -> bytes:
        salt = os.urandom(20)
        estate = _mysql_estate()
        version = str(estate["version"]).encode("ascii") + b"\x00"
        connection_id = int(estate["connection_base"]) + uuid.uuid4().int % 900
        caps = SERVER_CAPABILITIES
        return (
            b"\x0a"
            + version
            + struct.pack("<I", connection_id)
            + salt[:8]
            + b"\x00"
            + struct.pack("<H", caps & 0xFFFF)
            + b"\x2d"
            + b"\x02\x00"
            + struct.pack("<H", (caps >> 16) & 0xFFFF)
            + b"\x15"
            + b"\x00" * 10
            + salt[8:]
            + b"\x00"
            + b"mysql_native_password\x00"
        )

    @staticmethod
    def _parse_handshake_response(payload: bytes) -> dict:
        if len(payload) < 32:
            return {"error": "truncated_handshake_response"}
        caps = int.from_bytes(payload[0:4], "little")
        offset = 32
        end = payload.find(b"\x00", offset)
        if end < 0:
            return {"error": "missing_username_terminator"}
        username = payload[offset:end].decode("utf-8", "replace")[:120]
        offset = end + 1
        auth_len = 0
        try:
            if caps & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA:
                auth_len, offset = _read_lenenc_int(payload, offset)
                offset += auth_len
            elif caps & CLIENT_SECURE_CONNECTION:
                if offset >= len(payload):
                    raise ValueError("truncated_auth_len")
                auth_len = payload[offset]
                offset += 1 + auth_len
            else:
                nul = payload.find(b"\x00", offset)
                if nul < 0:
                    raise ValueError("truncated_auth")
                auth_len = nul - offset
                offset = nul + 1
        except ValueError:
            return {"error": "truncated_auth_response"}
        database = None
        if offset < len(payload):
            nul = payload.find(b"\x00", offset)
            if nul < 0:
                database = payload[offset:].decode("utf-8", "replace")[:64]
            else:
                database = payload[offset:nul].decode("utf-8", "replace")[:64]
                offset = nul + 1
        plugin = None
        if offset < len(payload):
            nul = payload.find(b"\x00", offset)
            raw = payload[offset:] if nul < 0 else payload[offset:nul]
            plugin = raw.decode("utf-8", "replace")[:64]
        return {
            "capabilities": caps,
            "username": username,
            "auth_response_bytes": auth_len,
            "database": database or None,
            "plugin": plugin,
        }

    @staticmethod
    def _query_outcome(
        query: str,
        current_db: str | None,
        username: str | None = None,
    ) -> tuple[str, object, dict]:
        """Return ``(kind, info, fields)`` without executing the SQL."""
        estate = _mysql_estate()
        databases = [str(name) for name in estate["databases"]]
        database_lookup = {name.lower(): name for name in databases}
        tables_by_db = _tables_by_db(estate)
        placeholder_db = str(estate["placeholder_db"])
        version = str(estate["version"])
        hostname = str(estate["hostname"])
        admin_user = str(estate["admin_user"])
        session_user = (username or admin_user).strip() or admin_user
        q = query.strip()
        low = " ".join(q.lower().split()).rstrip(";").strip()
        while low.startswith("/*"):
            end = low.find("*/")
            if end < 0:
                break
            low = low[end + 2:].strip()
            q = q[len(q) - len(low):] if len(q) >= len(low) else q

        if low.startswith("use "):
            db = q.split(None, 1)[1].strip().strip("`'\" ;")[:64]
            resolved = database_lookup.get(db.lower())
            if not resolved:
                return "error", (1049, "42000", f"Unknown database '{db}'"), {}
            return "ok", resolved, {"event": "use_database", "database": resolved}
        if low.startswith("set "):
            return "ok", None, {"event": "set_session"}
        if low in ("begin", "start transaction", "commit", "rollback"):
            return "ok", None, {"event": "transaction"}
        scalar_queries = {
            "select version()": ("VERSION()", version),
            "select @@version": ("@@version", version),
            "select @@version_comment": ("@@version_comment", "(Ubuntu)"),
            "select @@hostname": ("@@hostname", hostname),
            "select @@datadir": ("@@datadir", "/var/lib/mysql/"),
            "select @@basedir": ("@@basedir", "/usr/"),
            "select @@port": ("@@port", "3306"),
            "select @@innodb_version": (
                "@@innodb_version", str(estate["innodb_version"])
            ),
            "select user()": ("USER()", f"{session_user}@localhost"),
            "select current_user()": ("CURRENT_USER()", f"{admin_user}@localhost"),
            "select @@version_compile_os": ("@@version_compile_os", "Linux"),
            "select @@version_compile_machine": ("@@version_compile_machine", "x86_64"),
            "select @@system_time_zone": ("@@system_time_zone", "UTC"),
            "select @@server_id": ("@@server_id", str(estate["server_id"])),
            "select 1": ("1", "1"),
        }
        if low in scalar_queries:
            column, value = scalar_queries[low]
            return "result", (column, [(value,)]), {"columns": column, "rows": 1}
        if low == "select database()":
            return "result", ("DATABASE()", [(current_db,)]), {
                "columns": "DATABASE()", "rows": 1
            }
        if low in ("show databases", "show schemas"):
            rows = [(name,) for name in databases]
            return "result", ("Database", rows), {"columns": "Database", "rows": len(rows)}
        if low.startswith("show tables") or low.startswith("show full tables"):
            tables_db = current_db
            if " from " in low:
                tables_db = low.split(" from ", 1)[1].split()[0].strip("`'\" ;")
            if not tables_db:
                return "error", (1046, "3D000", "No database selected"), {}
            tables = tables_by_db.get(str(tables_db).lower(), ())
            columns = [f"Tables_in_{tables_db}"]
            rows = [(name,) for name in tables]
            return "result", (columns, rows), {"columns": columns[0], "rows": len(rows)}
        if low.startswith("show variables") or low.startswith("show session variables"):
            rows = [
                ("version", version),
                ("datadir", "/var/lib/mysql/"),
                ("hostname", hostname),
                ("port", "3306"),
                ("require_secure_transport", "OFF"),
                ("server_id", str(estate["server_id"])),
            ]
            return "result", (["Variable_name", "Value"], rows), {
                "columns": "Variable_name,Value", "rows": len(rows)
            }
        if low.startswith("show status") or low.startswith("show global status"):
            boot_time = int(
                identity.current()["shell"].get("boot_time", int(time.time()) - 3600)
            )
            uptime = max(60, int(time.time()) - boot_time)
            rows = [
                ("Uptime", str(uptime)),
                ("Threads_connected", "3"),
                ("Queries", str(int(uptime * 1.7) + 1200)),
            ]
            return "result", (["Variable_name", "Value"], rows), {
                "columns": "Variable_name,Value", "rows": len(rows)
            }
        if low.startswith("show processlist"):
            base = int(estate["connection_base"])
            rows = [
                (str(base), admin_user, "localhost", placeholder_db, "Sleep", "0", None, "0"),
                (
                    str(base + 3),
                    str(estate["processlist_app"]),
                    str(estate["processlist_client_ip"]),
                    placeholder_db,
                    "Query",
                    "2",
                    None,
                    "0",
                ),
                (str(base + 7), "system user", "", "", "Daemon", "11", "Waiting for event", None),
            ]
            columns = [
                "Id", "User", "Host", "db", "Command", "Time", "State", "Info"
            ]
            return "result", (columns, rows), {"columns": "processlist", "rows": len(rows)}
        if low.startswith(("describe ", "desc ")):
            target = low.split(None, 1)[1].strip().split()[0].strip("`'\"();,")
            db_name = current_db or placeholder_db
            table = target
            if "." in target:
                db_part, _, table = target.partition(".")
                db_name = db_part.strip("`'\"")
            table = table.strip("`'\"")
            if db_name.lower() == placeholder_db.lower():
                described = _describe_table(estate["table_data"], table.lower())
                if described:
                    return "result", described, {
                        "columns": "Field,Type,Null,Key,Default,Extra",
                        "rows": len(described[1]),
                    }
            names = tables_by_db.get(db_name.lower(), ())
            if table in names:
                rows = [
                    ("id", "int", "NO", "PRI", None, "auto_increment"),
                    ("value", "varchar(255)", "YES", "", None, ""),
                ]
                return "result", (
                    ["Field", "Type", "Null", "Key", "Default", "Extra"],
                    rows,
                ), {"columns": "Field,Type,Null,Key,Default,Extra", "rows": 2}
            return "error", (1146, "42S02", f"Table '{db_name}.{table}' doesn't exist"), {}
        if low.startswith("select") and " from " in low:
            table_raw = low.split(" from ", 1)[1].strip().split()[0].strip("`'\"();,")
            if table_raw.startswith(("mysql.user", "mysql.db")):
                return "error", (
                    1142, "42000",
                    f"SELECT command denied to user '{session_user}'@'localhost' "
                    f"for table '{table_raw.split('.')[-1]}'",
                ), {}
            db_name = current_db or placeholder_db
            table = table_raw
            if "." in table_raw:
                db_part, _, table = table_raw.partition(".")
                db_name = db_part.strip("`'\"")
            table = table.strip("`'\"")
            if db_name.lower() == "information_schema" and table.lower() in {"tables", "schemata"}:
                names = database_lookup if table.lower() == "schemata" else tables_by_db.get(placeholder_db, ())
                col = "SCHEMA_NAME" if table.lower() == "schemata" else "TABLE_NAME"
                rows = [(name,) for name in names]
                return "result", ([col], rows), {"columns": col, "rows": len(rows)}
            if db_name.lower() == placeholder_db.lower():
                data = estate["table_data"].get(table.lower())
                if data:
                    columns = [str(c) for c in data["columns"]]
                    rows = [tuple(str(v) for v in row) for row in data["rows"]]
                    select_part = low.split(" from ", 1)[0].strip()
                    if "count(" in select_part:
                        return "result", ("COUNT(*)", [(str(len(rows)),)]), {
                            "columns": "COUNT(*)", "rows": 1
                        }
                    rows = rows[:10]
                    return "result", (columns, rows), {
                        "columns": ",".join(columns), "rows": len(rows)
                    }
            return "error", (
                1146, "42S02",
                f"Table '{db_name}.{table}' doesn't exist",
            ), {}
        if low.startswith(("select", "with", "show", "explain")):
            return "error", (
                1064, "42000",
                "You have an error in your SQL syntax; check the manual for your MySQL server version",
            ), {}
        if low.startswith(("insert", "update", "delete", "replace", "drop", "alter", "create", "truncate", "grant", "revoke")):
            return "error", (
                1142, "42000",
                f"command denied to user '{session_user}'@'localhost' for this operation",
            ), {}
        return "error", (1065, "42000", "Query was empty"), {}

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
        username: str | None = None
        current_db: str | None = None
        commands_seen = 0
        started = time.monotonic()
        self._connections.add(writer)
        telemetry.record_connection("mysql")
        record_sensor_connection("mysql")
        logger.info(f"[MySQL] Connection from {ip}:{port} - session {session_id}")

        async def send(data: bytes):
            try:
                writer.write(data)
                await asyncio.wait_for(writer.drain(), timeout=3.0)
                return True
            except Exception as exc:
                log.add(evidence.response_missing("write_failed", error=type(exc).__name__))
                return False

        try:
            await send(_packet(0, self._handshake_payload()))
            log.add(evidence.response_simulated(
                protocol="mysql", event="handshake",
                server_version=str(_mysql_estate()["version"]),
                auth_plugin="mysql_native_password",
            ))
            try:
                seq, payload = await self._read_packet(reader)
            except asyncio.IncompleteReadError:
                log.add(evidence.input_missing("handshake_response_missing", protocol="mysql"))
                return
            except asyncio.TimeoutError:
                log.add(evidence.input_missing("handshake_response_timeout", protocol="mysql"))
                return

            if not payload:
                log.add(evidence.input_missing("empty_handshake_response", protocol="mysql"))
                return
            response = self._parse_handshake_response(payload)
            if response.get("error"):
                log.add(evidence.input_missing(
                    response["error"], protocol="mysql", bytes=len(payload)
                ))
                await send(_err_packet(2, 1043, "08S01", "Bad handshake"))
                return

            username = response.get("username") or None
            current_db = response.get("database")
            log.add(evidence.input_observed(
                protocol="mysql",
                event="login_attempt",
                username=username,
                database=current_db,
                client_capabilities=f"0x{response['capabilities']:08x}",
                auth_plugin=response.get("plugin"),
                auth_response_bytes=response.get("auth_response_bytes", 0),
            ))
            log.add(evidence.auth_simulated("mysql-native", username or "anonymous"))
            if not await send(_ok_packet(2)):
                return
            log.add(evidence.response_simulated(
                protocol="mysql", event="login_ok", username=username or "anonymous"
            ))

            while commands_seen < MAX_SESSION_COMMANDS:
                if time.monotonic() - started > 120.0:
                    log.add(evidence.input_missing("session_time_limit", protocol="mysql"))
                    break
                try:
                    seq, payload = await self._read_packet(reader)
                except asyncio.IncompleteReadError:
                    if not commands_seen:
                        log.add(evidence.input_missing(
                            "no_commands_after_handshake", protocol="mysql"
                        ))
                    break
                except asyncio.TimeoutError:
                    if not commands_seen:
                        log.add(evidence.input_missing("idle_after_handshake", protocol="mysql"))
                    break
                except ValueError as exc:
                    log.add(evidence.input_missing(str(exc), protocol="mysql"))
                    break
                if not payload:
                    break
                commands_seen += 1
                command = payload[0]
                body = payload[1:]

                if command == 0x01:  # COM_QUIT
                    log.add(evidence.input_observed(protocol="mysql", command="COM_QUIT"))
                    break
                if command == 0x0E:  # COM_PING
                    log.add(evidence.input_observed(protocol="mysql", command="COM_PING"))
                    await send(_ok_packet((seq + 1) & 0xFF))
                    log.add(evidence.response_simulated(protocol="mysql", event="pong"))
                    continue
                if command == 0x02:  # COM_INIT_DB
                    db = body.decode("utf-8", "replace").strip()[:64].lower()
                    log.add(evidence.input_observed(
                        protocol="mysql", command="COM_INIT_DB", database=db
                    ))
                    if db not in {str(item).lower() for item in _mysql_estate()["databases"]}:
                        await send(_err_packet((seq + 1) & 0xFF, 1049, "42000", f"Unknown database '{db}'"))
                        log.add(evidence.response_simulated(
                            protocol="mysql", response="error", code=1049
                        ))
                    else:
                        current_db = db
                        await send(_ok_packet((seq + 1) & 0xFF))
                        log.add(evidence.response_simulated(
                            protocol="mysql", response="ok", event="init_db", database=db
                        ))
                    continue
                if command == 0x03:  # COM_QUERY
                    query = body[:65536].decode("utf-8", "replace")
                    safe_query = _safe_query(query)
                    log.add(evidence.input_observed(
                        protocol="mysql", command="COM_QUERY", query=safe_query
                    ))
                    kind, info, fields = self._query_outcome(query, current_db, username)
                    next_seq = (seq + 1) & 0xFF
                    if kind == "ok":
                        if info:
                            current_db = str(info)
                        await send(_ok_packet(next_seq))
                        log.add(evidence.response_simulated(
                            protocol="mysql", response="ok", **fields
                        ))
                    elif kind == "result":
                        columns, rows = info
                        if isinstance(columns, str):
                            columns = [columns]
                        await send(_result_set_packets(list(columns), list(rows)))
                        log.add(evidence.response_simulated(
                            protocol="mysql", response="result_set", **fields
                        ))
                    else:
                        code, state, message = info
                        await send(_err_packet(next_seq, code, state, message))
                        log.add(evidence.response_simulated(
                            protocol="mysql", response="error", code=code,
                            sqlstate=state, message=message,
                        ))
                    continue
                if command in (0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0F):
                    log.add(evidence.input_observed(
                        protocol="mysql", command=f"0x{command:02x}", bytes=len(body)
                    ))
                    await send(_err_packet(
                        (seq + 1) & 0xFF, 1295, "HY000",
                        "This command is not supported in the prepared statement protocol yet",
                    ))
                    log.add(evidence.response_simulated(
                        protocol="mysql", response="error", code=1295
                    ))
                    continue
                log.add(evidence.input_observed(
                    protocol="mysql", command=f"0x{command:02x}", bytes=len(body)
                ))
                await send(_err_packet(
                    (seq + 1) & 0xFF, 1047, "08S01", "Unknown command"
                ))
                log.add(evidence.response_simulated(
                    protocol="mysql", response="error", code=1047
                ))
        except Exception as exc:
            log.add(evidence.missing_evidence("mysql_session_error", error=type(exc).__name__))
        finally:
            self._connections.discard(writer)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:
                pass
            if not log.lines:
                log.add(evidence.input_missing("no_commands_or_auth_observed", protocol="mysql"))
            context = evidence.context_line(
                protocol="mysql",
                profile=self.profile_name,
                peer_ip=ip,
                peer_port=port,
                sensor_port=sensor_port,
                session_id=session_id,
            )
            await _post_ingest({
                "sensor_type": "mysql",
                "attacker_ip": ip,
                "attacker_port": port,
                "sensor_port": sensor_port,
                "session_id": session_id,
                "username": username,
                "commands": log.build(context),
            })
