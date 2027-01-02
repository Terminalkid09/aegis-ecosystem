import asyncio
import os
import time
import uuid
from pathlib import Path

import asyncssh
import httpx
from loguru import logger

from app.core.config import settings
from honeypot import evidence, identity, telemetry
from honeypot.shell import FakeShell

_http_client: httpx.AsyncClient = None
_API_BASE = settings.SANDBOX_API_URL.rsplit("/containers", 1)[0]
INGEST_RETRY_DELAYS = (0.5, 1.0)
MAX_LINE_BYTES = 4096
MAX_COMMANDS = 120
SESSION_TIMEOUT = 120.0
READ_TIMEOUT = 30.0
MAX_BACKGROUND_TASKS = 256
_background_tasks: set[asyncio.Task] = set()


async def _get_http_client() -> httpx.AsyncClient:
    global _http_client
    if _http_client is None:
        _http_client = httpx.AsyncClient(timeout=httpx.Timeout(10.0, connect=5.0))
    return _http_client


def _api_headers() -> dict:
    return {"X-Internal-API-Key": settings.INTERNAL_API_KEY}


def _is_transient_status(status: int) -> bool:
    return status == 429 or 500 <= status < 600


async def _post_ingest(payload: dict) -> bool:
    """POST one sensor event with bounded retries and record K3 telemetry.

    Transient failures (network errors, 429 and 5xx) are retried with short
    backoff; 4xx validation/auth failures are not retried.  Telemetry records
    one outcome per event, not one per retry, so drop counters stay accurate.
    A non-2xx final response is a drop, not a silent success: it increments the
    sensor drop counter and keeps the short error label (status code or
    exception type) for the runner heartbeat.
    """
    started = time.monotonic()
    sensor = str(payload.get("sensor_type") or "unknown")
    ok = False
    error = None
    attempts = len(INGEST_RETRY_DELAYS) + 1
    for attempt in range(attempts):
        status: int | None = None
        try:
            client = await _get_http_client()
            resp = await client.post(
                f"{_API_BASE}/events/ingest",
                json=payload,
                headers=_api_headers(),
            )
            status = int(resp.status_code)
            ok = 200 <= status < 300
            if not ok:
                error = f"http_{resp.status_code}"
                logger.warning(f"Ingest rejected for {sensor}: HTTP {resp.status_code}")
        except Exception as e:
            error = type(e).__name__
            logger.error(f"Ingest report failed: {e}")
        if ok:
            error = None
            break
        transient = status is None or _is_transient_status(status)
        if not transient or attempt >= attempts - 1:
            break
        delay = INGEST_RETRY_DELAYS[attempt]
        logger.info(f"Retrying ingest for {sensor} in {delay}s after {error}")
        await asyncio.sleep(delay)
    latency = max(0.0, time.monotonic() - started)
    telemetry.record_ingest(sensor, ok, latency, error)
    return ok


def _schedule_ingest(payload: dict) -> asyncio.Task | None:
    """Keep a strong reference to a background ingest task until done."""
    if len(_background_tasks) >= MAX_BACKGROUND_TASKS:
        telemetry.record_drop(str(payload.get("sensor_type") or "ssh"), "ingest_backlog_full")
        return None
    task = asyncio.create_task(_post_ingest(payload))
    _background_tasks.add(task)

    def _on_done(done: asyncio.Task) -> None:
        _background_tasks.discard(done)
        if done.cancelled():
            return
        exc = done.exception()
        if exc is not None:
            logger.error(f"Background ingest task failed: {type(exc).__name__}")

    task.add_done_callback(_on_done)
    return task


async def _sandbox_create(session_id: str) -> dict:
    try:
        client = await _get_http_client()
        resp = await client.post(
            f"{_API_BASE}/containers/create",
            params={"session_id": session_id},
            headers=_api_headers(),
        )
        if resp.status_code == 200:
            return resp.json()
    except Exception as e:
        logger.error(f"Sandbox create failed: {e}")
    return None


async def _sandbox_exec_result(session_id: str, cmd: str) -> tuple[bool, str]:
    """Return ``(executed, output)`` so an empty successful output is not
    mistaken for a failed broker call (or a fake command-not-found)."""
    try:
        client = await _get_http_client()
        resp = await client.post(
            f"{_API_BASE}/containers/exec",
            params={"session_id": session_id, "cmd": cmd},
            headers=_api_headers(),
        )
        if resp.status_code == 200:
            data = resp.json()
            output = data.get("output", "") if isinstance(data, dict) else ""
            return True, "" if output is None else str(output)
        logger.warning(f"Sandbox exec for {session_id} returned HTTP {resp.status_code}")
    except Exception as e:
        logger.error(f"Sandbox exec failed: {e}")
    return False, ""


async def _sandbox_exec(session_id: str, cmd: str) -> str:
    ok, output = await _sandbox_exec_result(session_id, cmd)
    return output if ok else ""


async def _sandbox_destroy(session_id: str):
    try:
        client = await _get_http_client()
        await client.delete(
            f"{_API_BASE}/containers/{session_id}",
            headers=_api_headers(),
        )
    except Exception as e:
        logger.error(f"Sandbox destroy failed: {e}")


class KrakenSSHServer(asyncssh.SSHServer):
    def __init__(
        self,
        session_id,
        ip,
        port,
        profile_name=None,
        sensor_port=None,
        active_connections=None,
    ):
        self.session_id = session_id
        self.ip = ip
        self.port = port
        self.profile_name = profile_name
        self.sensor_port = sensor_port or settings.SSH_SENSOR_PORT
        self.username = None
        self.password = None
        self.commands = evidence.EvidenceLog()
        self._auth_recorded = False
        self._conn = None
        self._active_connections = active_connections

    def connection_made(self, conn):
        self._conn = conn
        if self._active_connections is not None:
            self._active_connections.add(conn)
        peer = conn.get_extra_info("peername") or ("unknown", 0)
        self.ip, self.port = peer[0], peer[1]
        local = conn.get_extra_info("sockname")
        if isinstance(local, tuple) and len(local) >= 2:
            self.sensor_port = local[1]
        conn._kraken_server = self
        telemetry.record_connection("ssh")
        logger.info(f"[SSH] Connection from {self.ip}:{self.port} - session {self.session_id}")

    def connection_lost(self, exc):
        if self._conn is not None and self._active_connections is not None:
            self._active_connections.discard(self._conn)
        context = evidence.context_line(
            protocol="ssh",
            profile=self.profile_name,
            peer_ip=self.ip,
            peer_port=self.port,
            sensor_port=self.sensor_port,
            session_id=self.session_id,
        )
        if not self.commands.lines:
            self.commands.add(
                evidence.input_missing("no_commands_or_auth_observed", protocol="ssh")
            )
        _schedule_ingest({
            "sensor_type": "ssh",
            "attacker_ip": self.ip,
            "attacker_port": self.port,
            "sensor_port": self.sensor_port,
            "session_id": self.session_id,
            "username": self.username,
            "password": self.password,
            "commands": self.commands.build(context),
        })

    def begin_auth(self, username):
        self.username = username
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        self.username = username
        self.password = password
        if not self._auth_recorded:
            self._auth_recorded = True
            self.commands.add(evidence.auth_simulated("ssh", username))
        return True


def server_factory():
    # asyncssh calls the factory without arguments for every new connection;
    # peer details are available in SSHServer.connection_made(conn).
    return KrakenSSHServer(str(uuid.uuid4()), "unknown", 0)


async def handle_client(process):
    server = getattr(process.channel.get_connection(), "_kraken_server", None)
    if server is None:
        logger.error("[SSH] Process started without server context")
        process.exit(1)
        return
    session_id = server.session_id
    log = server.commands

    ssh_estate = identity.current()["ssh"]
    welcome = str(ssh_estate["welcome"])
    log.add(
        evidence.response_simulated(
            protocol="ssh",
            banner=welcome,
            host=ssh_estate["hostname"],
            mode="emulated",
        )
    )
    process.stdout.write(welcome + "\n\n")

    sandbox = await _sandbox_create(session_id)
    guest_user = server.username or "root"
    shell = None if sandbox else FakeShell(
        hostname=identity.short_hostname("ssh"), user=guest_user
    )
    loop = asyncio.get_running_loop()
    session_deadline = loop.time() + SESSION_TIMEOUT
    command_count = 0

    try:
        while True:
            try:
                if command_count >= MAX_COMMANDS:
                    log.add(
                        evidence.input_missing("max_commands_reached", protocol="ssh")
                    )
                    break
                process.stdout.write(
                    shell.prompt() if shell
                    else f"{guest_user}@{identity.short_hostname('ssh')}:~$ "
                )
                remaining = session_deadline - loop.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError
                try:
                    line = await asyncio.wait_for(
                        process.stdin.readline(), timeout=min(READ_TIMEOUT, remaining)
                    )
                except ValueError:
                    log.add(
                        evidence.input_missing("command_too_long", protocol="ssh")
                    )
                    break
                if not line:
                    log.add(
                        evidence.input_missing(
                            "connection_closed_by_client", protocol="ssh"
                        )
                    )
                    break
                if len(line.encode(errors="ignore")) > MAX_LINE_BYTES:
                    log.add(
                        evidence.input_missing("command_too_long", protocol="ssh")
                    )
                    break
                cmd = line.strip()
                if not cmd:
                    continue
                command_count += 1

                log.add(evidence.input_observed(protocol="ssh", command=cmd))

                if cmd in ("exit", "logout", "quit"):
                    log.add(
                        evidence.response_simulated(
                            protocol="ssh", event="session_closed_by_client"
                        )
                    )
                    break

                if sandbox:
                    ok, output = await _sandbox_exec_result(session_id, cmd)
                    if ok:
                        if output:
                            process.stdout.write(output)
                            if not output.endswith("\n"):
                                process.stdout.write("\n")
                        log.add(evidence.output_broker("ssh", output))
                    else:
                        # Never pretend a failed broker call was a real
                        # command-not-found; mark the missing output and the
                        # simulated fallback sent to the peer.
                        process.stdout.write(f"bash: {cmd}: command not found\n")
                        log.add(
                            evidence.output_missing(
                                "broker_exec_failed", protocol="ssh"
                            )
                        )
                        log.add(
                            evidence.response_simulated(
                                protocol="ssh",
                                fallback="command_not_found",
                                reason="broker_exec_failed",
                            )
                        )
                else:
                    output = shell.execute(cmd)
                    if output:
                        process.stdout.write(output)
                        if not output.endswith("\n"):
                            process.stdout.write("\n")
                    log.add(evidence.output_simulated("ssh", output))

            except asyncssh.BreakReceived:
                log.add(evidence.input_missing("client_break", protocol="ssh"))
                break
            except asyncio.TimeoutError:
                log.add(evidence.input_missing("shell_timeout", protocol="ssh"))
                break
            except Exception as e:
                logger.error(f"SSH process error: {e}")
                log.add(
                    evidence.missing_evidence(
                        "ssh_process_error", error=type(e).__name__
                    )
                )
                break
    finally:
        process.exit(0)
        if sandbox:
            await _sandbox_destroy(session_id)


class SSHSensor:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int | None = None,
        profile_name: str | None = None,
    ):
        self.host = host
        self.port = settings.SSH_SENSOR_PORT if port is None else port
        self.profile_name = profile_name
        self.bound_port: int | None = None
        self._server = None
        self._connections = set()

    async def start(self):
        Path(settings.DATA_DIR).mkdir(parents=True, exist_ok=True)
        key_path = str(Path(settings.DATA_DIR) / "ssh_host_ed25519_key")
        if not os.path.exists(key_path):
            key = asyncssh.generate_private_key("ssh-ed25519")
            key.write_private_key(key_path)

        def _factory():
            return KrakenSSHServer(
                str(uuid.uuid4()),
                "unknown",
                0,
                profile_name=self.profile_name,
                sensor_port=self.bound_port or self.port,
                active_connections=self._connections,
            )

        self._server = await asyncssh.create_server(
            _factory,
            self.host,
            self.port,
            server_host_keys=[key_path],
            server_version=str(identity.current()["os"]["ssh"]),
            process_factory=handle_client,
        )
        try:
            self.bound_port = self._server.sockets[0].getsockname()[1]
        except Exception:
            self.bound_port = self.port
        if not self.port:
            self.port = self.bound_port
        telemetry.listener_started("ssh")
        logger.info(f"[SSH Sensor] Listening on {self.host}:{self.bound_port}")
        try:
            await asyncio.Event().wait()
        finally:
            telemetry.listener_stopped("ssh")
            for conn in list(self._connections):
                try:
                    conn.close()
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
