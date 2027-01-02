import asyncio
import uuid

from loguru import logger

from app.core.config import settings
from honeypot import evidence, identity, telemetry
from honeypot.shell import FakeShell
from honeypot.sensors.ssh_sensor import (
    _post_ingest,
    _sandbox_create,
    _sandbox_destroy,
    _sandbox_exec_result,
)

MAX_LINE_BYTES = 4096
MAX_COMMANDS = 120
SESSION_TIMEOUT = 120.0
READ_TIMEOUT = 30.0


class TelnetSensor:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int | None = None,
        profile_name: str | None = None,
    ):
        self.host = host
        self.port = settings.TELNET_SENSOR_PORT if port is None else port
        self.profile_name = profile_name
        self.login_timeout = 8.0
        self.max_commands = MAX_COMMANDS
        self.session_timeout = SESSION_TIMEOUT
        self.read_timeout = READ_TIMEOUT
        self.bound_port: int | None = None
        self._clients: set[asyncio.StreamWriter] = set()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self._clients.add(writer)
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        attacker_ip, attacker_port = peer[0], peer[1]
        local = writer.get_extra_info("sockname")
        sensor_port = (
            local[1] if isinstance(local, tuple) and len(local) >= 2 else self.port
        )
        session_id = str(uuid.uuid4())
        telemetry.record_connection("telnet")
        logger.info(f"[Telnet] {attacker_ip}:{attacker_port} — session {session_id}")

        username = password = None
        log = evidence.EvidenceLog()
        sandbox = None
        stage = "banner"
        login_complete = False
        command_count = 0
        estate = identity.current()
        telnet_estate = estate["telnet"]
        legacy_host = identity.short_hostname("telnet")
        banner = f"{telnet_estate['banner']}\r\n{legacy_host} login: "
        log.add(
            evidence.response_simulated(
                protocol="telnet",
                banner=banner,
                host=telnet_estate["hostname"],
                mode="emulated",
            )
        )

        loop = asyncio.get_running_loop()
        session_deadline = loop.time() + self.session_timeout

        def login_remaining() -> float:
            remaining = session_deadline - loop.time()
            if remaining <= 0:
                raise asyncio.TimeoutError
            return min(self.login_timeout, remaining)

        try:
            writer.write(banner.encode("utf-8"))
            await writer.drain()
            stage = "username"
            try:
                line = await asyncio.wait_for(
                    reader.readline(), timeout=login_remaining()
                )
            except ValueError:
                log.add(
                    evidence.input_missing("login_username_too_long", protocol="telnet")
                )
                raise ConnectionResetError("username line too long")
            if not line:
                log.add(
                    evidence.input_missing(
                        "login_username_eof", protocol="telnet"
                    )
                )
                raise ConnectionResetError("client closed before username")
            raw_user = line.decode(errors="ignore").strip()
            username = raw_user.replace("\xff", "")[:128]
            log.add(
                evidence.input_observed(
                    protocol="telnet", login_username=username
                )
            )

            writer.write(b"Password: ")
            await writer.drain()
            stage = "password"
            try:
                line = await asyncio.wait_for(
                    reader.readline(), timeout=login_remaining()
                )
            except ValueError:
                log.add(
                    evidence.input_missing("login_password_too_long", protocol="telnet")
                )
                raise ConnectionResetError("password line too long")
            if not line:
                log.add(
                    evidence.input_missing(
                        "login_password_eof", protocol="telnet"
                    )
                )
                raise ConnectionResetError("client closed before password")
            password = (
                line.decode(errors="ignore").strip().replace("\xff", "")[:256]
            )
            log.add(evidence.auth_simulated("telnet", username))
            login_complete = True

            welcome = f"{estate['ssh']['welcome']}\n\n{telnet_estate['motd']}"
            writer.write(f"\r\n{welcome}\n\r\n".encode("utf-8"))
            await writer.drain()
            log.add(
                evidence.response_simulated(
                    protocol="telnet",
                    banner=welcome,
                    host=telnet_estate["hostname"],
                    mode="emulated",
                )
            )

            sandbox = await _sandbox_create(session_id)
            guest_user = username or "root"
            shell = None if sandbox else FakeShell(hostname=legacy_host, user=guest_user)
            stage = "shell"

            while True:
                if command_count >= self.max_commands:
                    log.add(
                        evidence.input_missing("max_commands_reached", protocol="telnet")
                    )
                    break
                writer.write(
                    (
                        shell.prompt() if shell
                        else f"{guest_user}@{legacy_host}:~$ "
                    ).encode()
                )
                await writer.drain()

                remaining = session_deadline - loop.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError
                try:
                    line = await asyncio.wait_for(
                        reader.readline(), timeout=min(self.read_timeout, remaining)
                    )
                except ValueError:
                    log.add(
                        evidence.input_missing("command_too_long", protocol="telnet")
                    )
                    break
                if len(line) > MAX_LINE_BYTES:
                    log.add(
                        evidence.input_missing("command_too_long", protocol="telnet")
                    )
                    break
                if not line:
                    if command_count == 0:
                        log.add(
                            evidence.input_missing(
                                "no_commands_observed", protocol="telnet"
                            )
                        )
                    break
                cmd = line.decode(errors="ignore").strip().replace("\xff", "")
                if not cmd:
                    continue
                command_count += 1
                log.add(evidence.input_observed(protocol="telnet", command=cmd))

                if cmd in ("exit", "logout", "quit"):
                    log.add(
                        evidence.response_simulated(
                            protocol="telnet", event="session_closed_by_client"
                        )
                    )
                    break

                if sandbox:
                    ok, output = await _sandbox_exec_result(session_id, cmd)
                    if ok:
                        if output:
                            out_str = output.replace("\n", "\r\n")
                            writer.write(out_str.encode("utf-8"))
                            if not out_str.endswith("\r\n"):
                                writer.write(b"\r\n")
                        log.add(evidence.output_broker("telnet", output))
                    else:
                        writer.write(
                            f"bash: {cmd}: command not found\r\n".encode()
                        )
                        log.add(
                            evidence.output_missing(
                                "broker_exec_failed", protocol="telnet"
                            )
                        )
                        log.add(
                            evidence.response_simulated(
                                protocol="telnet",
                                fallback="command_not_found",
                                reason="broker_exec_failed",
                            )
                        )
                else:
                    output = shell.execute(cmd)
                    if output:
                        out_str = output.replace("\n", "\r\n")
                        writer.write(out_str.encode("utf-8"))
                        if not out_str.endswith("\r\n"):
                            writer.write(b"\r\n")
                    log.add(evidence.output_simulated("telnet", output))
                await writer.drain()

        except asyncio.TimeoutError:
            if not any("missing]" in item for item in log.lines):
                log.add(
                    evidence.input_missing(
                        f"{stage}_timeout", protocol="telnet"
                    )
                )
        except (ConnectionResetError, BrokenPipeError):
            if not any("missing]" in item for item in log.lines):
                log.add(
                    evidence.input_missing(
                        f"{stage}_connection_closed", protocol="telnet"
                    )
                )
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            self._clients.discard(writer)

            if sandbox:
                await _sandbox_destroy(session_id)

            if login_complete and command_count == 0 and not any(
                "no_commands_observed" in item for item in log.lines
            ):
                log.add(
                    evidence.input_missing(
                        "no_commands_observed", protocol="telnet"
                    )
                )
            context = evidence.context_line(
                protocol="telnet",
                profile=self.profile_name,
                peer_ip=attacker_ip,
                peer_port=attacker_port,
                sensor_port=sensor_port,
                session_id=session_id,
            )
            await _post_ingest({
                "sensor_type": "telnet", "attacker_ip": attacker_ip,
                "attacker_port": attacker_port, "sensor_port": sensor_port,
                "session_id": session_id, "username": username,
                "password": password, "commands": log.build(context),
            })

    async def start(self):
        server = await asyncio.start_server(
            self.handle, self.host, self.port, limit=MAX_LINE_BYTES
        )
        self.bound_port = server.sockets[0].getsockname()[1]
        if not self.port:
            self.port = self.bound_port
        telemetry.listener_started("telnet")
        logger.info(f"[Telnet Sensor] Listening on {self.host}:{self.bound_port}")
        try:
            await server.serve_forever()
        finally:
            telemetry.listener_stopped("telnet")
            for client in list(self._clients):
                try:
                    client.close()
                except Exception:
                    pass
            self._clients.clear()
            server.close()
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=2.0)
            except Exception:
                pass
