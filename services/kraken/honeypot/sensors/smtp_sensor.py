"""High-interaction SMTP dialogue sensor (emulated, not a real MTA).

The sensor accepts any credentials, records envelope recipients and DATA
metadata, and never relays or opens an outbound connection. Every response is
explicitly labelled ``response[simulated]`` in the event evidence.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import time
import uuid
from email.parser import BytesParser
from email.policy import default as default_policy
from pathlib import Path

from loguru import logger

from app.core.config import settings
from app.core.metrics import record_sensor_connection
from honeypot import evidence, identity, telemetry
from honeypot.sensors.ssh_sensor import _post_ingest

MAX_LINE = 2048
MAX_DATA_BYTES = 32768
MAX_DATA_LINES = 600
MAX_LINES = 200
READ_TIMEOUT = 15.0
MAX_SESSION_COMMANDS = 120


def _b64_decode(value: str, limit: int = 512) -> str:
    text = value.strip()
    if not text or len(text) > 4096:
        return ""
    try:
        raw = base64.b64decode(text, validate=True)[:limit]
    except (binascii.Error, ValueError):
        return ""
    return raw.decode("utf-8", "replace")


def _redact_header(value: str, limit: int = 120) -> str:
    text = " ".join(str(value or "").split())
    return evidence._clean(text, limit=limit)


class SMTPSensor:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int | None = None,
        profile_name: str | None = None,
    ):
        self.host = host
        self.port = settings.SMTP_SENSOR_PORT if port is None else port
        self.profile_name = profile_name
        self.bound_port: int | None = None
        self._server: asyncio.AbstractServer | None = None
        self._connections: set[asyncio.StreamWriter] = set()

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
        telemetry.listener_started("smtp")
        logger.info(f"[SMTP Sensor] Listening on {self.host}:{self.bound_port}")
        try:
            await asyncio.Event().wait()
        finally:
            telemetry.listener_stopped("smtp")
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
        password: str | None = None
        commands_seen = 0
        started = time.monotonic()
        self._connections.add(writer)
        telemetry.record_connection("smtp")
        record_sensor_connection("smtp")
        logger.info(f"[SMTP] Connection from {ip}:{port} - session {session_id}")

        async def send(line: str) -> bool:
            try:
                writer.write(line.encode("utf-8", "replace"))
                await asyncio.wait_for(writer.drain(), timeout=3.0)
                return True
            except Exception as exc:
                log.add(evidence.response_missing("write_failed", error=type(exc).__name__))
                return False

        async def send_simulated(line: str, **fields):
            if await send(line):
                log.add(evidence.response_simulated(protocol="smtp", **fields))

        async def read_line() -> bytes | None:
            try:
                line = await asyncio.wait_for(reader.readline(), timeout=READ_TIMEOUT)
            except ValueError:
                return b"__TOO_LONG__\n"
            if not line:
                return None
            if len(line) > MAX_LINE:
                return b"__TOO_LONG__\n"
            return line

        try:
            smtp_estate = identity.current()["smtp"]
            mail_host = str(smtp_estate["hostname"])
            await send_simulated(
                f"{smtp_estate['banner']}\r\n",
                banner="220",
                server=mail_host,
            )
            in_data = False
            data_bytes = 0
            data_lines = 0
            data_preview = bytearray()
            mail_from: str | None = None
            recipients: list[str] = []
            auth_stage: str | None = None

            while commands_seen < MAX_SESSION_COMMANDS:
                if time.monotonic() - started > 120.0:
                    log.add(evidence.input_missing("session_time_limit"))
                    break
                line = await read_line()
                if line is None:
                    if not commands_seen:
                        log.add(evidence.input_missing("no_commands_or_auth_observed", protocol="smtp"))
                    break

                if in_data:
                    if line == b"__TOO_LONG__\n":
                        log.add(evidence.input_missing("line_limit_exceeded", limit=MAX_LINE))
                        await send_simulated(
                            "500 5.5.2 Error: line too long\r\n", status=500
                        )
                        break
                    if line in (b".\r\n", b".\n"):
                        in_data = False
                        subject = ""
                        header_from = ""
                        header_to = ""
                        if data_preview:
                            try:
                                message = BytesParser(policy=default_policy).parsebytes(
                                    bytes(data_preview)
                                )
                                subject = _redact_header(message.get("Subject", ""))
                                header_from = _redact_header(message.get("From", ""))
                                header_to = _redact_header(message.get("To", ""))
                            except Exception:
                                log.add(evidence.missing_evidence("smtp_data_parse_failed"))
                        log.add(evidence.input_observed(
                            protocol="smtp",
                            event="data_complete",
                            bytes=data_bytes,
                            lines=data_lines,
                            mail_from=mail_from,
                            recipients=len(recipients),
                            subject=subject,
                            header_from=header_from,
                            header_to=header_to,
                        ))
                        queue_id = (
                            f"{smtp_estate['queue_id_prefix']}"
                            f"{uuid.uuid4().hex[:6].upper()}"
                        )
                        await send_simulated(
                            f"250 2.0.0 Ok: queued as {queue_id}\r\n",
                            status=250,
                            event="queued",
                            queue_id=queue_id,
                            bytes=data_bytes,
                            recipients=len(recipients),
                        )
                        continue
                    data_bytes += len(line)
                    data_lines += 1
                    if data_bytes > MAX_DATA_BYTES or data_lines > MAX_DATA_LINES:
                        log.add(evidence.input_missing(
                            "data_limit_exceeded",
                            bytes=data_bytes,
                            lines=data_lines,
                        ))
                        await send_simulated(
                            "552 5.3.4 Message size exceeds fixed maximum message size\r\n",
                            status=552,
                            reason="data_limit",
                        )
                        break
                    if len(data_preview) < 8192:
                        data_preview.extend(line[: 8192 - len(data_preview)])
                    continue

                commands_seen += 1
                if line == b"__TOO_LONG__\n":
                    log.add(evidence.input_missing("line_limit_exceeded", limit=MAX_LINE))
                    await send_simulated(
                        "500 5.5.2 Error: line too long\r\n", status=500
                    )
                    break

                text = line.decode("utf-8", "replace").rstrip("\r\n")
                command, _, argument = text.partition(" ")
                upper = command.upper()

                if auth_stage == "username":
                    username = _b64_decode(text, limit=180)
                    log.add(evidence.input_observed(
                        protocol="smtp", event="auth_username", username=username
                    ))
                    auth_stage = "password"
                    await send_simulated(
                        "334 UGFzc3dvcmQ6\r\n", status=334, event="auth_password_prompt"
                    )
                    continue
                if auth_stage == "password":
                    password = _b64_decode(text, limit=512)
                    auth_stage = None
                    log.add(evidence.auth_simulated("smtp-login", username))
                    await send_simulated(
                        "235 2.7.0 Authentication successful\r\n",
                        status=235,
                        event="auth_accepted",
                        username=username,
                    )
                    continue

                if not command:
                    await send_simulated("500 5.5.2 Error: bad syntax\r\n", status=500)
                    continue

                if upper == "EHLO":
                    log.add(evidence.input_observed(protocol="smtp", command="EHLO", argument=argument[:120]))
                    await send_simulated(
                        f"250-{mail_host}\r\n"
                        "250-PIPELINING\r\n"
                        f"250-SIZE {smtp_estate['message_size_limit']}\r\n"
                        "250-VRFY\r\n"
                        "250-ETRN\r\n"
                        "250-AUTH PLAIN LOGIN\r\n"
                        "250-ENHANCEDSTATUSCODES\r\n"
                        "250-8BITMIME\r\n"
                        "250-DSN\r\n"
                        "250 SMTPUTF8\r\n",
                        status=250,
                        event="ehlo",
                    )
                elif upper == "HELO":
                    log.add(evidence.input_observed(protocol="smtp", command="HELO", argument=argument[:120]))
                    await send_simulated(
                        f"250 {mail_host}\r\n", status=250, event="helo"
                    )
                elif upper == "AUTH":
                    parts = argument.split()
                    mechanism = parts[0].upper() if parts else ""
                    if mechanism == "LOGIN":
                        log.add(evidence.input_observed(protocol="smtp", event="auth_login"))
                        auth_stage = "username"
                        await send_simulated(
                            "334 VXNlcm5hbWU6\r\n", status=334, event="auth_username_prompt"
                        )
                    elif mechanism == "PLAIN":
                        raw = parts[1] if len(parts) > 1 else ""
                        if not raw:
                            await send_simulated(
                                "334 \r\n", status=334, event="auth_plain_prompt"
                            )
                            line2 = await read_line()
                            if line2 is None:
                                log.add(evidence.input_missing("auth_plain_response_missing"))
                                break
                            if line2 == b"__TOO_LONG__\n":
                                log.add(evidence.input_missing("line_limit_exceeded", limit=MAX_LINE))
                                await send_simulated(
                                    "500 5.5.2 Error: line too long\r\n", status=500
                                )
                                break
                            raw = line2.decode("utf-8", "replace").strip()
                        decoded = _b64_decode(raw, limit=512)
                        fields = decoded.split("\0")
                        if len(fields) >= 3:
                            username = fields[1] or username
                            password = fields[2] or password
                        elif len(fields) == 2:
                            username = fields[0] or username
                            password = fields[1] or password
                        log.add(evidence.auth_simulated("smtp-plain", username))
                        await send_simulated(
                            "235 2.7.0 Authentication successful\r\n",
                            status=235,
                            event="auth_accepted",
                            username=username,
                        )
                    else:
                        log.add(evidence.input_observed(
                            protocol="smtp", command="AUTH", mechanism=mechanism[:32]
                        ))
                        await send_simulated(
                            "504 5.5.4 Unrecognized authentication type\r\n",
                            status=504,
                            event="auth_unsupported",
                        )
                elif upper == "MAIL":
                    if not argument.upper().startswith("FROM:"):
                        await send_simulated("501 5.5.4 Syntax: MAIL FROM:<address>\r\n", status=501)
                    else:
                        mail_from = argument[5:].strip().split(" ")[0][:254]
                        log.add(evidence.input_observed(
                            protocol="smtp", command="MAIL FROM", address=mail_from
                        ))
                        await send_simulated(
                            "250 2.1.0 Ok\r\n", status=250, event="mail_from", address=mail_from
                        )
                elif upper == "RCPT":
                    if not argument.upper().startswith("TO:"):
                        await send_simulated("501 5.5.4 Syntax: RCPT TO:<address>\r\n", status=501)
                    else:
                        rcpt = argument[3:].strip().split(" ")[0][:254]
                        if len(recipients) < 50:
                            recipients.append(rcpt)
                        log.add(evidence.input_observed(
                            protocol="smtp", command="RCPT TO", address=rcpt, recipients=len(recipients)
                        ))
                        domain = rcpt.rsplit("@", 1)[-1].strip(">").lower() if "@" in rcpt else ""
                        if domain and domain != identity.DOMAIN:
                            await send_simulated(
                                "554 5.7.1 <recipient>: Relay access denied\r\n",
                                status=554,
                                event="relay_denied",
                                address=rcpt,
                            )
                        else:
                            await send_simulated(
                                "250 2.1.5 Ok\r\n", status=250, event="rcpt_to", address=rcpt
                            )
                elif upper == "DATA":
                    if not recipients:
                        await send_simulated(
                            "503 5.5.1 Error: need RCPT command\r\n",
                            status=503,
                            event="data_without_rcpt",
                        )
                        continue
                    log.add(evidence.input_observed(protocol="smtp", command="DATA"))
                    in_data = True
                    data_bytes = 0
                    data_lines = 0
                    data_preview = bytearray()
                    await send_simulated(
                        "354 End data with <CR><LF>.<CR><LF>\r\n", status=354, event="data_start"
                    )
                elif upper == "STARTTLS":
                    log.add(evidence.input_observed(protocol="smtp", command="STARTTLS"))
                    await send_simulated(
                        "454 4.7.0 TLS not available due to temporary reason\r\n",
                        status=454,
                        event="starttls_unavailable",
                    )
                elif upper == "RSET":
                    log.add(evidence.input_observed(protocol="smtp", command="RSET"))
                    mail_from = None
                    recipients = []
                    await send_simulated("250 2.0.0 Ok\r\n", status=250, event="reset")
                elif upper == "NOOP":
                    log.add(evidence.input_observed(protocol="smtp", command="NOOP"))
                    await send_simulated("250 2.0.0 Ok\r\n", status=250, event="noop")
                elif upper == "VRFY":
                    log.add(evidence.input_observed(protocol="smtp", command="VRFY", argument=argument[:120]))
                    await send_simulated(
                        "252 2.0.0 Cannot VRFY user, but will accept message and attempt delivery\r\n",
                        status=252,
                        event="vrfy",
                    )
                elif upper == "QUIT":
                    log.add(evidence.input_observed(protocol="smtp", command="QUIT"))
                    await send_simulated(
                        "221 2.0.0 Bye\r\n", status=221, event="quit"
                    )
                    break
                elif upper == "HELP":
                    log.add(evidence.input_observed(protocol="smtp", command="HELP"))
                    await send_simulated(
                        "214 2.0.0 See https://www.postfix.org/\r\n", status=214, event="help"
                    )
                else:
                    log.add(evidence.input_observed(
                        protocol="smtp", command=upper[:32], argument=argument[:120]
                    ))
                    await send_simulated(
                        "502 5.5.2 Error: command not recognized\r\n",
                        status=502,
                        event="unknown_command",
                        command=upper[:32],
                    )
        except asyncio.TimeoutError:
            log.add(evidence.input_missing("read_timeout", protocol="smtp"))
        except asyncio.IncompleteReadError:
            log.add(evidence.input_missing("connection_closed_mid_read", protocol="smtp"))
        except Exception as exc:
            log.add(evidence.missing_evidence("smtp_session_error", error=type(exc).__name__))
        finally:
            self._connections.discard(writer)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:
                pass
            if not log.lines:
                log.add(evidence.input_missing("no_commands_or_auth_observed", protocol="smtp"))
            context = evidence.context_line(
                protocol="smtp",
                profile=self.profile_name,
                peer_ip=ip,
                peer_port=port,
                sensor_port=sensor_port,
                session_id=session_id,
            )
            await _post_ingest({
                "sensor_type": "smtp",
                "attacker_ip": ip,
                "attacker_port": port,
                "sensor_port": sensor_port,
                "session_id": session_id,
                "username": username,
                "password": password,
                "commands": log.build(context),
            })
