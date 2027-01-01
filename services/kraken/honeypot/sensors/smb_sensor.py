"""SMB2 honeypot with a real share engine and NetNTLMv2 capture.

The default engine is Impacket's SMB server: clients can negotiate SMB2,
authenticate, list the ``Finance$`` share and read/write decoy files.  The
engine logs the NTLMv2 material from the same session, so a successful login
is still useful for detection even when the client never sends a plaintext
password.

``SMB_SENSOR_ENGINE=raw`` keeps the old negotiation-only listener as a
fallback for minimal deployments and for the protocol parser tests.  If a
profile asks for ``engine: impacket`` and the library is missing, the listener
fails visibly instead of silently downgrading to the raw engine.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import secrets
import struct
import threading
import uuid
from pathlib import Path
from typing import Optional

from loguru import logger

from app.core.config import settings
from app.core.metrics import record_sensor_connection
from honeypot import evidence, identity, telemetry
from honeypot.sensors.ssh_sensor import _post_ingest

try:  # pragma: no cover - exercised by the integration test when installed
    from impacket.smbserver import SimpleSMBServer, outputToJohnFormat
except ImportError:  # pragma: no cover
    SimpleSMBServer = None
    outputToJohnFormat = None

NTLMSSP = b"NTLMSSP\x00"
QUEUE_MAXSIZE = 1000


def _find_message(data: bytes, message_type: int) -> int:
    marker = NTLMSSP + bytes([message_type, 0, 0, 0])
    return data.find(marker)


def _field(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 8 > len(data):
        return 0, 0
    length, _maximum, relative = struct.unpack_from("<HHI", data, offset)
    return length, relative


def _payload(data: bytes, base: int, offset: int, length: int) -> bytes:
    start = base + offset
    if start < base or start + length > len(data):
        return b""
    return data[start:start + length]


def parse_ntlm_type3(data: bytes, challenge: bytes | None = None) -> Optional[dict]:
    """Extract user/domain/NetNTLMv2 response from an NTLMSSP type-3 message."""
    base = _find_message(data, 3)
    if base < 0:
        return None
    nt_len, nt_off = _field(data, base + 20)
    domain_len, domain_off = _field(data, base + 28)
    user_len, user_off = _field(data, base + 36)
    if not nt_len:
        return None

    def _text(raw: bytes) -> str:
        try:
            return raw.decode("utf-16-le")
        except UnicodeDecodeError:
            return raw.decode("utf-8", "replace")

    domain = _text(_payload(data, base, domain_off, domain_len))
    username = _text(_payload(data, base, user_off, user_len))
    response = _payload(data, base, nt_off, nt_len)
    if not response:
        return None
    challenge_hex = (challenge or b"\x00" * 8).hex()
    ntlm_hash = f"{username}::{domain}:{challenge_hex}:{response.hex()}"
    return {
        "username": username[:128],
        "domain": domain[:128],
        "ntlm_hash": ntlm_hash[:1024],
        "response": response,
    }


def _smb2_header(command: int, message_id: int = 0, status: int = 0) -> bytes:
    header = struct.pack(
        "<4sHHIHHIIQIIQ",
        b"\xfeSMB", 64, 1, status, command, 0, 1, 0,
        message_id, 0, 0, 0,
    )
    return header + b"\x00" * 16


def _negotiate_response(message_id: int = 0) -> bytes:
    body = struct.pack(
        "<HHHHIIIIQQHHI",
        65, 0x0202, 0, 0, 0,
        1024 * 1024, 1024 * 1024, 1024 * 1024,
        0, 0, 0, 0, 0,
    )
    return _smb2_header(0, message_id) + body


def _smb_estate() -> dict:
    return identity.current()["smb"]


def _share_name() -> str:
    return str(_smb_estate()["share_name"])


def _server_name() -> str:
    return str(_smb_estate()["server_name"])


def _ntlm_type2(challenge: bytes, target_name: str | None = None) -> bytes:
    if len(challenge) != 8:
        raise ValueError("NTLM challenge must be exactly 8 bytes")
    target_name = target_name or _server_name()
    encoded_target = target_name.encode("utf-16-le")
    target_info = b"\x00\x00\x00\x00"
    flags = 0x00008201
    header_len = 56
    payload_offset = header_len
    target_info_offset = payload_offset + len(encoded_target)
    head = (
        NTLMSSP + struct.pack("<I", 2)
        + struct.pack("<HHI", len(encoded_target), len(encoded_target), payload_offset)
        + struct.pack("<I", flags)
        + challenge
        + b"\x00" * 8
        + struct.pack("<HHI", len(target_info), len(target_info), target_info_offset)
    )
    return head + encoded_target + target_info


def _session_setup_challenge(
    challenge: bytes, message_id: int = 1, target_name: str | None = None
) -> bytes:
    ntlm = _ntlm_type2(challenge, target_name)
    oid = bytes.fromhex("060a2b06010401823702020a")
    response = b"\xa3" + bytes([len(ntlm) + 2]) + b"\x04" + bytes([len(ntlm)]) + ntlm
    supported = b"\xa2" + bytes([len(oid) + 2]) + oid
    body = supported + response
    neg_token = b"\x30" + bytes([len(body)]) + body
    response_body = struct.pack("<HHHH", 9, 1, 72, len(neg_token))
    return _smb2_header(1, message_id) + response_body + neg_token


def _share_root() -> Path:
    root = Path(settings.DATA_DIR) / "smb" / _share_name()
    root.mkdir(parents=True, exist_ok=True)
    decoys = _smb_estate()["files"]
    resolved_root = root.resolve()
    for relative, content in decoys.items():
        path = (root / relative).resolve()
        if resolved_root not in path.parents and path != resolved_root:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text(str(content), encoding="utf-8")
    return root


class SMBSensor:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int | None = None,
        profile_name: str | None = None,
        queue_size: int = QUEUE_MAXSIZE,
    ):
        self.host = host
        self.port = settings.SMB_SENSOR_PORT if port is None else port
        self.profile_name = profile_name
        self.queue_size = max(1, int(queue_size))
        self.challenge = secrets.token_bytes(8)
        self.decoy_path = ""
        self.decoy_name = ""
        self.read_timeout = 10.0
        self.bound_port: int | None = None
        self._server = None
        self._thread: threading.Thread | None = None
        self._queue: asyncio.Queue | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._engine_failed = threading.Event()
        self._engine_error: str | None = None
        self._down: asyncio.Event | None = None
        self._stopping = False
        self._clients: set[asyncio.StreamWriter] = set()
        self.ready = asyncio.Event()

    def _ensure_decoy(self) -> bytes:
        """Keep the legacy raw listener's deterministic lure file."""
        directory = os.path.join(settings.DATA_DIR, "decoy")
        os.makedirs(directory, exist_ok=True)
        raw_decoy = _smb_estate()["raw_decoy"]
        decoy_name = str(raw_decoy["name"])
        path = os.path.join(directory, decoy_name)
        content = str(raw_decoy["content"]).encode("utf-8")
        if not os.path.exists(path):
            with open(path, "wb") as handle:
                handle.write(content)
        self.decoy_path = path
        self.decoy_name = decoy_name
        return content

    async def _consume(self):
        assert self._queue is not None
        while True:
            payload = await self._queue.get()
            try:
                await _post_ingest(payload)
            finally:
                self._queue.task_done()

    def _enqueue(self, payload: dict) -> None:
        loop, queue = self._loop, self._queue
        if loop is None or queue is None or loop.is_closed():
            telemetry.record_drop("smb", "event_loop_unavailable")
            return

        def _put():
            try:
                queue.put_nowait(payload)
            except asyncio.QueueFull:
                telemetry.record_drop("smb", "queue_full")

        try:
            loop.call_soon_threadsafe(_put)
        except RuntimeError:
            telemetry.record_drop("smb", "event_loop_closed")

    def _auth_callback(self, smbServer, connData, domain_name, user_name, host_name):
        record_sensor_connection("smb")
        telemetry.record_connection("smb")
        ip = connData.get("ClientIP") or "unknown"
        try:
            port = int(connData.get("ClientPort") or 0)
        except (TypeError, ValueError):
            port = 0
        ntlm_hash = None
        try:
            auth = connData["AUTHENTICATE_MESSAGE"]
            challenge = connData["CHALLENGE_MESSAGE"]["challenge"]
            data = outputToJohnFormat(
                challenge,
                auth["user_name"],
                auth["domain_name"],
                auth["lanman"],
                auth["ntlm"],
            )
            if data:
                ntlm_hash = data.get("hash_string")
        except Exception as exc:
            logger.debug(f"[SMB] NetNTLMv2 material unavailable: {exc}")

        sensor_port = self.bound_port or self.port
        lines = [
            evidence.input_observed(
                protocol="smb",
                engine="impacket",
                event="SMB2 authentication",
                username=user_name or "",
                domain=domain_name or "",
                host=host_name or "unknown",
            ),
            evidence.auth_observed(
                protocol="smb",
                method="ntlmv2",
                username=user_name or "",
                domain=domain_name or "",
                ntlm_material=bool(ntlm_hash),
            ),
        ]
        session_id = str(uuid.uuid4())
        context = evidence.context_line(
            protocol="smb",
            profile=self.profile_name,
            mode="emulated-service",
            interaction="emulated",
            peer_ip=ip,
            peer_port=port,
            sensor_port=sensor_port,
            session_id=session_id,
            engine="impacket",
            share=_share_name(),
            server_name=_server_name(),
        )
        self._enqueue({
            "sensor_type": "smb",
            "attacker_ip": ip,
            "attacker_port": port,
            "sensor_port": sensor_port,
            "session_id": session_id,
            "username": (user_name or "")[:128] or None,
            "domain": (domain_name or "")[:128] or None,
            "ntlm_hash": ntlm_hash[:1024] if ntlm_hash else None,
            "commands": evidence.bound_lines(lines, context=context),
        })

    async def _start_impacket(self):
        root = _share_root()
        logs = Path(settings.DATA_DIR) / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        log_path = logs / "smb.log"
        self._server = SimpleSMBServer(
            listenAddress=self.host,
            listenPort=self.port,
        )
        config = self._server.getServer().getServerConfig()
        config.set("global", "server_name", _server_name())
        config.set("global", "server_os", "Windows Server 2019 17763")
        config.set("global", "server_domain", identity.NETBIOS_DOMAIN)
        config.set("global", "challenge", self.challenge.hex())
        config.set("global", "log_file", str(log_path))
        self._server.getServer().processConfigFile()
        self._server.addShare(
            _share_name(),
            str(root),
            shareComment=str(_smb_estate()["share_comment"]),
            readOnly="no",
        )
        self._server.setSMB2Support(True)
        self._server.setAuthCallback(self._auth_callback)
        self._engine_failed = threading.Event()
        self._engine_error = None
        self._stopping = False
        self._down = asyncio.Event()
        self._loop = asyncio.get_running_loop()
        self._thread = threading.Thread(
            target=self._serve_impacket, name="kraken-smb", daemon=True
        )
        self._thread.start()
        await asyncio.sleep(0.05)
        if self._engine_error or not self._thread.is_alive():
            reason = self._engine_error or "impacket engine not running"
            self.stop()
            raise RuntimeError(reason)
        telemetry.listener_started("smb")
        logger.info(
            f"[SMB Sensor] Listening on {self.host}:{self.port} "
            f"(SMB2, share={_share_name()})"
        )
        self.ready.set()
        consumer = asyncio.create_task(self._consume())
        try:
            await self._down.wait()
            if self._engine_error:
                raise RuntimeError(self._engine_error)
        finally:
            consumer.cancel()
            await asyncio.gather(consumer, return_exceptions=True)
            self.stop()
            if not self._engine_error:
                telemetry.listener_stopped("smb")

    def _serve_impacket(self):
        failure = None
        try:
            self._server.start()
            if not self._stopping:
                failure = "impacket_engine: stopped unexpectedly"
        except Exception as exc:
            if not self._stopping:
                failure = f"impacket_engine: {type(exc).__name__}: {exc}"[:200]
        finally:
            if failure:
                self._engine_error = failure[:200]
                telemetry.listener_failed("smb", self._engine_error)
                logger.error(f"[SMB Sensor] engine stopped: {failure}")
            self._engine_failed.set()
            self.ready.set()
            loop = self._loop
            down = self._down
            if loop is not None and down is not None and not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(down.set)
                except RuntimeError:
                    pass

    def stop(self):
        self._stopping = True
        if self._server is not None:
            try:
                self._server.stop()
            except Exception:
                pass
            self._server = None
        if self._thread is not None:
            if self._thread.is_alive():
                self._thread.join(timeout=3)
                if self._thread.is_alive():
                    logger.warning("[SMB Sensor] engine thread did not stop within 3s")
            self._thread = None

    async def _handle_raw(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self._clients.add(writer)
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        ip, port = peer[0], peer[1]
        local = writer.get_extra_info("sockname")
        sensor_port = (
            local[1] if isinstance(local, tuple) and len(local) >= 2 else self.port
        )
        session_id = str(uuid.uuid4())
        record_sensor_connection("smb")
        telemetry.record_connection("smb")
        logger.info(f"[SMB] {ip}:{port} — session {session_id}")

        decoy = self._ensure_decoy()
        decoy_sha256 = hashlib.sha256(decoy).hexdigest()
        username = None
        ntlm_hash = None
        log = evidence.EvidenceLog()
        log.add(
            evidence.input_observed(
                protocol="smb",
                engine="raw",
                event="SMB negotiation",
                decoy=self.decoy_name,
                sha256=decoy_sha256,
            )
        )

        try:
            try:
                first = await asyncio.wait_for(
                    reader.read(65536), timeout=self.read_timeout
                )
            except asyncio.TimeoutError:
                first = b""
                log.add(
                    evidence.input_missing(
                        "smb_negotiate_timeout", protocol="smb", engine="raw"
                    )
                )
            except (ConnectionResetError, BrokenPipeError):
                first = b""
                log.add(
                    evidence.input_missing(
                        "smb_negotiate_connection_closed",
                        protocol="smb",
                        engine="raw",
                    )
                )
            if not first and not any("smb_negotiate_" in line for line in log.lines):
                log.add(
                    evidence.input_missing(
                        "smb_negotiate_eof", protocol="smb", engine="raw"
                    )
                )
            if first:
                message_id = 0
                if len(first) >= 32:
                    message_id = struct.unpack_from("<Q", first, 4 + 24)[0]
                log.add(
                    evidence.input_observed(
                        protocol="smb",
                        engine="raw",
                        stage="negotiate",
                        bytes=len(first),
                        message_id=message_id,
                    )
                )
                response = _negotiate_response(message_id)
                writer.write(response)
                await writer.drain()
                log.add(
                    evidence.response_simulated(
                        protocol="smb",
                        engine="raw",
                        stage="negotiate",
                        dialect="0x0202",
                        message_id=message_id,
                        bytes=len(response),
                    )
                )
                try:
                    data = await asyncio.wait_for(
                        reader.read(65536), timeout=self.read_timeout
                    )
                except asyncio.TimeoutError:
                    data = b""
                    log.add(
                        evidence.input_missing(
                            "smb_session_setup_timeout",
                            protocol="smb",
                            engine="raw",
                        )
                    )
                except (ConnectionResetError, BrokenPipeError):
                    data = b""
                    log.add(
                        evidence.input_missing(
                            "smb_session_setup_connection_closed",
                            protocol="smb",
                            engine="raw",
                        )
                    )
                if not data and not any(
                    "smb_session_setup_" in line for line in log.lines
                ):
                    log.add(
                        evidence.input_missing(
                            "smb_session_setup_eof",
                            protocol="smb",
                            engine="raw",
                        )
                    )
                if data:
                    # Fresh per-connection challenge: no static server fingerprint
                    # and no reusable challenge across sessions.
                    challenge = secrets.token_bytes(8)
                    parsed = parse_ntlm_type3(data, challenge)
                    if parsed:
                        username = parsed["username"]
                        ntlm_hash = parsed["ntlm_hash"]
                        log.add(
                            evidence.input_observed(
                                protocol="smb",
                                engine="raw",
                                stage="session_setup",
                                bytes=len(data),
                                ntlm_type3=True,
                                username=username,
                                domain=parsed.get("domain"),
                            )
                        )
                        log.add(
                            evidence.auth_observed(
                                protocol="smb",
                                method="ntlmv2",
                                username=username,
                                domain=parsed.get("domain"),
                                ntlm_material=True,
                            )
                        )
                    else:
                        log.add(
                            evidence.input_observed(
                                protocol="smb",
                                engine="raw",
                                stage="session_setup",
                                bytes=len(data),
                                ntlm_type3=False,
                            )
                        )
                    response = _session_setup_challenge(
                        challenge, message_id + 1, _server_name()
                    )
                    writer.write(response)
                    await writer.drain()
                    log.add(
                        evidence.response_simulated(
                            protocol="smb",
                            engine="raw",
                            stage="session_setup",
                            ntlm_challenge=True,
                            message_id=message_id + 1,
                            bytes=len(response),
                        )
                    )
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            self._clients.discard(writer)
            context = evidence.context_line(
                protocol="smb",
                profile=self.profile_name,
                mode="emulated-raw-negotiation",
                interaction="emulated",
                peer_ip=ip,
                peer_port=port,
                sensor_port=sensor_port,
                session_id=session_id,
                engine="raw",
                decoy=self.decoy_name,
                decoy_sha256=decoy_sha256,
            )
            await _post_ingest({
                "sensor_type": "smb",
                "attacker_ip": ip,
                "attacker_port": port,
                "sensor_port": sensor_port,
                "session_id": session_id,
                "username": username,
                "ntlm_hash": ntlm_hash,
                "commands": log.build(context),
            })

    async def _start_raw(self):
        logger.warning("[SMB Sensor] raw negotiation engine enabled; share interaction disabled")
        server = await asyncio.start_server(self._handle_raw, self.host, self.port)
        self.bound_port = server.sockets[0].getsockname()[1]
        if not self.port:
            self.port = self.bound_port
        telemetry.listener_started("smb")
        logger.info(f"[SMB Sensor] Listening on {self.host}:{self.bound_port} (raw)")
        self.ready.set()
        try:
            await server.serve_forever()
        finally:
            telemetry.listener_stopped("smb")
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

    async def start(self):
        self._queue = asyncio.Queue(maxsize=self.queue_size)
        self._loop = asyncio.get_running_loop()
        engine = settings.SMB_SENSOR_ENGINE.lower()
        if engine != "impacket":
            await self._start_raw()
            return
        if SimpleSMBServer is None:
            reason = (
                "impacket_unavailable: SMB share engine not installed; "
                "profile requests engine=impacket"
            )
            telemetry.listener_failed("smb", reason)
            raise RuntimeError(reason)
        await self._start_impacket()
