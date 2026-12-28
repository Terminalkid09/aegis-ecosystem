"""RDP deception listener: records negotiation attempts and presents a banner.

This is an X.224 banner only: no authentication, no credential relay and no
RDP session.  A Connection Confirm is sent only when valid X.224 Connection
Request bytes were observed; timeouts/resets are recorded as missing input
instead of pretending a negotiation happened.
"""
from __future__ import annotations

import asyncio
import uuid

from loguru import logger

from app.core.config import settings
from app.core.metrics import record_sensor_connection
from honeypot import evidence, telemetry
from honeypot.sensors.ssh_sensor import _post_ingest

# Minimal X.224 Connection Confirm advertising an RDP server. It is a banner,
# not an authentication endpoint: no credentials are accepted.
_X224_CONFIRM = bytes.fromhex("030000130ed0000012340002010800000000000000")


def _parse_x224_request(data: bytes) -> dict:
    """Classify observed bytes without claiming a full RDP handshake."""
    info = {"x224_valid": False, "bytes": len(data)}
    if len(data) < 6:
        return info
    if data[0] != 3 or data[1] != 0:
        return info
    tpkt_length = int.from_bytes(data[2:4], "big")
    info["tpkt_length"] = tpkt_length
    if tpkt_length < 7 or tpkt_length > len(data):
        return info
    if data[5] != 0xE0:
        return info
    info["x224_valid"] = True
    info["x224_type"] = "connection_request"
    if (
        len(data) >= 19
        and data[11] == 0x01
        and data[13:15] == b"\x08\x00"
    ):
        info["requested_protocols"] = hex(
            int.from_bytes(data[15:19], "little")
        )
    return info


class RDPSensor:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int | None = None,
        profile_name: str | None = None,
    ):
        self.host = host
        self.port = settings.RDP_SENSOR_PORT if port is None else port
        self.profile_name = profile_name
        self.read_timeout = 5.0
        self.hold_time = 0.2
        self.bound_port: int | None = None
        self._clients: set[asyncio.StreamWriter] = set()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self._clients.add(writer)
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        ip, port = peer[0], peer[1]
        local = writer.get_extra_info("sockname")
        sensor_port = (
            local[1] if isinstance(local, tuple) and len(local) >= 2 else self.port
        )
        session_id = str(uuid.uuid4())
        record_sensor_connection("rdp")
        telemetry.record_connection("rdp")
        logger.info(f"[RDP] {ip}:{port} — session {session_id}")
        lines = []
        data = b""
        missing = None
        try:
            try:
                data = await asyncio.wait_for(
                    reader.read(4096), timeout=self.read_timeout
                )
                if not data:
                    missing = "connection_closed_without_request"
            except asyncio.TimeoutError:
                missing = "request_timeout"
            except (ConnectionResetError, BrokenPipeError):
                missing = "connection_reset"

            info = _parse_x224_request(data) if data else {}
            if data:
                lines.append(
                    evidence.input_observed(
                        protocol="rdp",
                        **info,
                        hex_sample=data[:32].hex(),
                    )
                )
                if info.get("x224_valid"):
                    try:
                        writer.write(_X224_CONFIRM)
                        await writer.drain()
                        lines.append(
                            evidence.response_simulated(
                                protocol="rdp",
                                event="RDP negotiation (banner only; no authentication relay)",
                                x224="connection_confirm",
                                banner_only=True,
                                auth_relay=False,
                                bytes=len(_X224_CONFIRM),
                            )
                        )
                        # Keep the socket briefly so port scanners see a real
                        # RDP banner; never parse or replay auth material.
                        await asyncio.sleep(self.hold_time)
                    except (ConnectionResetError, BrokenPipeError):
                        lines.append(
                            evidence.response_missing(
                                "write_failed", protocol="rdp"
                            )
                        )
                else:
                    lines.append(
                        evidence.response_missing(
                            "invalid_x224_request_not_confirmed", protocol="rdp"
                        )
                    )
            else:
                lines.append(
                    evidence.input_missing(missing or "no_x224_request", protocol="rdp")
                )
                lines.append(
                    evidence.response_missing(
                        "no_x224_request_no_banner_sent", protocol="rdp"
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
                protocol="rdp",
                profile=self.profile_name,
                mode="emulated-banner",
                interaction="emulated",
                peer_ip=ip,
                peer_port=port,
                sensor_port=sensor_port,
                session_id=session_id,
                engine="x224-banner",
            )
            await _post_ingest({
                "sensor_type": "rdp",
                "attacker_ip": ip,
                "attacker_port": port,
                "sensor_port": sensor_port,
                "session_id": session_id,
                "commands": evidence.bound_lines(lines, context=context),
            })

    async def start(self):
        server = await asyncio.start_server(self.handle, self.host, self.port)
        self.bound_port = server.sockets[0].getsockname()[1]
        if not self.port:
            self.port = self.bound_port
        telemetry.listener_started("rdp")
        logger.info(f"[RDP Sensor] Listening on {self.host}:{self.bound_port}")
        try:
            await server.serve_forever()
        finally:
            telemetry.listener_stopped("rdp")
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
