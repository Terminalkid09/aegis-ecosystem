import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import httpx
from loguru import logger
from app.core.config import settings
from app.services.profiles import (
    ProfileError,
    apply_profile_settings,
    load_profile,
)
from app.services.scenario import build_sensor
from honeypot import telemetry
from honeypot.sensors.ssh_sensor import _API_BASE, _api_headers


HEALTH_HOST = "127.0.0.1"
HEALTH_PORT = int(os.getenv("SENSOR_HEALTH_PORT", "8000"))


async def _health_handler(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    """Risponde al healthcheck Docker senza toccare le porte esca.

    Il check non deve aprire connessioni verso SSH/HTTP/FTP ecc.: ogni
    connessione a un sensore viene registrata come attacco e riempirebbe il
    SIEM di eventi finti.  Questo listener parla solo con localhost.
    """
    try:
        await asyncio.wait_for(reader.read(1024), timeout=2.0)
    except (asyncio.TimeoutError, ConnectionError):
        pass
    try:
        writer.write(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Content-Length: 2\r\n"
            b"Connection: close\r\n\r\n"
            b"ok"
        )
        await writer.drain()
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def _serve_health() -> None:
    server = await asyncio.start_server(_health_handler, HEALTH_HOST, HEALTH_PORT)
    logger.info(f"[Health] Listening on {HEALTH_HOST}:{HEALTH_PORT}")
    async with server:
        await server.serve_forever()


async def _supervise_listener(name: str, profile, host: str) -> None:
    """Run one sensor listener and keep its state/failure visible (K3)."""
    telemetry.register_sensor(name)
    try:
        sensor = build_sensor(profile, name, host=host)
        await sensor.start()
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        reason = f"{type(exc).__name__}: {exc}"[:200]
        telemetry.listener_failed(name, reason)
        logger.error(f"Sensor listener {name} stopped: {reason}")


def _telemetry_payload(profile_name: str, enabled: list[str]) -> dict:
    return {
        "node_id": os.getenv("SENSOR_NODE_ID", "") or None,
        "profile": profile_name,
        "version": settings.APP_VERSION,
        "enabled": enabled,
        "sensors": telemetry.snapshot(),
    }


async def _heartbeat_loop(
    profile_name: str, enabled: list[str], stop_event: asyncio.Event
) -> None:
    """Periodically report listener/ingest telemetry to the Kraken API."""
    raw = os.getenv("SENSOR_HEARTBEAT_INTERVAL_S", str(settings.SENSOR_HEARTBEAT_INTERVAL_S))
    try:
        interval = max(1.0, float(raw))
    except ValueError:
        interval = float(settings.SENSOR_HEARTBEAT_INTERVAL_S)
    url = f"{_API_BASE}/sensors/telemetry"
    headers = _api_headers()
    async with httpx.AsyncClient(timeout=httpx.Timeout(10.0, connect=5.0)) as client:
        while not stop_event.is_set():
            try:
                resp = await client.post(
                    url,
                    json=_telemetry_payload(profile_name, enabled),
                    headers=headers,
                )
                if resp.status_code >= 300:
                    logger.warning(
                        f"[Telemetry] API rejected report: HTTP {resp.status_code}"
                    )
            except Exception as exc:
                logger.warning(f"[Telemetry] report failed: {type(exc).__name__}")
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass


async def main():
    logger.info("🦑 Kraken Sensors starting up...")
    profile_name = os.getenv("SENSOR_PROFILE", settings.SENSOR_PROFILE)
    try:
        profile = load_profile(profile_name)
    except ProfileError as exc:
        logger.error(f"Invalid sensor profile: {exc}")
        raise SystemExit(2)
    apply_profile_settings(profile)
    bind_host = os.getenv("SENSOR_BIND_HOST", settings.SENSOR_BIND_HOST)
    logger.info(
        "Sensor profile {!r}: {}".format(
            profile.name,
            ", ".join(
                f"{name}:{service.port}"
                for name, service in profile.services.items()
            ),
        )
    )
    # One failed listener (for example a privileged port already in use) must
    # not silence every other protocol. Each task is supervised independently.
    # Only services declared by the profile are built; anything else is refused
    # by build_sensor instead of inheriting an implicit default listener.
    enabled = list(profile.services)
    for name in enabled:
        telemetry.register_sensor(name)
    stop_event = asyncio.Event()
    sensors = [
        _supervise_listener(name, profile, bind_host)
        for name in enabled
    ]
    heartbeat = _heartbeat_loop(profile.name, enabled, stop_event)
    results = await asyncio.gather(
        _serve_health(), heartbeat, *sensors, return_exceptions=True
    )
    for result in results:
        if isinstance(result, Exception):
            logger.error(f"Sensor listener stopped: {result}")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Sensors stopped.")
