import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from loguru import logger
from app.core.config import settings
from app.services.profiles import (
    ProfileError,
    apply_profile_settings,
    load_profile,
)
from app.services.scenario import build_sensor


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
    sensors = [
        build_sensor(profile, name, host=bind_host).start()
        for name in profile.services
    ]
    results = await asyncio.gather(
        _serve_health(), *sensors, return_exceptions=True
    )
    for result in results:
        if isinstance(result, Exception):
            logger.error(f"Sensor listener stopped: {result}")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Sensors stopped.")
