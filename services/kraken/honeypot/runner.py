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
from honeypot import identity, telemetry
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


async def _supervise_listener(
    name: str,
    profile,
    host: str,
    *,
    stop_event: asyncio.Event | None = None,
    restart_delay: float = 1.0,
    max_restart_delay: float = 30.0,
) -> None:
    """Run one sensor listener and keep its state/failure visible (K3).

    A crashed listener is restarted with bounded exponential backoff when the
    runner passes a ``stop_event``.  Without one the function stays single-shot
    (useful for direct tests and one-off runs): the failure stays visible in
    telemetry instead of silently returning.
    """
    telemetry.register_sensor(name)
    delay = max(0.01, float(restart_delay))
    while True:
        try:
            sensor = build_sensor(profile, name, host=host)
            sensor.profile_name = profile.name
            await sensor.start()
            if stop_event is None:
                return
            telemetry.listener_stopped(name)
            logger.warning(f"Sensor listener {name} exited unexpectedly; restarting")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"[:200]
            telemetry.listener_failed(name, reason)
            logger.error(f"Sensor listener {name} stopped: {reason}")
            if stop_event is None:
                return
        if stop_event.is_set():
            return
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=delay)
            return
        except asyncio.TimeoutError:
            pass
        delay = min(max_restart_delay, delay * 2)


def _telemetry_payload(profile_name: str, enabled: list[str]) -> dict:
    return {
        "node_id": os.getenv("SENSOR_NODE_ID", "") or None,
        "profile": profile_name,
        "version": settings.APP_VERSION,
        "enabled": enabled,
        "sensors": telemetry.snapshot(),
    }


def _unsupported_profile_payload(profile_name: str, reason: str) -> dict:
    """Payload that makes an unsupported profile visible in fleet telemetry.

    The closed telemetry schema has no profile-error field; the existing
    ``unknown`` bucket with ``listener_reason`` reports it without a contract
    change, while the known sensors stay explicitly ``not in profile``.
    """
    return {
        "node_id": os.getenv("SENSOR_NODE_ID", "") or None,
        "profile": str(profile_name or "")[:64],
        "version": settings.APP_VERSION,
        "enabled": [],
        "sensors": [
            {
                "sensor": "unknown",
                "listener_up": False,
                "listener_reason": f"unsupported profile: {reason}"[:200],
                "events_dropped": 0,
            }
        ],
    }


async def _report_profile_failure(profile_name: str, reason: str) -> bool:
    """Best-effort telemetry report before exiting on an invalid profile."""
    url = f"{_API_BASE}/sensors/telemetry"
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(1.0, connect=0.5)
        ) as client:
            resp = await client.post(
                url,
                json=_unsupported_profile_payload(profile_name, reason),
                headers=_api_headers(),
            )
            if 200 <= resp.status_code < 300:
                return True
            logger.warning(
                f"[Telemetry] unsupported profile report rejected: HTTP {resp.status_code}"
            )
    except Exception as exc:
        logger.warning(
            f"[Telemetry] unsupported profile report failed: {type(exc).__name__}"
        )
    return False


async def _enrolled_heartbeat(
    client: httpx.AsyncClient, profile_name: str, enabled: list[str]
) -> None:
    """Governed node heartbeat when SENSOR_NODE_ID and SENSOR_KEY are set.

    Fetches the signed desired config with the sensor key, then posts the
    heartbeat with the applied version.  A desired ``profile`` different from
    the running profile is not applied dynamically: the runner reports
    ``applied_version = 0`` so the node shows as degraded instead of silently
    claiming the new config.  The sensor key is never logged.
    """
    node_id = os.getenv("SENSOR_NODE_ID", "").strip()
    sensor_key = os.getenv("SENSOR_KEY", "").strip()
    if not node_id or not sensor_key:
        return None
    base = f"{_API_BASE}/ops/sensors/{node_id}"
    headers = {"X-Sensor-Key": sensor_key}
    config_resp = await client.get(f"{base}/config", headers=headers)
    if config_resp.status_code != 200:
        logger.warning(
            f"[Enrollment] config fetch for {node_id} failed: HTTP {config_resp.status_code}"
        )
        return None
    try:
        raw_config = config_resp.json()
        signed = raw_config if isinstance(raw_config, dict) else {}
        desired_version = int(signed.get("version") or 0)
    except (TypeError, ValueError, AttributeError) as exc:
        logger.warning(
            f"[Enrollment] malformed config for {node_id}: {type(exc).__name__}"
        )
        return None
    desired = signed.get("config") if isinstance(signed.get("config"), dict) else {}
    desired_profile = desired.get("profile")
    if desired_profile and str(desired_profile) != profile_name:
        applied_version = 0
        logger.warning(
            f"[Enrollment] node {node_id} desires profile {desired_profile!r}, "
            f"runner has {profile_name!r}; reporting degraded"
        )
    else:
        applied_version = desired_version
    health = {
        "profile": profile_name,
        "enabled": list(enabled),
        "sensors": {
            item["sensor"]: ("up" if item.get("listener_up") else "down")
            for item in telemetry.snapshot()
        },
    }
    resp = await client.post(
        f"{base}/heartbeat",
        json={"applied_version": applied_version, "health": health},
        headers=headers,
    )
    if resp.status_code >= 300:
        logger.warning(f"[Enrollment] heartbeat for {node_id} failed: HTTP {resp.status_code}")
    return resp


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
                await _enrolled_heartbeat(client, profile_name, enabled)
            except Exception as exc:
                logger.warning(f"[Enrollment] heartbeat failed: {type(exc).__name__}")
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
        await _report_profile_failure(profile_name, str(exc))
        raise SystemExit(2)
    apply_profile_settings(profile)
    if not identity.local_only():
        try:
            await identity.sync_from_api(_API_BASE, _api_headers())
        except identity.EstateError as exc:
            logger.error(f"Decoy estate sync failed: {exc}")
            raise SystemExit(3)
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
        _supervise_listener(name, profile, bind_host, stop_event=stop_event)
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
