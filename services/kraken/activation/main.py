"""Internal activation controller for optional Kraken components.

The Kraken app exposes this controller behind an admin-only API. This service
is the only place that starts or stops the heavy optional containers
(sensors, RDP, sandbox broker); sandbox creation stays in the broker.
"""
from __future__ import annotations

import hmac
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Literal

import docker
import docker.errors
from fastapi import Depends, FastAPI, Header, HTTPException
from loguru import logger
from pydantic import BaseModel

INTERNAL_API_KEY = os.getenv("INTERNAL_API_KEY", "")
SANDBOX_MAX_CONCURRENT = int(os.getenv("KRAKEN_SANDBOX_MAX_CONCURRENT", "20"))

# Fixed container names, with env overrides for isolated test stacks.
CONTAINER_NAMES: Dict[str, str] = {
    "sensors": os.getenv("KRAKEN_SENSORS_CONTAINER", "aegis-kraken-sensors"),
    "rdp": os.getenv("KRAKEN_RDP_CONTAINER", "aegis-kraken-rdp"),
    "broker": os.getenv("KRAKEN_BROKER_CONTAINER", "aegis-kraken-broker"),
}
DEFAULT_LIMITS: Dict[str, tuple[int, float]] = {
    "sensors": (512, 0.5),
    "rdp": (1024, 1.0),
    "broker": (512, 0.5),
}
SANDBOX_MEMORY_MB = 128
SANDBOX_CPUS = 0.25
MODE_CONTAINERS = {
    "off": set(),
    "sensors": {"sensors", "rdp"},
    "lab": {"sensors", "rdp", "broker"},
}

_client = None
_activation_lock = threading.Lock()


def get_client():
    global _client
    if _client is None:
        _client = docker.from_env()
    return _client


app = FastAPI(
    title="Kraken Activation Controller",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


class ActivationRequest(BaseModel):
    mode: Literal["off", "sensors", "lab"]


def authorize(x_internal_api_key: str = Header(default="", alias="X-Internal-API-Key")) -> None:
    expected = INTERNAL_API_KEY
    if not expected or not hmac.compare_digest(
        x_internal_api_key.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(status_code=401, detail="Invalid internal API key.")


def _container_states(client) -> Dict[str, str]:
    states: Dict[str, str] = {}
    for key, name in CONTAINER_NAMES.items():
        try:
            container = client.containers.get(name)
            states[key] = "running" if container.status == "running" else "stopped"
        except docker.errors.NotFound:
            states[key] = "missing"
        except Exception as exc:  # Docker daemon unreachable or permission error.
            logger.warning("Activation inspect failed for {}: {}", name, exc)
            states[key] = "unknown"
    return states


def _resource_limits(client) -> Dict[str, Dict[str, float]]:
    limits: Dict[str, Dict[str, float]] = {}
    for key, name in CONTAINER_NAMES.items():
        memory_mb, cpus = DEFAULT_LIMITS[key]
        try:
            container = client.containers.get(name)
            host_config = (container.attrs or {}).get("HostConfig") or {}
            memory = host_config.get("Memory") or 0
            nano_cpus = host_config.get("NanoCpus") or 0
            if memory:
                memory_mb = round(int(memory) / (1024 * 1024))
            if nano_cpus:
                cpus = round(int(nano_cpus) / 1_000_000_000, 2)
        except Exception:
            pass
        limits[key] = {"memory_mb": memory_mb, "cpus": cpus}
    return limits


def _status_payload(client) -> dict:
    states = _container_states(client)
    if states.get("broker") == "running":
        mode = "lab"
    elif states.get("sensors") == "running" or states.get("rdp") == "running":
        mode = "sensors"
    else:
        mode = "off"
    limits = _resource_limits(client)
    sensors_mem = limits["sensors"]["memory_mb"] + limits["rdp"]["memory_mb"]
    sensors_cpus = round(limits["sensors"]["cpus"] + limits["rdp"]["cpus"], 2)
    lab_mem = sensors_mem + limits["broker"]["memory_mb"]
    lab_cpus = round(sensors_cpus + limits["broker"]["cpus"], 2)
    return {
        "mode": mode,
        "available": True,
        "services": [
            {"name": key, "container": CONTAINER_NAMES[key], "state": states[key]}
            for key in ("sensors", "rdp", "broker")
        ],
        "resource_cost": {
            "sensors": {
                "memory_mb": sensors_mem,
                "cpus": sensors_cpus,
                "components": ["sensors", "rdp"],
            },
            "lab": {
                "memory_mb": lab_mem,
                "cpus": lab_cpus,
                "components": ["sensors", "rdp", "broker"],
                "per_sandbox_memory_mb": SANDBOX_MEMORY_MB,
                "per_sandbox_cpus": SANDBOX_CPUS,
                "max_sandboxes": SANDBOX_MAX_CONCURRENT,
            },
        },
    }


def _reload(container) -> None:
    reload = getattr(container, "reload", None)
    if callable(reload):
        reload()


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/status", dependencies=[Depends(authorize)])
def status() -> dict:
    return _status_payload(get_client())


@app.post("/activate", dependencies=[Depends(authorize)])
def activate(payload: ActivationRequest) -> dict:
    client = get_client()
    desired = MODE_CONTAINERS[payload.mode]
    containers = {}
    for key, name in CONTAINER_NAMES.items():
        try:
            containers[key] = client.containers.get(name)
        except docker.errors.NotFound:
            containers[key] = None
        except Exception as exc:
            logger.warning("Activation lookup failed for {}: {}", name, exc)
            raise HTTPException(status_code=503, detail="Docker daemon is unavailable.")

    missing = [key for key in desired if containers.get(key) is None]
    if missing:
        raise HTTPException(
            status_code=409,
            detail=(
                "Activation containers are not created: "
                + ", ".join(missing)
                + ". Run docker compose create first."
            ),
        )

    if not _activation_lock.acquire(blocking=False):
        raise HTTPException(
            status_code=409,
            detail="An activation change is already in progress.",
        )
    try:
        def apply(key: str) -> None:
            container = containers.get(key)
            if container is None:
                return
            if key in desired:
                if container.status != "running":
                    container.start()
                    _reload(container)
            else:
                if container.status == "running":
                    container.stop(timeout=10)
                    _reload(container)

        # Stop/start in parallel: sensors can take several seconds to exit,
        # and a sequential pass used to exceed the Kraken client timeout.
        with ThreadPoolExecutor(max_workers=len(CONTAINER_NAMES)) as pool:
            futures = [pool.submit(apply, key) for key in CONTAINER_NAMES]
            for future in futures:
                future.result()
    except docker.errors.APIError as exc:
        logger.warning("Activation failed: {}", exc)
        raise HTTPException(status_code=503, detail="Docker reported an activation error.")
    except Exception as exc:
        logger.warning("Activation failed: {}", exc)
        raise HTTPException(status_code=503, detail="Docker activation failed.")
    finally:
        _activation_lock.release()

    return _status_payload(client)
