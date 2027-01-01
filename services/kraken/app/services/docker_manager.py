import asyncio
from typing import Dict, List, Optional, Tuple

import httpx
from loguru import logger

from app.core.config import settings
from app.services.sample_archive import safe_extract as _safe_extract  # noqa: F401


class SandboxBrokerError(RuntimeError):
    """The sandbox broker is unreachable, timed out, or returned an error."""


class DockerManager:
    """Talk to the sandbox broker; this process never receives the Docker socket."""

    def __init__(self):
        self._active: Dict[str, Tuple[str, asyncio.Task]] = {}
        self._lock = asyncio.Lock()

    async def _request(
        self, method: str, path: str, *, timeout: float = 30.0, **kwargs
    ) -> dict:
        if not settings.SANDBOX_BROKER_URL:
            raise SandboxBrokerError("SANDBOX_BROKER_URL is not configured")
        bounded_timeout = min(max(float(timeout), 0.1), 30.0)
        headers = {}
        if settings.SANDBOX_BROKER_TOKEN:
            headers["Authorization"] = f"Bearer {settings.SANDBOX_BROKER_TOKEN}"
        try:
            async with httpx.AsyncClient(
                base_url=settings.SANDBOX_BROKER_URL.rstrip("/"),
                headers=headers,
                timeout=httpx.Timeout(bounded_timeout, connect=min(bounded_timeout, 2.0)),
            ) as client:
                response = await client.request(method, path, **kwargs)
        except httpx.TimeoutException as exc:
            raise SandboxBrokerError(
                f"Sandbox broker timed out after {bounded_timeout:.1f}s"
            ) from exc
        except httpx.HTTPError as exc:
            raise SandboxBrokerError(
                f"Sandbox broker unreachable: {type(exc).__name__}"
            ) from exc
        if response.status_code >= 400:
            raise SandboxBrokerError(
                f"Sandbox broker returned HTTP {response.status_code}"
            )
        try:
            return response.json()
        except ValueError as exc:
            raise SandboxBrokerError("Sandbox broker returned invalid JSON") from exc

    async def create_sandbox(self, session_id: str) -> Optional[Dict]:
        # The capacity check and registration must be atomic.
        async with self._lock:
            if len(self._active) >= settings.SANDBOX_MAX_CONCURRENT:
                logger.warning("Max concurrent sandboxes reached — rejecting.")
                return None
            try:
                result = await asyncio.wait_for(self._create(session_id), timeout=10.0)
                if result:
                    watchdog_task = asyncio.create_task(self._watchdog(session_id))
                    self._active[session_id] = (result["container_id"], watchdog_task)
                return result
            except asyncio.TimeoutError:
                logger.error(f"Sandbox creation timed out for session {session_id}")
                return None
            except Exception as e:
                logger.error(f"create_sandbox error: {e}")
                return None

    async def _create(self, session_id: str) -> Optional[Dict]:
        return await self._request("POST", "/v1/sandboxes", json={"session_id": session_id})

    async def destroy_sandbox(self, session_id: str):
        async with self._lock:
            entry = self._active.pop(session_id, None)
            if entry is None:
                return
            container_id, watchdog_task = entry
            watchdog_task.cancel()
        await self._destroy(container_id, session_id)

    async def _destroy(self, container_id: str, session_id: str):
        try:
            result = await self._request("DELETE", f"/v1/sandboxes/{container_id}")
            for sample in result.get("samples", []):
                logger.info(
                    f"Malware captured: {sample['filename']} ({sample['sha256']})"
                )
                from app.core.metrics import record_malware_captured
                record_malware_captured(sample["sha256"])
                from app.services.siem import siem_logger
                siem_logger.log_malware({
                    "session_id": session_id,
                    "filename": sample["filename"],
                    "sha256": sample["sha256"],
                    "size": sample["size"],
                    "path": sample["path"],
                })
        except Exception as e:
            logger.error(f"Broker could not destroy {container_id[:12]}: {e}")

    async def exec_command(self, session_id: str, cmd: str) -> str:
        async with self._lock:
            entry = self._active.get(session_id)
            if entry is None:
                return ""
            container_id = entry[0]
        try:
            result = await self._request(
                "POST",
                f"/v1/sandboxes/{container_id}/exec",
                json={"cmd": cmd},
            )
            return result.get("output", "")
        except Exception as e:
            logger.error(f"Sandbox exec failed: {e}")
            return ""

    async def _watchdog(self, session_id: str):
        try:
            await asyncio.sleep(settings.SANDBOX_MAX_LIFETIME)
            await self.destroy_sandbox(session_id)
        except asyncio.CancelledError:
            pass

    async def list_active(self, *, timeout: float = 3.0) -> List[Dict]:
        """Return active sandboxes or raise ``SandboxBrokerError``.

        A dead or timed-out broker must never look like an empty sandbox list.
        """
        result = await self._request("GET", "/v1/sandboxes", timeout=timeout)
        if isinstance(result, list):
            return result
        if isinstance(result, dict) and isinstance(result.get("sandboxes"), list):
            return result["sandboxes"]
        raise SandboxBrokerError("Sandbox broker returned an invalid sandbox list")


docker_manager = DockerManager()
