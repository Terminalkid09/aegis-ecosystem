"""Real FTP engine for the Kraken honeypot.

`pyftpdlib` provides the protocol state machine, passive data channels and the
filesystem operations.  The authorizer deliberately accepts any credentials so
the attempt is captured, while the exposed filesystem is a disposable decoy
tree.  No host path outside ``FTP_ROOT`` is reachable.

Commands and final engine responses are recorded as bounded provenance lines
(``input[observed]`` / ``response[decoy-engine]`` / ``artifact[observed]`` /
``output[decoy-engine]``).  The engine is real, the host and credentials are
decoy: this is not a VM high-interaction profile.
"""
from __future__ import annotations

import asyncio
import errno
import hashlib
import os
import threading
import uuid
from pathlib import Path

from loguru import logger
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer

from app.core.config import settings
from app.services.siem import siem_logger
from honeypot import evidence, identity, telemetry
from honeypot.sensors.ssh_sensor import _post_ingest

QUEUE_MAXSIZE = 1000
MAX_UPLOAD_BYTES = 16 * 1024 * 1024
MAX_ROOT_BYTES = 64 * 1024 * 1024
_UPLOAD_LOCK = threading.Lock()


def _root() -> Path:
    root = Path(settings.DATA_DIR) / "ftp_root"
    root.mkdir(parents=True, exist_ok=True)
    decoys = identity.current()["ftp"]["files"]
    for relative, content in decoys.items():
        path = (root / relative).resolve()
        if root.resolve() not in path.parents and path != root.resolve():
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text(str(content), encoding="utf-8", newline="\r\n")
    return root


class _AnyUserAuthorizer(DummyAuthorizer):
    def __init__(self, home: Path):
        self.home = str(home)

    def validate_authentication(self, username, password, handler):
        handler.kraken_username = username[:128]
        handler.kraken_password = password[:256]
        log = getattr(handler, "kraken_commands", None)
        if log is not None:
            log.add(evidence.auth_simulated("ftp", handler.kraken_username))
        return True

    def has_user(self, username):
        return True

    def get_home_dir(self, username):
        return self.home

    def get_perms(self, username):
        return "elradfmwMT"

    def has_perm(self, username, perm, path=None):
        # The authorizer is intentionally credential-agnostic; every decoy
        # filesystem operation is allowed inside the isolated root.
        return True

    def get_msg_login(self, username):
        return "Login successful."

    def get_msg_quit(self, username):
        return "Goodbye."

    def impersonate_user(self, username, password):
        pass

    def terminate_impersonation(self, username):
        pass


class _QuotaFile:
    """File proxy that enforces per-file and root upload quotas."""

    def __init__(self, file_obj, handler: "_KrakenFTPHandler", initial_size: int):
        self._file = file_obj
        self._handler = handler
        self._pos = initial_size
        self._max_size = initial_size
        self.name = file_obj.name

    @property
    def closed(self):
        return self._file.closed

    def write(self, data):
        chunk_len = len(data)
        if self._pos + chunk_len > MAX_UPLOAD_BYTES:
            raise OSError(errno.EFBIG, "FTP upload size limit exceeded")
        with _UPLOAD_LOCK:
            if self._handler._root_usage() + chunk_len > MAX_ROOT_BYTES:
                raise OSError(errno.EFBIG, "FTP root quota exceeded")
            written = self._file.write(data)
        if written is None:
            written = chunk_len
        self._pos += written
        if self._pos > self._max_size:
            self._max_size = self._pos
        return written

    def writelines(self, lines):
        for data in lines:
            self.write(data)

    def seek(self, offset, whence=0):
        result = self._file.seek(offset, whence)
        self._pos = result
        if result > self._max_size:
            self._max_size = result
        return result

    def __getattr__(self, name):
        return getattr(self._file, name)


class _KrakenFTPHandler(FTPHandler):
    banner = "220 (vsFTPd 3.0.5)"  # replaced from the estate in FTPSensor.start()
    timeout = 300
    auth_failed_timeout = 5

    # Set by FTPSensor.start() before the thread accepts connections.
    ingest_loop: asyncio.AbstractEventLoop | None = None
    ingest_queue: asyncio.Queue | None = None
    kraken_profile: str = "unset"
    kraken_sensor_port: int = 21

    def on_connect(self):
        self.kraken_session_id = str(uuid.uuid4())
        self.kraken_commands = evidence.EvidenceLog()
        self.kraken_username: str | None = None
        self.kraken_password: str | None = None
        self._kraken_last_response: str | None = None
        try:
            telemetry.record_connection("ftp")
        except Exception:  # pragma: no cover - telemetry must never break FTP
            pass

    def respond(self, resp, logfun=logger.debug):
        self._kraken_last_response = str(resp)[:200]
        return super().respond(resp, logfun=logfun)

    def pre_process_command(self, line, cmd, arg):
        masked = (
            f"{cmd} ***"
            if str(cmd).upper() == "PASS"
            else (line or f"{cmd} {arg or ''}")
        )
        self.kraken_commands.add(
            evidence.input_observed(protocol="ftp", command=masked.strip())
        )
        self._kraken_last_response = None
        try:
            return super().pre_process_command(line, cmd, arg)
        finally:
            resp = self._kraken_last_response
            if resp:
                code = resp[:3] if resp[:3].isdigit() else "unknown"
                message = resp[4:] if len(resp) > 4 else ""
                self.kraken_commands.add(
                    evidence.response_engine(
                        protocol="ftp", ftp_code=code, message=message
                    )
                )

    def ftp_USER(self, line):
        self.kraken_username = line[:128]
        super().ftp_USER(line)

    def ftp_PASS(self, line):
        self.kraken_password = line[:256]
        super().ftp_PASS(line)

    def _inside_root(self, file) -> Path | None:
        try:
            root = Path(self.authorizer.home).resolve()
            path = Path(file).resolve()
            if not path.is_relative_to(root):
                return None
            return path
        except Exception:
            return None

    def _root_usage(self) -> int:
        root = Path(self.authorizer.home).resolve()
        total = 0
        try:
            for directory, _dirs, files in os.walk(root):
                for name in files:
                    try:
                        total += os.lstat(os.path.join(directory, name)).st_size
                    except OSError:
                        continue
        except OSError:
            return MAX_ROOT_BYTES
        return total

    def run_as_current_user(self, function, *args, **kwargs):
        result = super().run_as_current_user(function, *args, **kwargs)
        try:
            name = getattr(function, "__name__", "")
            if name == "open" and args:
                mode = args[1] if len(args) > 1 else kwargs.get("mode", "r")
                if not any(flag in str(mode) for flag in ("w", "a", "x", "+")):
                    return result
                path = self._inside_root(args[0])
            elif name == "mkstemp":
                path = self._inside_root(result.name)
            else:
                return result
            if path is None or not hasattr(result, "write"):
                return result
            try:
                initial_size = path.stat().st_size
            except OSError:
                initial_size = 0
            return _QuotaFile(result, self, initial_size)
        except Exception:
            if hasattr(result, "close"):
                try:
                    result.close()
                except OSError:
                    pass
            raise

    def on_incomplete_file_received(self, file):
        try:
            path = self._inside_root(file)
            if path is None or path == Path(self.authorizer.home).resolve():
                return
            if path.is_file() or path.is_symlink():
                path.unlink(missing_ok=True)
        except Exception as exc:
            logger.warning(f"[FTP] incomplete upload cleanup failed: {exc}")

    def on_file_received(self, file):
        try:
            path = self._inside_root(file)
            if path is None:
                return
            size = path.stat().st_size
            if size > MAX_UPLOAD_BYTES:
                logger.warning(f"[FTP] upload exceeds per-file limit: {path.name}")
                return
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            sha256 = digest.hexdigest()
            siem_logger.log_malware({
                "session_id": getattr(self, "kraken_session_id", "unknown"),
                "filename": path.name,
                "sha256": sha256,
                "size": size,
                "path": str(path),
            })
            self.kraken_commands.add(
                evidence.artifact_observed(
                    protocol="ftp",
                    direction="upload",
                    filename=path.name,
                    size=size,
                    sha256=sha256,
                    text=f"STOR {path.name} ({size} bytes, sha256={sha256})",
                )
            )
        except Exception as exc:
            logger.warning(f"[FTP] upload capture failed: {exc}")

    def on_file_sent(self, file):
        try:
            path = self._inside_root(file)
            if path is None:
                return
            size = path.stat().st_size
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            sha256 = digest.hexdigest()
            self.kraken_commands.add(
                evidence.output_decoy(
                    protocol="ftp",
                    event="RETR",
                    filename=path.name,
                    size=size,
                    sha256=sha256,
                    text=f"RETR {path.name} ({size} bytes, sha256={sha256})",
                )
            )
        except Exception as exc:
            logger.warning(f"[FTP] download capture failed: {exc}")

    def _enqueue(self, payload: dict) -> None:
        loop = type(self).ingest_loop
        queue = type(self).ingest_queue
        if loop is None or queue is None or loop.is_closed():
            telemetry.record_drop("ftp", "event_loop_unavailable")
            return

        def _put():
            try:
                queue.put_nowait(payload)
            except asyncio.QueueFull:
                telemetry.record_drop("ftp", "queue_full")

        try:
            loop.call_soon_threadsafe(_put)
        except RuntimeError:
            telemetry.record_drop("ftp", "event_loop_closed")

    def on_disconnect(self):
        session_id = getattr(self, "kraken_session_id", str(uuid.uuid4()))
        peer_ip = getattr(self, "remote_ip", "unknown")
        peer_port = int(getattr(self, "remote_port", 0) or 0)
        sensor_port = int(
            getattr(type(self), "kraken_sensor_port", settings.FTP_SENSOR_PORT)
        )
        log = getattr(self, "kraken_commands", None)
        if log is None:
            log = evidence.EvidenceLog()
        if not log.lines:
            log.add(
                evidence.input_missing("no_ftp_commands_observed", protocol="ftp")
            )
        context = evidence.context_line(
            protocol="ftp",
            profile=getattr(type(self), "kraken_profile", "unset"),
            mode="emulated-service",
            interaction="emulated",
            peer_ip=peer_ip,
            peer_port=peer_port,
            sensor_port=sensor_port,
            session_id=session_id,
            engine="pyftpdlib",
        )
        payload = {
            "sensor_type": "ftp",
            "attacker_ip": peer_ip,
            "attacker_port": peer_port,
            "sensor_port": sensor_port,
            "session_id": session_id,
            "username": getattr(self, "kraken_username", None),
            "password": getattr(self, "kraken_password", None),
            "commands": log.build(context),
        }
        self._enqueue(payload)
        super().on_disconnect()


class FTPSensor:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int | None = None,
        profile_name: str | None = None,
        queue_size: int = QUEUE_MAXSIZE,
    ):
        self.host = host
        self.port = settings.FTP_SENSOR_PORT if port is None else port
        self.profile_name = profile_name
        self.queue_size = max(1, int(queue_size))
        self._server: FTPServer | None = None
        self._thread: threading.Thread | None = None
        self._queue: asyncio.Queue | None = None
        self.bound_port: int | None = None
        self._stopping = False
        self._failed = False

    async def _consume(self):
        assert self._queue is not None
        while True:
            payload = await self._queue.get()
            try:
                await _post_ingest(payload)
            finally:
                self._queue.task_done()

    async def start(self):
        self._queue = asyncio.Queue(maxsize=self.queue_size)
        loop = asyncio.get_running_loop()
        _KrakenFTPHandler.ingest_loop = loop
        _KrakenFTPHandler.ingest_queue = self._queue
        _KrakenFTPHandler.kraken_profile = evidence.resolve_profile(
            self.profile_name
        )

        banner = str(identity.current()["ftp"]["banner"])
        _KrakenFTPHandler.banner = banner
        authorizer = _AnyUserAuthorizer(_root())
        handler = type("KrakenFTPHandler", (_KrakenFTPHandler,), {
            "banner": banner,
            "authorizer": authorizer,
            "passive_ports": range(
                settings.FTP_PASV_MIN_PORT, settings.FTP_PASV_MAX_PORT + 1
            ),
            "masquerade_address": settings.FTP_PASV_ADVERTISE_HOST or None,
            "permit_foreign_addresses": True,
            "use_sendfile": False,
        })
        self._server = FTPServer((self.host, self.port), handler)
        sock = self._server.socket
        self.bound_port = sock.getsockname()[1]
        if not self.port:
            self.port = self.bound_port
        _KrakenFTPHandler.kraken_sensor_port = self.bound_port
        self._stopping = False
        self._failed = False
        self._thread = threading.Thread(
            target=self._serve,
            name="kraken-ftp",
            daemon=True,
        )
        self._thread.start()
        telemetry.listener_started("ftp")
        logger.info(f"[FTP Sensor] Listening on {self.host}:{self.bound_port} (pyftpdlib)")
        consumer = asyncio.create_task(self._consume())
        try:
            await asyncio.Event().wait()
        finally:
            self._stopping = True
            consumer.cancel()
            await asyncio.gather(consumer, return_exceptions=True)
            if self._server is not None:
                self._server.close_all()
            if self._thread is not None:
                self._thread.join(timeout=3)
                if self._thread.is_alive():
                    logger.warning("[FTP Sensor] engine thread did not stop within 3s")
            if not self._failed:
                telemetry.listener_stopped("ftp")

    def _serve(self):
        try:
            self._server.serve_forever(timeout=0.5, blocking=True, handle_exit=False)
            if not self._stopping:
                self._failed = True
                reason = "engine stopped unexpectedly"
                telemetry.listener_failed("ftp", reason)
                logger.error(f"[FTP Sensor] {reason}")
        except Exception as exc:
            if not self._stopping:
                self._failed = True
                reason = f"engine: {type(exc).__name__}: {exc}"[:200]
                telemetry.listener_failed("ftp", reason)
                logger.error(f"[FTP Sensor] engine stopped: {reason}")
