"""HTTP deception with realistic virtual hosts and response profiles.

The listener is still passive (it never proxies or executes code), but it no
longer answers every request with the same ``It works!`` page.  Unknown hosts
get an Apache-style default page, known vhosts get a plausible application and
common reconnaissance paths return the status a real deployment would return.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import html
import json
import urllib.parse
import uuid
from email.utils import formatdate
from typing import Optional

from loguru import logger

from app.core.config import settings
from honeypot import evidence, identity, telemetry
from honeypot.sensors.ssh_sensor import _post_ingest

MAX_REQUEST_BYTES = 8192
_CAPTURE_HEADERS = (
    "Host",
    "User-Agent",
    "X-Forwarded-For",
    "Authorization",
    "Cookie",
    "Referer",
    "Content-Type",
)
LOGIN_PATHS = {
    "/login",
    "/wp-login.php",
    "/owa/auth.owa",
    "/rdweb/pages/en-us/login.aspx",
}
_JSON_LOGIN_SUFFIXES = ("/login", "/signin")
_USERNAME_FIELDS = (
    "username", "user", "log", "email", "login", "domainusername",
)
_PASSWORD_FIELDS = ("password", "pass", "passwd", "pwd", "userpass")
_MAX_BASIC_TOKEN_CHARS = 2048
_MAX_BASIC_DECODED_BYTES = 1024


def _header(headers: dict[str, str], name: str) -> str:
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return ""


def _truncate_credentials(
    username: Optional[str], password: Optional[str]
) -> tuple[Optional[str], Optional[str]]:
    if username is not None:
        username = username[:128] or None
    if password is not None:
        password = password[:256] or None
    return username, password


def _extract_basic_credentials(
    headers: dict[str, str],
) -> tuple[Optional[str], Optional[str]]:
    header = _header(headers, "Authorization").strip()
    if not header:
        return None, None
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None, None
    token = parts[1].strip()
    if not token or len(token) > _MAX_BASIC_TOKEN_CHARS:
        return None, None
    padded = token + "=" * (-len(token) % 4)
    try:
        decoded = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None, None
    if len(decoded) > _MAX_BASIC_DECODED_BYTES:
        return None, None
    text = decoded.decode("utf-8", "replace")
    username, sep, password = text.partition(":")
    if not sep:
        return None, None
    username, password = _truncate_credentials(username, password)
    if username is None and password is None:
        return None, None
    return username, password


def _is_json_login_path(clean_path: str) -> bool:
    normalized = clean_path.rstrip("/") or "/"
    return clean_path in LOGIN_PATHS or normalized.endswith(_JSON_LOGIN_SUFFIXES)


def _extract_login_credentials(
    method: Optional[str],
    path: Optional[str],
    headers: dict[str, str],
    body: bytes,
) -> tuple[Optional[str], Optional[str]]:
    basic = _extract_basic_credentials(headers)
    if basic != (None, None):
        return basic
    if method != "POST" or not path or not body:
        return None, None
    clean_path = path.split("?", 1)[0].lower()
    content_type = _header(headers, "Content-Type").split(";", 1)[0].strip().lower()
    if content_type == "application/json" or content_type.endswith("+json"):
        if not _is_json_login_path(clean_path):
            return None, None
        try:
            payload = json.loads(body.decode("utf-8", "strict"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return None, None
        if not isinstance(payload, dict):
            return None, None
        lowered = {
            str(key).lower(): value
            for key, value in payload.items()
            if isinstance(value, str)
        }
        username = next(
            (lowered[field] for field in _USERNAME_FIELDS if lowered.get(field)),
            None,
        )
        password = next(
            (lowered[field] for field in _PASSWORD_FIELDS if lowered.get(field)),
            None,
        )
        return _truncate_credentials(username, password)
    if clean_path not in LOGIN_PATHS:
        return None, None
    if content_type and content_type != "application/x-www-form-urlencoded":
        return None, None
    try:
        form = urllib.parse.parse_qs(
            body.decode("utf-8", "replace"), keep_blank_values=False
        )
    except ValueError:
        return None, None
    lowered = {str(key).lower(): values for key, values in form.items()}
    username = next(
        (lowered[field][0] for field in _USERNAME_FIELDS if lowered.get(field)),
        None,
    )
    password = next(
        (lowered[field][0] for field in _PASSWORD_FIELDS if lowered.get(field)),
        None,
    )
    return _truncate_credentials(username, password)


def _page(title: str, body: str, extra_head: str = "") -> bytes:
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        "<meta charset=\"utf-8\">\n"
        f"<title>{title}</title>\n{extra_head}"
        "</head>\n<body>\n"
        f"{body}\n"
        "</body>\n</html>\n"
    ).encode("utf-8")


def _default_page() -> bytes:
    return _page(
        "Apache2 Ubuntu Default Page: It works",
        "<h1>Apache2 Ubuntu Default Page</h1>\n"
        "<p>This is the default welcome page used to test the correct "
        "operation of the Apache2 server after installation on Ubuntu systems.</p>\n"
        "<p><b>It works!</b></p>",
    )


def _server_banner() -> str:
    return str(identity.current()["http"]["server_banner"])


def _portal(host: str) -> bytes:
    http_estate = identity.current()["http"]
    safe_host = html.escape(host or "", quote=True)
    secondary = host.lower() == http_estate["secondary_vhost"].lower()
    title = http_estate["portal_title"] if secondary else http_estate["title"]
    safe_title = html.escape(title, quote=True)
    return _page(
        safe_title,
        f"<div class=\"header\"><h1>{safe_title}</h1></div>\n"
        "<p>Internal collaboration portal. Authorized users only.</p>\n"
        "<form method=\"post\" action=\"/login\">\n"
        "  <label>Username <input name=\"username\" autocomplete=\"username\"></label>\n"
        "  <label>Password <input type=\"password\" name=\"password\"></label>\n"
        "  <button type=\"submit\">Sign in</button>\n"
        "</form>\n"
        f"<p class=\"muted\">Server: {safe_host}</p>",
        "<link rel=\"stylesheet\" href=\"/assets/site.css\">\n",
    )


def _owa() -> bytes:
    netbios = html.escape(identity.NETBIOS_DOMAIN, quote=True)
    return _page(
        "Outlook Web App",
        "<div id=\"owa\"><h1>Outlook Web App</h1>\n"
        "<p>Sign in to your mailbox.</p>\n"
        "<form method=\"post\" action=\"/owa/auth.owa\">"
        f"<input name=\"username\" placeholder=\"{netbios}\\user name\">"
        "<input type=\"password\" name=\"password\" placeholder=\"Password\">"
        "<button>Sign in</button></form></div>",
        "<meta name=\"generator\" content=\"Microsoft Exchange Server 2019\">\n",
    )


def _remote() -> bytes:
    netbios = html.escape(identity.NETBIOS_DOMAIN, quote=True)
    return _page(
        "Remote Desktop Web Access",
        "<h1>Remote Desktop Web Access</h1>\n"
        "<p>Use your domain credentials to access published desktops.</p>\n"
        "<form method=\"post\" action=\"/RDWeb/Pages/en-US/login.aspx\">"
        f"<input name=\"DomainUserName\" placeholder=\"{netbios}\\user\">"
        "<input type=\"password\" name=\"UserPass\" placeholder=\"Password\">"
        "<button>Sign in</button></form>",
    )


class HTTPSensor:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int | None = None,
        profile_name: str | None = None,
    ):
        self.host = host
        self.port = settings.HTTP_SENSOR_PORT if port is None else port
        self.profile_name = profile_name
        self.read_timeout = 5.0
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
        telemetry.record_connection("http")
        logger.info(f"[HTTP] {attacker_ip}:{attacker_port} — session {session_id}")

        raw, missing_reason = await self._read_request(reader)

        method, path, headers, body = self._parse_request(raw)
        username, password = _extract_login_credentials(method, path, headers, body)
        status, response_headers, response_body = self._response(
            method, path, headers, server_port=sensor_port
        )
        if isinstance(response_body, str):
            response_body = response_body.encode("utf-8")
        server_banner = _server_banner()
        response_headers = {
            "Server": server_banner,
            "Date": formatdate(usegmt=True),
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "SAMEORIGIN",
            "Content-Length": str(len(response_body)),
            "Connection": "close",
            **response_headers,
        }
        try:
            head = f"HTTP/1.1 {status} {self._reason(status)}\r\n"
            head += "".join(
                f"{key}: {value}\r\n" for key, value in response_headers.items()
            )
            # RFC 9110: HEAD carries the same headers (including Content-Length)
            # as GET but never a message body.  Sending the body here was an
            # easy HTTP fingerprint (curl -I saw unexpected bytes).
            payload = b"" if method == "HEAD" else response_body
            writer.write(head.encode("utf-8") + b"\r\n" + payload)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            self._clients.discard(writer)

        lines = [
            evidence.context_line(
                protocol="http",
                profile=self.profile_name,
                peer_ip=attacker_ip,
                peer_port=attacker_port,
                sensor_port=sensor_port,
                session_id=session_id,
            )
        ]
        if raw:
            request_line = (
                f"{method} {path} HTTP/1.1" if method and path else raw.splitlines()[0][:512]
            )
            lines.append(
                evidence.input_observed(protocol="http", request=request_line)
            )
            header_text = "; ".join(
                f"{name}: {_header(headers, name)[:256]}"
                for name in _CAPTURE_HEADERS
                if _header(headers, name)
            )
            if header_text:
                lines.append(
                    evidence.input_observed(
                        protocol="http", headers=header_text
                    )
                )
            if body:
                lines.append(
                    evidence.input_observed(
                        protocol="http",
                        body_bytes=len(body),
                        body_sample=body[:200].decode("utf-8", "replace"),
                    )
                )
        else:
            lines.append(
                evidence.input_missing(
                    missing_reason or "no_http_request_received", protocol="http"
                )
            )
        if username is not None:
            lines.append(
                evidence.input_observed(
                    protocol="http",
                    login_username=username,
                    login_endpoint=(path or "").split("?", 1)[0][:128],
                )
            )
        lines.append(
            evidence.response_simulated(
                protocol="http",
                status=status,
                bytes=len(response_body),
                server=server_banner,
                executed=False,
            )
        )
        await self._report(
            session_id,
            attacker_ip,
            attacker_port,
            evidence.bound_lines(lines),
            sensor_port=sensor_port,
            username=username,
            password=password,
        )

    async def _read_request(
        self, reader: asyncio.StreamReader
    ) -> tuple[str, Optional[str]]:
        """Read one bounded request, tolerating fragmented TCP segments."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.read_timeout
        data = bytearray()
        missing_reason: Optional[str] = None
        head_end = -1
        content_length = 0
        while len(data) < MAX_REQUEST_BYTES:
            remaining = deadline - loop.time()
            if remaining <= 0:
                if not data:
                    missing_reason = "request_timeout"
                break
            try:
                chunk = await asyncio.wait_for(
                    reader.read(min(4096, MAX_REQUEST_BYTES - len(data))),
                    timeout=remaining,
                )
            except asyncio.TimeoutError:
                if not data:
                    missing_reason = "request_timeout"
                break
            except (ConnectionResetError, BrokenPipeError):
                if not data:
                    missing_reason = "connection_reset"
                break
            if not chunk:
                if not data:
                    missing_reason = "connection_closed_without_request"
                break
            data.extend(chunk)
            if head_end < 0:
                for separator, sep_len in ((b"\r\n\r\n", 4), (b"\n\n", 2)):
                    index = data.find(separator)
                    if index >= 0:
                        head_end = index + sep_len
                        for line in bytes(data[:index]).splitlines()[1:]:
                            key, colon, value = line.partition(b":")
                            if colon and key.strip().lower() == b"content-length":
                                try:
                                    content_length = max(
                                        0, min(int(value.strip()), MAX_REQUEST_BYTES)
                                    )
                                except ValueError:
                                    content_length = 0
                                break
                        break
            if head_end >= 0 and len(data) >= min(
                MAX_REQUEST_BYTES, head_end + content_length
            ):
                break
        return bytes(data).decode(errors="ignore"), missing_reason

    def _parse_request(self, raw: str):
        method = path = None
        headers: dict[str, str] = {}
        body = b""
        if "\r\n\r\n" in raw:
            head, _, body_text = raw.partition("\r\n\r\n")
        else:
            head, _, body_text = raw.partition("\n\n")
        lines = head.splitlines()
        if lines:
            parts = lines[0].split(" ")
            if len(parts) >= 2:
                method, path = parts[0][:16], parts[1][:512]
        for line in lines[1:]:
            key, sep, value = line.partition(":")
            if sep:
                headers[key.strip()] = value.strip()
        body = body_text.encode("utf-8", "ignore")
        return method, path, headers, body

    def _response(
        self,
        method: Optional[str],
        path: Optional[str],
        headers: dict[str, str],
        server_port: int = 80,
    ):
        if not method or not path:
            return 400, {"Content-Type": "text/html"}, _page("400 Bad Request", "<h1>Bad Request</h1>")
        if method not in {"GET", "HEAD", "POST", "OPTIONS"}:
            return 405, {"Content-Type": "text/html", "Allow": "GET, HEAD, POST, OPTIONS"}, _page(
                "405 Method Not Allowed", "<h1>Method Not Allowed</h1>"
            )
        if method == "OPTIONS":
            return 200, {"Allow": "GET, HEAD, POST, OPTIONS", "Content-Length": "0"}, b""

        host = (_header(headers, "Host") or "").split(":", 1)[0].lower()
        clean_path = path.split("?", 1)[0]
        estate = identity.current()
        http_estate = estate["http"]
        ip_host = http_estate["primary_vhost"]
        known_hosts = set(http_estate["vhosts"]) | {ip_host}
        php_version = html.escape(str(http_estate["php_version"]), quote=True)

        if clean_path == "/assets/site.css":
            return 200, {"Content-Type": "text/css; charset=utf-8"}, (
                b"body{font-family:Arial,Helvetica,sans-serif;margin:2rem;color:#222}"
                b".header{border-bottom:1px solid #ccd;padding-bottom:.5rem}"
                b".muted{color:#667;font-size:.85rem}\n"
            )
        if clean_path == "/robots.txt":
            return 200, {"Content-Type": "text/plain; charset=utf-8"}, (
                b"User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /owa/\n"
            )
        if clean_path in {
            "/.env", "/.git/config", "/.git/HEAD", "/.svn/entries",
            "/config.php", "/backup.zip", "/db.sql", "/backup/",
        }:
            return 404, {"Content-Type": "text/html"}, _page(
                "404 Not Found", "<h1>Not Found</h1><p>The requested URL was not found on this server.</p>"
            )
        if clean_path in {"/server-status", "/server-info", "/admin/config.php"}:
            return 403, {"Content-Type": "text/html"}, _page(
                "403 Forbidden", "<h1>Forbidden</h1><p>You don't have permission to access this resource.</p>"
            )
        if clean_path.startswith("/owa"):
            if method == "POST":
                return 401, {
                    "Content-Type": "text/html; charset=utf-8",
                    "X-Powered-By": "ASP.NET",
                    "Set-Cookie": "ASP.NET_SessionId=; path=/; HttpOnly",
                }, _owa()
            return 200, {
                "Content-Type": "text/html; charset=utf-8",
                "X-Powered-By": "ASP.NET",
                "Set-Cookie": f"ASP.NET_SessionId={uuid.uuid4().hex[:24]}; path=/; HttpOnly",
            }, _owa()
        if clean_path.startswith("/RDWeb") or clean_path.startswith("/remote"):
            return 200, {"Content-Type": "text/html; charset=utf-8"}, _remote()
        if clean_path in {"/login", "/admin", "/admin/", "/portal"}:
            if method == "POST" and clean_path == "/login":
                title = html.escape(str(http_estate["title"]), quote=True)
                return 401, {
                    "Content-Type": "text/html; charset=utf-8",
                    "Set-Cookie": f"PHPSESSID={uuid.uuid4().hex[:26]}; path=/; HttpOnly",
                }, _page(
                    title,
                    f"<h1>{title}</h1><p>Invalid username or password. Please try again.</p>"
                    "<p><a href=\"/login\">Back to sign in</a></p>",
                )
            return 200, {
                "Content-Type": "text/html; charset=utf-8",
                "Set-Cookie": f"PHPSESSID={uuid.uuid4().hex[:26]}; path=/; HttpOnly",
            }, _portal(host or ip_host)
        if clean_path == "/phpinfo.php":
            return 200, {
                "Content-Type": "text/html; charset=utf-8",
                "X-Powered-By": f"PHP/{php_version}",
            }, _page(
                "phpinfo()",
                f"<h1>PHP Version {php_version}</h1>"
                f"<table><tr><td>System</td><td>Linux {html.escape(identity.short_hostname('ssh'))} "
                f"{html.escape(identity.KERNEL)}</td></tr>"
                "<tr><td>Server API</td><td>Apache 2.0 Handler</td></tr></table>",
            )
        if clean_path == "/wp-login.php":
            if method == "POST":
                return 401, {"Content-Type": "text/html; charset=utf-8"}, _page(
                    "WordPress &rsaquo; Log In",
                    "<h1>WordPress</h1><p>Unknown username or incorrect password.</p>"
                    "<form method=\"post\" action=\"/wp-login.php\">"
                    "<input name=\"log\" placeholder=\"Username\">"
                    "<input type=\"password\" name=\"pwd\" placeholder=\"Password\">"
                    "<button>Log In</button></form>",
                )
            return 200, {"Content-Type": "text/html; charset=utf-8"}, _page(
                "WordPress &rsaquo; Log In",
                "<h1>WordPress</h1><form method=\"post\" action=\"/wp-login.php\">"
                "<input name=\"log\" placeholder=\"Username\">"
                "<input type=\"password\" name=\"pwd\" placeholder=\"Password\">"
                "<button>Log In</button></form>",
            )
        if clean_path == "/xmlrpc.php":
            return 405, {"Content-Type": "text/plain; charset=utf-8", "Allow": "POST"}, b"XML-RPC server accepts POST requests only.\n"
        if clean_path == "/actuator/health":
            return 404, {"Content-Type": "text/html"}, _page(
                "404 Not Found", "<h1>Not Found</h1><p>The requested URL was not found on this server.</p>"
            )
        if clean_path in {"/", "/index.html", "/index.php"}:
            if host in known_hosts:
                return 200, {
                    "Content-Type": "text/html; charset=utf-8",
                    "Set-Cookie": f"PHPSESSID={uuid.uuid4().hex[:26]}; path=/; HttpOnly",
                    "Cache-Control": "no-store, no-cache, must-revalidate",
                }, _portal(host or ip_host)
            return 200, {"Content-Type": "text/html; charset=utf-8"}, _default_page()
        return 404, {"Content-Type": "text/html"}, _page(
            "404 Not Found",
            "<h1>Not Found</h1><p>The requested URL was not found on this server.</p>"
            f"<hr><address>{html.escape(_server_banner(), quote=True)} Server at "
            f"{html.escape(host or 'localhost', quote=True)} Port {server_port}</address>",
        )

    @staticmethod
    def _reason(status: int) -> str:
        return {
            200: "OK", 400: "Bad Request", 403: "Forbidden",
            404: "Not Found", 405: "Method Not Allowed",
        }.get(status, "OK")

    async def _report(
        self,
        session_id,
        ip,
        port,
        commands,
        sensor_port=None,
        username=None,
        password=None,
    ):
        payload = {
            "sensor_type": "http", "attacker_ip": ip,
            "attacker_port": port, "sensor_port": sensor_port or self.port,
            "session_id": session_id, "commands": commands,
        }
        if username is not None:
            payload["username"] = username
        if password is not None:
            payload["password"] = password
        if username is not None or password is not None:
            payload["credential_success"] = False
        await _post_ingest(payload)

    async def start(self):
        server = await asyncio.start_server(self.handle, self.host, self.port)
        self.bound_port = server.sockets[0].getsockname()[1]
        if not self.port:
            self.port = self.bound_port
        telemetry.listener_started("http")
        logger.info(f"[HTTP Sensor] Listening on {self.host}:{self.bound_port}")
        try:
            await server.serve_forever()
        finally:
            telemetry.listener_stopped("http")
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
