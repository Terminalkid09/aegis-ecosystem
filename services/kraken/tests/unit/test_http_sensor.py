import asyncio
import base64
import time

import pytest

from honeypot import identity
from honeypot.sensors.http_sensor import HTTPSensor, _extract_login_credentials


def test_parse_request_captures_method_path_headers_and_body():
    sensor = HTTPSensor()
    raw = (
        "POST /login HTTP/1.1\r\n"
        "Host: portal.acme.local\r\n"
        "User-Agent: Mozilla/5.0\r\n"
        "Content-Length: 13\r\n\r\n"
        "user=admin&x=1"
    )
    method, path, headers, body = sensor._parse_request(raw)
    assert method == "POST"
    assert path == "/login"
    assert headers["Host"] == "portal.acme.local"
    assert body == b"user=admin&x=1"


def test_vhost_returns_portal_instead_of_default_page():
    sensor = HTTPSensor()
    estate = identity.current()
    host = estate["http"]["primary_vhost"]
    status, headers, body = sensor._response("GET", "/", {"Host": host})
    assert status == 200
    assert estate["http"]["title"] in body.decode()
    assert headers["Content-Type"].startswith("text/html")


def test_extract_login_credentials_covers_login_forms():
    form = {"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
    assert _extract_login_credentials("POST", "/login", form, b"user=alice&password=s3cret") == (
        "alice",
        "s3cret",
    )
    assert _extract_login_credentials(
        "POST", "/wp-login.php", {"content-type": form["Content-Type"]}, b"log=bob&pwd=wp-pass"
    ) == ("bob", "wp-pass")
    assert _extract_login_credentials(
        "POST", "/owa/auth.owa", form, b"username=carol&password=owa-pass&destination=/owa/"
    ) == ("carol", "owa-pass")
    assert _extract_login_credentials(
        "POST",
        "/RDWeb/Pages/en-US/login.aspx?ReturnUrl=%2FRDWeb%2F",
        form,
        b"DomainUserName=CORP%5Cerin&UserPass=rd-pass",
    ) == ("CORP\\erin", "rd-pass")
    assert _extract_login_credentials("GET", "/login?username=a&password=b", {}, b"") == (
        None,
        None,
    )
    assert _extract_login_credentials("POST", "/other", form, b"user=a&password=b") == (
        None,
        None,
    )
    assert _extract_login_credentials(
        "POST", "/login", {"Content-Type": "application/json"}, b'{"username":"a"}'
    ) == ("a", None)
    assert _extract_login_credentials(
        "POST", "/login", form, b"user=dave&password="
    ) == ("dave", None)


def test_recon_paths_do_not_all_return_200():
    sensor = HTTPSensor()
    assert sensor._response("GET", "/.env", {})[0] == 404
    assert sensor._response("GET", "/server-status", {})[0] == 403
    assert sensor._response("GET", "/owa/", {})[0] == 200
    assert sensor._response("GET", "/does-not-exist", {})[0] == 404


def test_host_header_is_html_escaped_in_emulated_pages():
    sensor = HTTPSensor()
    payload = "intranet.acme.local<script>alert(1)</script>"
    status, _headers, body = sensor._response("GET", "/login", {"Host": payload})
    assert status == 200
    text = body.decode()
    assert "<script>" not in text
    assert "&lt;script&gt;" in text

    status, _headers, body = sensor._response(
        "GET", "/missing", {"Host": "<img src=x onerror=alert(1)>"}
    )
    assert status == 404
    text = body.decode()
    assert "<img" not in text
    assert "&lt;img" in text


@pytest.mark.asyncio
async def test_read_request_reassembles_fragmented_request_and_body():
    sensor = HTTPSensor()
    chunks = [
        b"POST /login HTTP/1.1\r\nHost: portal.acme.local\r\nContent-Length: 13\r",
        b"\n\r\nuser=admin&x=1",
    ]

    class ChunkReader:
        async def read(self, size):
            return chunks.pop(0) if chunks else b""

    raw, missing = await sensor._read_request(ChunkReader())
    assert missing is None
    assert raw.startswith("POST /login HTTP/1.1\r\n")
    assert raw.endswith("user=admin&x=1")


@pytest.mark.asyncio
async def test_read_request_is_bounded_by_total_timeout():
    sensor = HTTPSensor()
    sensor.read_timeout = 0.05

    class SlowReader:
        def __init__(self):
            self.calls = 0

        async def read(self, size):
            self.calls += 1
            if self.calls == 1:
                return b"GET / HTTP/1.1\r\nHost: x\r"
            await asyncio.sleep(1.0)
            return b"\n\n"

    started = time.monotonic()
    raw, missing = await sensor._read_request(SlowReader())
    assert time.monotonic() - started < 0.5
    assert raw.startswith("GET / HTTP/1.1")
    assert missing is None
def test_parse_request_accepts_bare_lf_headers_and_body():
    sensor = HTTPSensor()
    raw = (
        "POST /login HTTP/1.1\n"
        "Host: portal.acme.local\n"
        "Content-Length: 13\n\n"
        "user=admin&x=1"
    )
    method, path, headers, body = sensor._parse_request(raw)
    assert method == "POST"
    assert path == "/login"
    assert headers["Host"] == "portal.acme.local"
    assert body == b"user=admin&x=1"
def test_extract_basic_authorization_credentials():
    def basic(value: bytes) -> dict[str, str]:
        return {"Authorization": "Basic " + base64.b64encode(value).decode()}

    lowered = basic(b"corp\\alice:basic-pass")["Authorization"].replace("Basic", "basic", 1)
    assert _extract_login_credentials(
        "GET", "/admin", {"authorization": lowered}, b""
    ) == ("corp\\alice", "basic-pass")
    assert _extract_login_credentials(
        "POST", "/api/login", basic(b"bob:basic-pass-2"), b""
    ) == ("bob", "basic-pass-2")
    assert _extract_login_credentials(
        "POST", "/login", basic(b":only-pass"), b""
    ) == (None, "only-pass")
    assert _extract_login_credentials(
        "GET", "/", {"Authorization": "Basic not-base64!!!"}, b""
    ) == (None, None)
    assert _extract_login_credentials(
        "GET", "/", basic(b"nocolon"), b""
    ) == (None, None)
    assert _extract_login_credentials(
        "GET", "/", {"Authorization": "Bearer abcdef"}, b""
    ) == (None, None)
    assert _extract_login_credentials(
        "GET", "/", {"Authorization": "Basic " + "A" * 2049}, b""
    ) == (None, None)


def test_extract_json_login_credentials():
    headers = {"Content-Type": "application/json; charset=utf-8"}
    assert _extract_login_credentials(
        "POST", "/login", headers, b'{"username":"alice","password":"json-pass"}'
    ) == ("alice", "json-pass")
    assert _extract_login_credentials(
        "POST",
        "/api/v1/auth/login/",
        headers,
        b'{"user":"bob","pass":"api-pass","remember":true}',
    ) == ("bob", "api-pass")
    assert _extract_login_credentials(
        "POST",
        "/signin",
        {"Content-Type": "application/vnd.api+json"},
        b'{"email":"carol@acme.local","pwd":"mail-pass"}',
    ) == ("carol@acme.local", "mail-pass")
    assert _extract_login_credentials(
        "POST", "/login", headers, b'{"username":"alice"}'
    ) == ("alice", None)
    assert _extract_login_credentials(
        "POST",
        "/other",
        headers,
        b'{"username":"alice","password":"json-pass"}',
    ) == (None, None)
    assert _extract_login_credentials("POST", "/login", headers, b"not-json") == (None, None)
    assert _extract_login_credentials(
        "POST", "/login", headers, b'["alice","pass"]'
    ) == (None, None)
    long_body = (
        '{"username":"' + "a" * 200 + '","password":"' + "b" * 300 + '"}'
    ).encode()
    assert _extract_login_credentials("POST", "/login", headers, long_body) == (
        "a" * 128,
        "b" * 256,
    )
