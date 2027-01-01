#!/usr/bin/env python3
"""HTTP probe executed inside the disposable Brain container.

Reads disposable credentials from the mounted JSON file, logs in through the
real API, and prints JSON evidence. It never prints passwords or tokens.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("APN_BRAIN_URL", "http://127.0.0.1:8000").rstrip("/")
SECRETS_FILE = os.environ.get("APN_SECRETS_FILE", "/probe/secrets.json")
# The probe runs as a new process for each check. Re-authenticating every time
# exceeded Brain's 10 logins/minute per-IP limit on fast runs (and in polling
# loops such as wait-agent). Cache the session token inside the disposable
# Brain container and validate it against the real /auth/me endpoint before
# reusing it; a missing/expired token falls back to a real login.
TOKEN_CACHE = os.environ.get("APN_PROBE_TOKEN_CACHE", "/tmp/apn-flow-e2e-token")


def _secrets() -> dict:
    with open(SECRETS_FILE, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _request(method: str, path: str, payload: dict | None = None,
             token: str | None = None, timeout: float = 15.0):
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + path, data=data, headers=headers,
                                 method=method)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        body = response.read()
        return response.status, json.loads(body.decode("utf-8"))


def _cached_token_valid(token: str) -> bool:
    req = urllib.request.Request(
        BASE + "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status == 200
    except Exception:  # noqa: BLE001 - invalid/expired cache falls back to login
        return False


def _login() -> str:
    try:
        with open(TOKEN_CACHE, "r", encoding="utf-8") as handle:
            cached = handle.read().strip()
        if cached and _cached_token_valid(cached):
            return cached
    except OSError:
        pass
    creds = _secrets()
    status, body = _request("POST", "/api/v1/auth/login", {
        "email": creds["email"],
        "password": creds["password"],
        "remember": False,
    })
    if status != 200 or not body.get("access_token"):
        raise RuntimeError(f"login failed: status={status}")
    token = body["access_token"]
    try:
        fd = os.open(TOKEN_CACHE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token)
    except OSError:
        pass
    return token


def cmd_wait_api() -> int:
    deadline = time.time() + 90
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(BASE + "/health/live", timeout=3) as response:
                if response.status == 200:
                    print(json.dumps({"ready": True, "url": BASE + "/health/live"}))
                    return 0
        except Exception as exc:  # noqa: BLE001 - keep polling during startup
            last = str(exc)
        time.sleep(1)
    raise RuntimeError(f"API did not become ready: {last}")


def cmd_wait_agent(hostname: str) -> int:
    deadline = time.time() + 60
    last_count = 0
    while time.time() < deadline:
        try:
            token = _login()
            _, agents = _request("GET", "/api/v1/telemetry/agents?include_demo=false&limit=100", token=token)
            last_count = len(agents)
            for agent in agents:
                if agent.get("hostname") != hostname:
                    continue
                if (not agent.get("agent_id") or not agent.get("last_seen")
                        or not agent.get("last_event_at") or not agent.get("last_event_type")):
                    continue
                print(json.dumps({"agent": agent, "listed_agents": last_count}, sort_keys=True))
                return 0
        except Exception as exc:  # noqa: BLE001 - agent enrollment can lag startup
            last_count = -1
            last_error = str(exc)
            time.sleep(1)
            continue
        time.sleep(1)
    raise RuntimeError(f"agent {hostname!r} not visible in /telemetry/agents (listed={last_count})")


def cmd_get_agent(hostname: str) -> int:
    token = _login()
    _, agents = _request("GET", "/api/v1/telemetry/agents?include_demo=false&limit=100", token=token)
    for agent in agents:
        if agent.get("hostname") == hostname:
            print(json.dumps({"agent": agent, "listed_agents": len(agents)}, sort_keys=True))
            return 0
    raise RuntimeError(f"agent {hostname!r} not found in /telemetry/agents")


FLOW_ALLOWED_KEYS = {
    "id", "agent_id", "agent_hostname", "exporter", "flow_id", "timestamp",
    "src_ip", "src_port", "dst_ip", "dst_port", "flow_proto", "direction",
    "flow_state", "flow_bytes", "flow_packets", "owner_process", "dns_qname",
    "flow_sensor", "flow_truncated",
}
FLOW_FORBIDDEN_FRAGMENTS = (
    "payload", "content", "raw", "tls", "body", "packet_data", "header_hex",
)


def cmd_wait_flow(src_port: str, dst_port: str) -> int:
    want_src = int(src_port)
    want_dst = int(dst_port)
    deadline = time.time() + 60
    last_count = 0
    while time.time() < deadline:
        token = _login()
        _, response = _request(
            "GET",
            "/api/v1/flows?hours=1&limit=100&offset=0&flow_sensor=conntrack",
            token=token,
        )
        flows = response.get("flows")
        if not isinstance(flows, list):
            raise RuntimeError(f"unexpected /flows payload: {type(response).__name__}")
        last_count = len(flows)
        for flow in flows:
            if (flow.get("src_ip") == "127.0.0.1" and flow.get("dst_ip") == "127.0.0.1"
                    and flow.get("src_port") == want_src and flow.get("dst_port") == want_dst
                    and flow.get("flow_proto") == "tcp" and flow.get("flow_state") == "closed"):
                extra = sorted(set(flow) - FLOW_ALLOWED_KEYS)
                missing = sorted(FLOW_ALLOWED_KEYS - set(flow))
                forbidden = [
                    key for key in flow
                    if any(fragment in key.lower() for fragment in FLOW_FORBIDDEN_FRAGMENTS)
                ]
                if extra or forbidden:
                    raise RuntimeError(f"unexpected flow fields: extra={extra} forbidden={forbidden}")
                if missing:
                    raise RuntimeError(f"flow record missing contract fields: {missing}")
                if flow.get("flow_sensor") != "conntrack":
                    raise RuntimeError(f"flow_sensor={flow.get('flow_sensor')!r}")
                if flow.get("flow_truncated") is not False:
                    raise RuntimeError(f"flow_truncated={flow.get('flow_truncated')!r}")
                if flow.get("direction") != "unknown":
                    raise RuntimeError(f"loopback direction={flow.get('direction')!r}")
                if not flow.get("flow_id"):
                    raise RuntimeError("flow_id is empty")
                if not isinstance(flow.get("flow_bytes"), int) or flow["flow_bytes"] <= 0:
                    raise RuntimeError(f"flow_bytes={flow.get('flow_bytes')!r}")
                if not isinstance(flow.get("flow_packets"), int) or flow["flow_packets"] <= 0:
                    raise RuntimeError(f"flow_packets={flow.get('flow_packets')!r}")
                owner = flow.get("owner_process")
                if not isinstance(owner, str) or not owner.strip():
                    raise RuntimeError(f"missing owner_process={owner!r} on resolved socket")
                if flow.get("dns_qname") is not None:
                    raise RuntimeError(f"unexpected dns_qname={flow.get('dns_qname')!r}")
                if flow.get("exporter") is not None:
                    raise RuntimeError(f"unexpected exporter={flow.get('exporter')!r}")
                if flow.get("agent_hostname") != os.environ.get("APN_HOSTNAME"):
                    raise RuntimeError(f"agent_hostname={flow.get('agent_hostname')!r}")
                print(json.dumps({
                    "flow": flow,
                    "response": response,
                    "response_keys": sorted(response.keys()),
                    "pagination_contract": {
                        "keys": sorted(response.keys()),
                        "has_total": "total" in response,
                        "has_offset": "offset" in response,
                        "has_next": "next" in response or "next_cursor" in response,
                        "count": response.get("count"),
                        "total": response.get("total"),
                        "offset": response.get("offset"),
                        "limit": response.get("limit"),
                        "returned": len(flows),
                    },
                }, sort_keys=True))
                return 0
        time.sleep(1)
    raise RuntimeError(
        f"flow {want_src}->{want_dst} not found in /api/v1/flows (last response flows={last_count})"
    )


def cmd_wait_dns_flow(src_port: str, dst_port: str, want_qname: str) -> int:
    want_src = int(src_port)
    want_dst = int(dst_port)
    deadline = time.time() + 60
    last_count = 0
    while time.time() < deadline:
        token = _login()
        _, response = _request(
            "GET",
            "/api/v1/flows?hours=1&limit=100&offset=0&flow_sensor=conntrack",
            token=token,
        )
        flows = response.get("flows")
        if not isinstance(flows, list):
            raise RuntimeError(f"unexpected /flows payload: {type(response).__name__}")
        last_count = len(flows)
        for flow in flows:
            if (flow.get("src_port") == want_src and flow.get("dst_port") == want_dst
                    and flow.get("flow_proto") == "tcp" and flow.get("flow_state") == "closed"):
                extra = sorted(set(flow) - FLOW_ALLOWED_KEYS)
                missing = sorted(FLOW_ALLOWED_KEYS - set(flow))
                forbidden = [
                    key for key in flow
                    if any(fragment in key.lower() for fragment in FLOW_FORBIDDEN_FRAGMENTS)
                ]
                if extra or forbidden:
                    raise RuntimeError(f"unexpected flow fields: extra={extra} forbidden={forbidden}")
                if missing:
                    raise RuntimeError(f"flow record missing contract fields: {missing}")
                if flow.get("flow_sensor") != "conntrack":
                    raise RuntimeError(f"flow_sensor={flow.get('flow_sensor')!r}")
                if flow.get("direction") != "outbound":
                    raise RuntimeError(f"dns flow direction={flow.get('direction')!r}")
                if flow.get("dns_qname") != want_qname:
                    raise RuntimeError(f"dns_qname={flow.get('dns_qname')!r}, want {want_qname!r}")
                owner = flow.get("owner_process")
                if not isinstance(owner, str) or not owner.strip():
                    raise RuntimeError(f"missing owner_process={owner!r} on resolved socket")
                for counter in ("flow_bytes", "flow_packets"):
                    value = flow.get(counter)
                    if value is not None and (not isinstance(value, int) or value <= 0):
                        raise RuntimeError(f"invalid {counter}={value!r} on closed DNS flow")
                if flow.get("agent_hostname") != os.environ.get("APN_HOSTNAME"):
                    raise RuntimeError(f"agent_hostname={flow.get('agent_hostname')!r}")
                print(json.dumps({"flow": flow, "response": response}, sort_keys=True))
                return 0
        time.sleep(1)
    raise RuntimeError(
        f"dns flow {want_src}->{want_dst} qname={want_qname!r} not found (flows={last_count})"
    )


def cmd_watch_flow(hostname: str, since_s: str, dst_port: str) -> int:
    since = float(since_s)
    want_dst = int(dst_port)
    token = _login()
    print(json.dumps({"ready": True}), flush=True)
    deadline = time.time() + 60
    while time.time() < deadline:
        _, response = _request(
            "GET",
            "/api/v1/flows?hours=1&limit=100&offset=0&flow_sensor=conntrack",
            token=token,
        )
        for flow in response.get("flows") or []:
            if (flow.get("agent_hostname") != hostname or flow.get("flow_state") != "closed"
                    or flow.get("flow_proto") != "tcp" or flow.get("dst_port") != want_dst):
                continue
            raw = flow.get("timestamp")
            if not isinstance(raw, str):
                continue
            try:
                epoch = dt.datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
            except ValueError:
                continue
            if epoch < since:
                continue
            print(json.dumps({
                "detected_at_epoch": time.time(),
                "flow": flow,
            }, sort_keys=True), flush=True)
            return 0
        time.sleep(0.1)
    raise RuntimeError(f"no new closed flow visible for {hostname!r} since {since}")


def cmd_capture_request(hostname: str, source: str, max_bytes: str, iface: str) -> int:
    token = _login()
    _, agents = _request("GET", "/api/v1/telemetry/agents?include_demo=false&limit=100", token=token)
    agent = next((item for item in agents if item.get("hostname") == hostname), None)
    if not agent:
        raise RuntimeError(f"agent {hostname!r} not found for capture")
    reason = "flow e2e live capture" if source == "live" else "flow e2e ring upload"
    payload = {
        "agent_id": agent["agent_id"], "source": source, "iface": iface,
        "reason": reason, "duration_s": 3, "max_bytes": int(max_bytes),
        "max_packets": 1000,
    }
    status, body = _request("POST", "/api/v1/capture/sessions", payload, token=token)
    print(json.dumps({"status": status, "session": body}, sort_keys=True))
    return 0


def cmd_capture_wait(session_id: str, want_state: str, timeout_s: str = "60") -> int:
    token = _login()
    deadline = time.time() + float(timeout_s)
    last = {}
    while time.time() < deadline:
        _, session = _request("GET", f"/api/v1/capture/sessions/{session_id}", token=token)
        last = session
        state = session.get("state")
        if state == want_state or (want_state == "completed" and state == "failed"):
            print(json.dumps({"session": session, "waited_s": round(float(timeout_s) - max(0.0, deadline - time.time()), 3)}, sort_keys=True))
            return 0
        time.sleep(0.5)
    raise RuntimeError(f"capture session {session_id} stayed {last.get('state')!r}, detail={last.get('detail')!r}")


def cmd_capture_download(session_id: str) -> int:
    token = _login()
    url = BASE + f"/api/v1/capture/sessions/{session_id}/download"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=30) as response:
        body = response.read()
        headers = {key.lower(): value for key, value in response.headers.items()}
    _, session = _request("GET", f"/api/v1/capture/sessions/{session_id}", token=token)
    print(json.dumps({
        "status": 200,
        "bytes": len(body),
        "magic": body[:4].hex(),
        "sha256": hashlib.sha256(body).hexdigest(),
        "content_type": headers.get("content-type"),
        "content_disposition": headers.get("content-disposition"),
        "session_sha256": session.get("file_sha256"),
        "session_bytes": session.get("file_bytes"),
        "session_state": session.get("state"),
        "session_source": session.get("source"),
    }, sort_keys=True))
    return 0


def cmd_capture_stop(session_id: str) -> int:
    token = _login()
    try:
        status, body = _request(
            "POST", f"/api/v1/capture/sessions/{session_id}/stop", None, token=token,
        )
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = raw
        status = exc.code
    print(json.dumps({"status": status, "body": body}, sort_keys=True))
    return 0


def cmd_wait_open_flow(src_port: str, dst_port: str, min_established: str) -> int:
    want_src = int(src_port)
    want_dst = int(dst_port)
    want_count = max(1, int(min_established))
    token = _login()
    deadline = time.time() + 30
    while time.time() < deadline:
        _, response = _request(
            "GET",
            "/api/v1/flows?hours=1&limit=100&offset=0&flow_sensor=conntrack",
            token=token,
        )
        rows = [
            flow for flow in (response.get("flows") or [])
            if (flow.get("src_port") == want_src and flow.get("dst_port") == want_dst
                and flow.get("flow_proto") == "tcp" and flow.get("flow_state") == "established")
        ]
        if len(rows) >= want_count:
            if not rows[0].get("flow_id"):
                raise RuntimeError("established flow has empty flow_id")
            print(json.dumps({
                "established_count": len(rows),
                "flow": rows[0],
                "detected_at_epoch": time.time(),
            }, sort_keys=True))
            return 0
        time.sleep(0.1)
    raise RuntimeError(
        f"expected {want_count} established rows for {want_src}->{want_dst}, found {len(rows)}"
    )


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: flow_e2e_probe.py wait-api | wait-agent <host> | wait-flow <src_port> <dst_port> | wait-dns-flow <src_port> <dst_port> <qname> | watch-flow <host> <since_epoch> <dst_port> | wait-open-flow <src_port> <dst_port> <min_established>", file=sys.stderr)
        return 2
    command = argv[1]
    if command == "wait-api":
        return cmd_wait_api()
    if command == "wait-agent" and len(argv) == 3:
        return cmd_wait_agent(argv[2])
    if command == "get-agent" and len(argv) == 3:
        return cmd_get_agent(argv[2])
    if command == "wait-flow" and len(argv) == 4:
        return cmd_wait_flow(argv[2], argv[3])
    if command == "wait-dns-flow" and len(argv) == 5:
        return cmd_wait_dns_flow(argv[2], argv[3], argv[4])
    if command == "watch-flow" and len(argv) == 5:
        return cmd_watch_flow(argv[2], argv[3], argv[4])
    if command == "wait-open-flow" and len(argv) == 5:
        return cmd_wait_open_flow(argv[2], argv[3], argv[4])
    if command == "capture-request" and len(argv) == 6:
        return cmd_capture_request(argv[2], argv[3], argv[4], argv[5])
    if command == "capture-wait" and len(argv) in (4, 5):
        return cmd_capture_wait(argv[2], argv[3], argv[4] if len(argv) == 5 else "60")
    if command == "capture-download" and len(argv) == 3:
        return cmd_capture_download(argv[2])
    if command == "capture-stop" and len(argv) == 3:
        return cmd_capture_stop(argv[2])
    print("invalid arguments", file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except Exception as exc:  # noqa: BLE001 - command-line probe failure
        print(f"probe failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
