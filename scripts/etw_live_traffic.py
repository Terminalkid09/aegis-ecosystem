#!/usr/bin/env python3
"""Generate loopback TCP/UDP IPv4+IPv6 traffic for the elevated ETW capture.

The test only exercises local loopback sockets; it sends no external traffic
and prints a small JSON summary (packet/round-trip counts, no payloads).
"""
from __future__ import annotations

import json
import socket
import threading
import time


def tcp_echo(family: int, address: str, rounds: int) -> int:
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((address, 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    errors: list[str] = []

    def serve() -> None:
        try:
            conn, _ = srv.accept()
            with conn:
                for _ in range(rounds):
                    data = conn.recv(256)
                    if not data:
                        errors.append("tcp server read empty")
                        break
                    conn.sendall(b"r" * len(data))
        except Exception as exc:  # noqa: BLE001 - keep the probe bounded
            errors.append(f"tcp server: {exc}")
        finally:
            srv.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client = socket.create_connection((address, port), timeout=3)
    client.settimeout(3)
    try:
        for _ in range(rounds):
            client.sendall(b"a" * 64)
            client.recv(256)
    finally:
        client.close()
    thread.join(timeout=3)
    if errors:
        raise RuntimeError("; ".join(errors))
    return rounds * 2


def udp_echo(family: int, address: str, rounds: int) -> int:
    srv = socket.socket(family, socket.SOCK_DGRAM)
    srv.bind((address, 0))
    srv.settimeout(2)
    port = srv.getsockname()[1]
    cli = socket.socket(family, socket.SOCK_DGRAM)
    cli.settimeout(2)
    try:
        for _ in range(rounds):
            cli.sendto(b"u" * 32, (address, port))
            data, peer = srv.recvfrom(128)
            srv.sendto(b"v" * len(data), peer)
            cli.recvfrom(128)
    finally:
        cli.close()
        srv.close()
    return rounds * 2


def main() -> int:
    started = time.time()
    result = {
        "tcp4_events": tcp_echo(socket.AF_INET, "127.0.0.1", 60),
        "tcp6_events": tcp_echo(socket.AF_INET6, "::1", 60),
        "udp4_events": udp_echo(socket.AF_INET, "127.0.0.1", 80),
        "udp6_events": udp_echo(socket.AF_INET6, "::1", 80),
    }
    result["elapsed_ms"] = round((time.time() - started) * 1000.0, 3)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
