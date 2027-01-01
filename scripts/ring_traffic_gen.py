#!/usr/bin/env python3
"""Bounded loopback UDP generator for the continuous capture ring benchmark.

Runs in a disposable sidecar sharing the agent network namespace so the
generator is outside the agent container cgroup. Local loopback only.
"""
from __future__ import annotations

import argparse
import json
import socket
import threading
import time


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rate", type=float, default=200.0, help="datagrams per second")
    parser.add_argument("--seconds", type=float, default=10.0)
    parser.add_argument("--size", type=int, default=512)
    args = parser.parse_args()
    if args.rate <= 0 or args.seconds <= 0 or args.size <= 0:
        raise SystemExit("rate, seconds and size must be positive")

    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 0))
    receiver.settimeout(0.2)
    dst_port = receiver.getsockname()[1]
    stop = threading.Event()
    received = 0

    def drain() -> None:
        nonlocal received
        while not stop.is_set():
            try:
                receiver.recvfrom(2048)
                received += 1
            except socket.timeout:
                continue
            except OSError:
                break

    thread = threading.Thread(target=drain, daemon=True)
    thread.start()
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    body = b"r" * args.size
    sent = 0
    errors: list[str] = []
    started = time.monotonic()
    deadline = started + args.seconds
    interval = 1.0 / args.rate
    next_send = started
    try:
        while time.monotonic() < deadline:
            try:
                sender.sendto(body, ("127.0.0.1", dst_port))
                sent += 1
            except OSError as exc:
                errors.append(str(exc))
            next_send += interval
            delay = next_send - time.monotonic()
            if delay > 0:
                time.sleep(min(delay, 0.05))
            elif delay < -0.5:
                next_send = time.monotonic()
    finally:
        sender.close()
        time.sleep(0.1)
        stop.set()
        receiver.close()
        thread.join(timeout=1)
    print(json.dumps({
        "datagrams_sent": sent,
        "datagrams_received": received,
        "duration_s": round(time.monotonic() - started, 3),
        "rate_per_s": args.rate,
        "size_bytes": args.size,
        "dst_port": dst_port,
        "errors": errors,
    }, sort_keys=True), flush=True)
    return 1 if errors or received == 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
