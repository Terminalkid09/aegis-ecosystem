#!/usr/bin/env python3
"""Real loopback TCP flow generator for the AUD-29-14 consumption benchmark.

Each flow connects to one local server, exchanges a small payload, stays alive
for ``--hold`` seconds (longer than the agent's 5 s conntrack refresh so
counters are observed), then closes with RST. It prints one JSON summary.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import socket
import struct
import threading
import time


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--flows", type=int, default=10)
    parser.add_argument("--rate", type=float, default=1.0, help="dispatch flows per second")
    parser.add_argument("--hold", type=float, default=6.0, help="seconds each flow stays open")
    args = parser.parse_args()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(256)
    server.settimeout(0.5)
    dst_port = server.getsockname()[1]
    stop = threading.Event()
    errors: list[str] = []
    errors_lock = threading.Lock()
    accepted = 0
    accepted_lock = threading.Lock()

    def handle(conn: socket.socket) -> None:
        nonlocal accepted
        with conn:
            conn.settimeout(args.hold + 10)
            try:
                data = conn.recv(128)
                if data:
                    conn.sendall(b"b" * 64)
                try:
                    conn.recv(128)
                except Exception:
                    pass
            except Exception as exc:
                with errors_lock:
                    errors.append(f"server: {exc}")

    def accept_loop() -> None:
        nonlocal accepted
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with accepted_lock:
                accepted += 1
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    accept_thread = threading.Thread(target=accept_loop, daemon=True)
    accept_thread.start()

    def one_flow(index: int) -> None:
        client = socket.create_connection(("127.0.0.1", dst_port), timeout=10)
        try:
            client.settimeout(10)
            client.sendall(b"aegis-consumption-bench")
            reply = client.recv(64)
            if len(reply) != 64:
                raise RuntimeError(f"flow {index}: short reply {len(reply)}")
            time.sleep(args.hold)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        finally:
            client.close()

    flows_done = 0
    flow_errors: list[str] = []
    workers = max(4, int(args.rate * (args.hold + 2)) + 8)
    started = time.monotonic()
    dispatch_started = started
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = []
        for i in range(args.flows):
            target = started + i / args.rate
            delay = target - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            futures.append(pool.submit(one_flow, i))
        dispatch_elapsed = time.monotonic() - dispatch_started
        for future in concurrent.futures.as_completed(futures):
            try:
                future.result()
                flows_done += 1
            except Exception as exc:
                flow_errors.append(str(exc))
    done_elapsed = time.monotonic() - started
    stop.set()
    server.close()
    accept_thread.join(timeout=2)
    result = {
        "flows_requested": args.flows,
        "flows_completed": flows_done,
        "flow_errors": flow_errors,
        "server_errors": errors,
        "accepted_connections": accepted,
        "dst_port": dst_port,
        "rate_per_s": args.rate,
        "hold_s": args.hold,
        "workers": workers,
        "dispatch_elapsed_s": round(dispatch_elapsed, 3),
        "done_elapsed_s": round(done_elapsed, 3),
    }
    print(json.dumps(result, sort_keys=True), flush=True)
    return 1 if flow_errors or len(errors) > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
