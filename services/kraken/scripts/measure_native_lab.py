"""Measure native lab startup/shutdown and process RSS on one host (Wave 7 K0)."""
from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import psutil

from app.services.lab_runtime import LabRuntime
from app.services.lab_topology import load_template


async def main() -> None:
    process = psutil.Process()
    rss_before = process.memory_info().rss
    runtime = LabRuntime()
    topology = load_template("enterprise-dmz")
    started = time.perf_counter()
    status = await runtime.start(topology)
    start_ms = round((time.perf_counter() - started) * 1000, 1)
    rss_running = process.memory_info().rss
    await asyncio.sleep(0.2)
    rss_idle = process.memory_info().rss
    stopped = time.perf_counter()
    result = await runtime.stop()
    stop_ms = round((time.perf_counter() - stopped) * 1000, 1)
    rss_after = process.memory_info().rss
    print(json.dumps({
        "host": "windows-dev",
        "template": topology.name,
        "hosts": len(topology.hosts),
        "listeners": len(status["listeners"]),
        "start_ms": start_ms,
        "stop_ms": stop_ms,
        "rss_before_bytes": rss_before,
        "rss_running_bytes": rss_running,
        "rss_idle_200ms_bytes": rss_idle,
        "rss_after_stop_bytes": rss_after,
        "rss_delta_running_bytes": rss_running - rss_before,
        "bind_hosts": sorted({l["bind_host"] for l in status["listeners"]}),
        "assertions": result["assertions"],
        "status": result["status"],
    }, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
