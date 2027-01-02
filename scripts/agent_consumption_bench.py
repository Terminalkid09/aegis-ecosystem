#!/usr/bin/env python3
"""AUD-29-14 repeatable agent/pipeline consumption benchmark.

Runs an isolated disposable stack (own Compose project and loopback ports),
enrolls one real Linux agent built from the current tree, then measures:

  warm-up (excluded) -> 30 s idle baseline -> 60 s load phase (500 real
  loopback TCP flows at 10 flows/s, 6 s hold, RST close) -> settle.

Per-container CPU, memory, IO and network are collected from cgroup v2 and
``/sys/class/net`` inside the container; raw samples and a summary are saved
under the output directory. No live/soak stack is used. Cleanup removes
containers, networks, volumes and the temporary runtime directory.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import flow_e2e  # noqa: E402

ROOT = flow_e2e.ROOT
MEASURED_SERVICES = ["aegis-agent", "aegis-brain", "postgres", "redis"]


def stats_script() -> str:
    return (
        "cpu=''; mem=''; mmax=''; io=''; erx=''; etx=''; lrx=''; ltx=''; "
        "utime=''; stime=''; rss=''; hwm=''; threads=''; "
        "while IFS=' ' read -r k v; do [ \"$k\" = \"usage_usec\" ] && cpu=\"$v\"; done < /sys/fs/cgroup/cpu.stat 2>/dev/null || true; "
        "IFS= read -r mem < /sys/fs/cgroup/memory.current 2>/dev/null || true; "
        "IFS= read -r mmax < /sys/fs/cgroup/memory.max 2>/dev/null || true; "
        "while IFS= read -r line; do io=\"${io}${line};\"; done < /sys/fs/cgroup/io.stat 2>/dev/null || true; "
        "IFS= read -r erx < /sys/class/net/eth0/statistics/rx_bytes 2>/dev/null || true; "
        "IFS= read -r etx < /sys/class/net/eth0/statistics/tx_bytes 2>/dev/null || true; "
        "IFS= read -r lrx < /sys/class/net/lo/statistics/rx_bytes 2>/dev/null || true; "
        "IFS= read -r ltx < /sys/class/net/lo/statistics/tx_bytes 2>/dev/null || true; "
        "if IFS= read -r statline < /proc/1/stat 2>/dev/null; then set -- $statline; shift 13; utime=\"${1:-}\"; stime=\"${2:-}\"; fi; "
        "while IFS= read -r line; do case \"$line\" in "
        "VmRSS:*) set -- $line; rss=\"${2:-}\";; "
        "VmHWM:*) set -- $line; hwm=\"${2:-}\";; "
        "Threads:*) set -- $line; threads=\"${2:-}\";; esac; "
        "done < /proc/1/status 2>/dev/null || true; "
        "clk=100; "
        "printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "
        "\"$cpu\" \"$mem\" \"$mmax\" \"$io\" \"$erx\" \"$etx\" \"$lrx\" \"$ltx\" "
        "\"$utime\" \"$stime\" \"$rss\" \"$hwm\" \"$threads\" \"$clk\""
    )


def _integer(value: str):
    value = value.strip()
    return int(value) if value.isdigit() else None


def parse_stats_line(line: str) -> dict:
    fields = line.strip().split("|")
    if len(fields) != 14:
        raise RuntimeError(f"unexpected cgroup output ({len(fields)} fields): {line!r}")
    io_raw = fields[3]
    io_lines = [item for item in io_raw.split(";") if item.strip()]
    io_parsed = {"rbytes": 0, "wbytes": 0, "rios": 0, "wios": 0}
    for item in io_lines:
        for token in item.split()[1:]:
            key, _, val = token.partition("=")
            if key in io_parsed and val.isdigit():
                io_parsed[key] += int(val)
    utime = _integer(fields[8]) or 0
    stime = _integer(fields[9]) or 0
    clk = _integer(fields[13]) or 100
    return {
        "cpu_usage_usec": _integer(fields[0]),
        "memory_current_bytes": _integer(fields[1]),
        "memory_max": fields[2].strip(),
        "io_available": bool(io_lines),
        "io_raw": io_raw,
        "io": io_parsed if io_lines else None,
        "eth0_rx_bytes": _integer(fields[4]),
        "eth0_tx_bytes": _integer(fields[5]),
        "lo_rx_bytes": _integer(fields[6]),
        "lo_tx_bytes": _integer(fields[7]),
        "pid1_cpu_ticks": utime + stime,
        "pid1_clk_tck": clk,
        "pid1_rss_kib": _integer(fields[10]),
        "pid1_hwm_kib": _integer(fields[11]),
        "pid1_threads": _integer(fields[12]),
    }


def docker_exec_stat(container_id: str) -> dict:
    proc = flow_e2e.run(
        ["docker", "exec", container_id, "sh", "-c", stats_script()],
        timeout=20,
    )
    line = (proc.stdout or "").strip().splitlines()[-1]
    return parse_stats_line(line)


def parse_sampler_lines(text: str, container: str) -> list[dict]:
    samples = []
    for line in (text or "").splitlines():
        fields = line.strip().split("|")
        if len(fields) != 14:
            continue
        utime = _integer(fields[8]) or 0
        stime = _integer(fields[9]) or 0
        samples.append({
            "container": container,
            "cpu_usage_usec": _integer(fields[0]),
            "memory_current_bytes": _integer(fields[1]),
            "eth0_rx_bytes": _integer(fields[4]),
            "eth0_tx_bytes": _integer(fields[5]),
            "lo_rx_bytes": _integer(fields[6]),
            "lo_tx_bytes": _integer(fields[7]),
            "pid1_cpu_ticks": utime + stime,
            "pid1_rss_kib": _integer(fields[10]),
            "pid1_hwm_kib": _integer(fields[11]),
            "pid1_threads": _integer(fields[12]),
        })
    return samples


def start_sampler(container_id: str, container: str, ticks: int) -> subprocess.Popen:
    script = f"i=0; while [ $i -lt {ticks} ]; do {stats_script()}; i=$((i+1)); sleep 2; done"
    return subprocess.Popen(
        ["docker", "exec", container_id, "sh", "-c", script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def phase_metrics(before: dict, after: dict, samples: list[dict], elapsed_s: float, ncpu: int) -> dict:
    cpu_before = before.get("cpu_usage_usec") or 0
    cpu_after = after.get("cpu_usage_usec") or 0
    delta_cpu = max(0, cpu_after - cpu_before)
    one_core = delta_cpu / (elapsed_s * 1_000_000.0) * 100.0 if elapsed_s > 0 else 0.0
    mem_values = [s["memory_current_bytes"] for s in samples if s.get("memory_current_bytes") is not None]
    if before.get("memory_current_bytes") is not None:
        mem_values.append(before["memory_current_bytes"])
    if after.get("memory_current_bytes") is not None:
        mem_values.append(after["memory_current_bytes"])
    peak_mem = max(mem_values) if mem_values else None
    mb = lambda v: round(v / (1024 * 1024), 3) if v is not None else None
    kib_to_mib = lambda v: round(v / 1024, 3) if v is not None else None
    io_available = bool(before.get("io_available") and after.get("io_available"))
    io_metrics = None
    if io_available and before.get("io") and after.get("io"):
        io_metrics = {
            key: max(0, (after["io"].get(key) or 0) - (before["io"].get(key) or 0))
            for key in ("rbytes", "wbytes", "rios", "wios")
        }
    def net_delta(key: str):
        a, b = before.get(key), after.get(key)
        if a is None or b is None:
            return None
        return max(0, b - a)
    clk = before.get("pid1_clk_tck") or after.get("pid1_clk_tck") or 100
    tick_before = before.get("pid1_cpu_ticks") or 0
    tick_after = after.get("pid1_cpu_ticks") or 0
    delta_ticks = max(0, tick_after - tick_before)
    pid1_one_core = delta_ticks / clk / elapsed_s * 100.0 if elapsed_s > 0 and clk else 0.0
    rss_samples = [s["pid1_rss_kib"] for s in samples if s.get("pid1_rss_kib") is not None]
    if before.get("pid1_rss_kib") is not None:
        rss_samples.append(before["pid1_rss_kib"])
    if after.get("pid1_rss_kib") is not None:
        rss_samples.append(after["pid1_rss_kib"])
    rss_peak = max(rss_samples) if rss_samples else None
    threads_samples = [s["pid1_threads"] for s in samples if s.get("pid1_threads") is not None]
    if after.get("pid1_threads") is not None:
        threads_samples.append(after["pid1_threads"])
    return {
        "elapsed_s": round(elapsed_s, 3),
        "cpu_usage_usec_delta": delta_cpu,
        "cpu_one_core_percent": round(one_core, 4),
        "cpu_host_relative_percent": round(one_core / ncpu, 4) if ncpu else None,
        "memory_start_bytes": before.get("memory_current_bytes"),
        "memory_end_bytes": after.get("memory_current_bytes"),
        "memory_peak_sampled_bytes": peak_mem,
        "memory_start_mib": mb(before.get("memory_current_bytes")),
        "memory_end_mib": mb(after.get("memory_current_bytes")),
        "memory_peak_sampled_mib": mb(peak_mem),
        "memory_delta_bytes": (
            (after.get("memory_current_bytes") or 0) - (before.get("memory_current_bytes") or 0)
            if before.get("memory_current_bytes") is not None and after.get("memory_current_bytes") is not None
            else None
        ),
        "memory_max": after.get("memory_max"),
        "pid1": {
            "cpu_ticks_delta": delta_ticks,
            "clk_tck": clk,
            "cpu_one_core_percent": round(pid1_one_core, 4),
            "cpu_host_relative_percent": round(pid1_one_core / ncpu, 4) if ncpu else None,
            "memory_rss_start_kib": before.get("pid1_rss_kib"),
            "memory_rss_end_kib": after.get("pid1_rss_kib"),
            "memory_rss_peak_sampled_kib": rss_peak,
            "memory_rss_start_mib": kib_to_mib(before.get("pid1_rss_kib")),
            "memory_rss_end_mib": kib_to_mib(after.get("pid1_rss_kib")),
            "memory_rss_peak_sampled_mib": kib_to_mib(rss_peak),
            "memory_hwm_end_mib": kib_to_mib(after.get("pid1_hwm_kib")),
            "memory_hwm_end_kib": after.get("pid1_hwm_kib"),
            "threads_start": before.get("pid1_threads"),
            "threads_end": after.get("pid1_threads"),
            "threads_peak": max(threads_samples) if threads_samples else None,
        },
        "io": io_metrics,
        "io_available": io_available,
        "network": {
            "eth0_rx_bytes": net_delta("eth0_rx_bytes"),
            "eth0_tx_bytes": net_delta("eth0_tx_bytes"),
            "lo_rx_bytes": net_delta("lo_rx_bytes"),
            "lo_tx_bytes": net_delta("lo_tx_bytes"),
        },
        "samples": len(samples),
    }


def run_phase(name: str, duration: int, containers: dict, ncpu: int,
              action=None, output_samples: list | None = None) -> tuple[dict, object]:
    before = {svc: docker_exec_stat(containers[svc]) for svc in MEASURED_SERVICES}
    samplers = {svc: start_sampler(containers[svc], svc, max(2, duration // 2 + 1)) for svc in MEASURED_SERVICES}
    wall_start = time.monotonic()
    action_result = action() if action else None
    remaining = duration - (time.monotonic() - wall_start)
    if remaining > 0:
        time.sleep(remaining)
    wall_end = time.monotonic()
    after = {svc: docker_exec_stat(containers[svc]) for svc in MEASURED_SERVICES}
    elapsed = wall_end - wall_start
    all_samples: list[dict] = []
    for svc, proc in samplers.items():
        try:
            out, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
        samples = parse_sampler_lines(out, svc)
        if len(samples) < 2 and err:
            samples = []
        all_samples.extend(samples)
        if output_samples is not None:
            output_samples.extend(samples)
    metrics = {}
    for svc in MEASURED_SERVICES:
        svc_samples = [s for s in all_samples if s["container"] == svc]
        metrics[svc] = phase_metrics(before[svc], after[svc], svc_samples, elapsed, ncpu)
    return {"name": name, "target_duration_s": duration, "elapsed_s": round(elapsed, 3),
            "containers": metrics, "before": before, "after": after}, action_result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--project", default="aegis-par-agents-network")
    parser.add_argument("--brain-image", default="fga2-aegis-brain:latest")
    parser.add_argument("--frontend-image", default="fga2-aegis-frontend:latest")
    parser.add_argument("--warmup-seconds", type=int, default=15)
    parser.add_argument("--baseline-seconds", type=int, default=30)
    parser.add_argument("--load-seconds", type=int, default=60)
    parser.add_argument("--flows", type=int, default=500)
    parser.add_argument("--rate", type=float, default=10.0)
    parser.add_argument("--hold", type=float, default=6.0)
    parser.add_argument("--keep-runtime", action="store_true")
    args = parser.parse_args(argv)

    project = args.project
    checked_at = dt.datetime.now(dt.timezone.utc)
    output_dir = (args.output or (ROOT / ".tmp" / f"apn-consumption-{checked_at.strftime('%Y%m%dT%H%M%SZ')}")).resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        print(f"output directory is not empty: {output_dir}", file=sys.stderr)
        return 2
    runtime = Path(tempfile.mkdtemp(prefix="apn-bench-", dir=str(ROOT / ".tmp")))
    secrets_map = flow_e2e.make_secrets()
    secret_values = list(secrets_map.values())
    compose_file = runtime / "compose.yml"
    env_file = runtime / ".env"
    load_container = f"{project}-bench-load"
    summary: dict = {
        "kind": "agent-consumption-bench",
        "checked_at_utc": checked_at.isoformat(),
        "project": project,
        "command": "python scripts/agent_consumption_bench.py --output " + str(output_dir),
        "commit": None,
        "branch": None,
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpu_count_host_python": os.cpu_count(),
        },
        "protocol": {
            "stack_containers": ["postgres", "redis", "aegis-brain", "aegis-frontend (not measured)", "aegis-agent"],
            "measured_containers": MEASURED_SERVICES,
            "agent_profile": "sensor",
            "agent_os": "linux/amd64 container",
            "agent_config": {"heartbeat_interval_s": 10, "telemetry_interval_s": 10},
            "warmup_seconds": args.warmup_seconds,
            "baseline_seconds": args.baseline_seconds,
            "load_seconds": args.load_seconds,
            "agents": 1,
            "load_flows": args.flows,
            "load_rate_flows_per_s": args.rate,
            "load_hold_seconds": args.hold,
            "load_close": "RST (SO_LINGER 1,0)",
            "load_shape": "real loopback TCP flows with conntrack accounting enabled",
            "load_dispatch_seconds": round(args.flows / args.rate, 3),
            "load_expected_end_seconds": round(args.flows / args.rate + args.hold, 3),
            "sampling": "cgroup v2 cpu.stat usage_usec, memory.current every 2 s (shell builtin sampler, USER_HZ=100), io.stat, /sys/class/net eth0+lo, PID 1 /proc stat/status",
            "agent_metrics": "agent CPU/RAM thresholds use PID 1 (aegis-agent) /proc CPU ticks and VmRSS samples; cgroup container values are reported separately and include page cache, sampler and container overhead",
            "load_generator_placement": "ephemeral python:3.12-slim sidecar sharing the agent network namespace; not inside the agent container cgroup",
            "expected_events_during_load": args.flows,
        },
        "thresholds": {
            "baseline_agent_cpu_one_core_max_percent": 1.0,
            "baseline_agent_memory_max_mib": 60.0,
            "load_agent_cpu_one_core_max_percent": 5.0,
            "load_agent_memory_growth_max_mib": 20.0,
            "load_flows_persisted_exact": args.flows,
            "load_flow_events_all_closed_with_counters": args.flows,
        },
        "does_not_prove": [
            "Not a dedicated quiet-host measurement: Windows 11 dev laptop + Docker Desktop/WSL2, other host processes and the pre-existing live stack may affect scheduling.",
            "One Linux agent container, one deployment, 60 s load at 10 flows/s (500 flows): not the R0 2000 flows/s ceiling, not a 7-day soak, not RSS-flat over hours.",
            "Not Windows ETW/polling agent consumption, not OpenWrt/router, not Kubernetes/HA, not multi-agent scale and not production capacity.",
            "cgroup memory/CPU includes container page cache and exec/sampler overhead; IO is unavailable when cgroup io.stat is empty (Docker Desktop WSL2).",
            "Network counters measure container eth0 and lo bytes; lo counts loopback frames twice internally (rx/tx), not payload throughput.",
            "Battery drain/power consumption is not measured.",
        ],
    }
    logs: dict[str, str] = {}
    started = False
    failure: str | None = None
    baseline_phase = {}
    load_phase = {}
    warmup_phase = {}
    flow_counts = {}
    cleanup_info = {}
    flow_db_delta = {}
    ncpu = 1
    baseline_samples: list[dict] = []
    load_samples: list[dict] = []

    def compose(compose_args: list[str], *, check: bool = True, timeout: int = 240,
                input_text: str | None = None) -> subprocess.CompletedProcess:
        return flow_e2e.run(
            ["docker", "compose", "--env-file", str(env_file), "-f", str(compose_file),
             "-p", project, *compose_args],
            cwd=runtime,
            timeout=timeout,
            check=check,
            input_text=input_text,
        )

    try:
        if not flow_e2e.port_free(flow_e2e.BRAIN_PORT) or not flow_e2e.port_free(flow_e2e.FRONTEND_PORT):
            raise flow_e2e.HarnessError("required benchmark loopback ports are in use")
        if flow_e2e.run(["docker", "ps", "-aq", "--filter", f"name=^{load_container}$"]).stdout.strip():
            raise flow_e2e.HarnessError(f"load sidecar name collision: {load_container}")
        for resource, command in (
            ("containers", ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"]),
            ("networks", ["docker", "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"]),
            ("volumes", ["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"]),
        ):
            if flow_e2e.run(command).stdout.strip():
                raise flow_e2e.HarnessError(f"project {project} has pre-existing {resource}")

        summary["commit"] = flow_e2e.git(["rev-parse", "HEAD"])
        summary["branch"] = flow_e2e.git(["rev-parse", "--abbrev-ref", "HEAD"])
        summary["host"]["docker_server"] = flow_e2e.run(
            ["docker", "version", "--format", "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}"]
        ).stdout.strip()
        summary["host"]["docker_kernel"] = flow_e2e.run(
            ["docker", "info", "--format", "{{.KernelVersion}} | {{.OperatingSystem}}"]
        ).stdout.strip()
        docker_info = flow_e2e.run(
            ["docker", "info", "--format", "NCPU={{.NCPU}} MemTotal={{.MemTotal}}"]
        ).stdout.strip()
        summary["host"]["docker_info"] = docker_info
        for token in docker_info.split():
            if token.startswith("NCPU="):
                ncpu = max(1, int(token.split("=", 1)[1]))
        summary["host"]["ncpu_docker"] = ncpu
        summary["host"]["git_status_short"] = flow_e2e.git(["status", "--short"])
        summary["host"]["dirty_worktree"] = bool(summary["host"]["git_status_short"])

        for label, image in (("brain", args.brain_image), ("frontend", args.frontend_image)):
            summary.setdefault("images", {})[label] = {
                "tag": image,
                "id": flow_e2e.run(["docker", "image", "inspect", image, "--format", "{{.Id}}"]).stdout.strip(),
                "created": flow_e2e.run(["docker", "image", "inspect", image, "--format", "{{.Created}}"]).stdout.strip(),
            }
        local_flows_hash = flow_e2e.hashlib.sha256((ROOT / "aegis-brain/app/api/v1/flows.py").read_bytes()).hexdigest()
        image_flows_hash = flow_e2e.run([
            "docker", "run", "--rm", "--entrypoint", "sha256sum", args.brain_image,
            "/app/app/api/v1/flows.py",
        ]).stdout.split()[0]
        if local_flows_hash != image_flows_hash:
            raise flow_e2e.HarnessError("Brain image flows.py differs from checked-out source")

        agent_bin = runtime / "aegis-agent"
        flow_e2e.run(
            ["go", "build", "-trimpath", "-ldflags", f"-X main.buildVersion={flow_e2e.AGENT_VERSION}",
             "-o", str(agent_bin), "./cmd/aegis-agent"],
            cwd=ROOT / "aegis-agent",
            env={**os.environ, "GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"},
            timeout=240,
        )
        summary["agent_binary"] = {
            "size_bytes": agent_bin.stat().st_size,
            "sha256": flow_e2e.hashlib.sha256(agent_bin.read_bytes()).hexdigest(),
            "build_version": flow_e2e.AGENT_VERSION,
            "goos": "linux", "goarch": "amd64",
        }

        shutil.copy2(ROOT / "scripts/flow_e2e_probe.py", runtime / "flow_e2e_probe.py")
        flow_e2e.write_agent_files(runtime, secrets_map)
        config_path = runtime / "state/config.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config["heartbeat_interval"] = 10
        config["telemetry_interval"] = 10
        config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        # Reuse the compose/traffic mount: the benchmark load generator replaces traffic.py.
        shutil.copy2(ROOT / "scripts/agent_consumption_load.py", runtime / "traffic.py")
        flow_e2e.write_env(runtime, secrets_map)
        flow_e2e.write_compose(runtime, args.brain_image, args.frontend_image)

        compose(["up", "-d", "--wait", "--wait-timeout", "150"], timeout=240)
        started = True
        compose(["exec", "-T", "--user", "aegis", "aegis-brain", "python", "/probe/probe.py", "wait-api"])
        bootstrap_code = (
            "import asyncio, json\nfrom app.admin import _bootstrap\n"
            "s=json.load(open('/probe/secrets.json'))\n"
            "raise SystemExit(asyncio.run(_bootstrap(s['email'], s['password'])))\n"
        )
        compose(["exec", "-T", "--user", "aegis", "aegis-brain", "python", "-"], input_text=bootstrap_code)
        agent_out = compose([
            "exec", "-T", "--user", "aegis", "aegis-brain", "python",
            "/probe/probe.py", "wait-agent", flow_e2e.HOSTNAME,
        ])
        summary["agent"] = json.loads(agent_out.stdout.strip().splitlines()[-1]).get("agent")

        containers = {
            svc: compose(["ps", "-q", svc], timeout=30).stdout.strip().splitlines()[-1]
            for svc in MEASURED_SERVICES
        }
        summary["container_ids"] = containers

        def psql_json(sql: str) -> dict:
            proc = compose([
                "exec", "-T", "postgres", "sh", "-c",
                f'PGPASSWORD="$POSTGRES_PASSWORD" psql -U postgres -d aegis -tAc "{sql}"',
            ])
            return json.loads(proc.stdout.strip().splitlines()[-1])

        def db_flow_counts() -> dict:
            return psql_json(
                "SELECT json_build_object("
                "'total', count(*),"
                "'loopback_conntrack', count(*) FILTER (WHERE src_ip='127.0.0.1' AND dst_ip='127.0.0.1' AND flow_sensor='conntrack'),"
                "'loopback_closed_positive', count(*) FILTER (WHERE src_ip='127.0.0.1' AND dst_ip='127.0.0.1' AND flow_sensor='conntrack' AND flow_state='closed' AND flow_bytes>0)"
                ")::text FROM flow_records"
            )

        def run_sidecar_load(extra_args: list[str], timeout: int = 180) -> dict:
            proc = flow_e2e.run([
                "docker", "run", "--rm", "--name", load_container,
                "--network", f"container:{containers['aegis-agent']}",
                "-v", f"{(runtime / 'traffic.py').as_posix()}:/load.py:ro",
                "python:3.12-slim", "python", "/load.py", *extra_args,
            ], timeout=timeout)
            return json.loads(proc.stdout.strip().splitlines()[-1])

        # Warm-up: 5 short-loopback flows (no metrics), then settle.
        summary["warmup_load"] = run_sidecar_load(["--flows", "5", "--rate", "2", "--hold", "1.0"], timeout=60)
        time.sleep(args.warmup_seconds)
        summary["checks_warmup"] = {
            "warmup_flows_completed": summary["warmup_load"].get("flows_completed") == 5,
        }
        flow_counts["after_warmup"] = db_flow_counts()

        baseline_phase, _ = run_phase(
            "baseline", args.baseline_seconds, containers, ncpu, output_samples=baseline_samples
        )
        flow_counts["after_baseline"] = db_flow_counts()

        def run_load():
            return run_sidecar_load([
                "--flows", str(args.flows), "--rate", str(args.rate), "--hold", str(args.hold)
            ], timeout=180)

        load_phase, load_result = run_phase(
            "load", args.load_seconds, containers, ncpu, action=run_load, output_samples=load_samples
        )
        summary["load_generator"] = load_result
        dst_port = int(load_result.get("dst_port") or 0)
        # Wait for the Brain async consumer to persist the generated flows.
        deadline = time.time() + 30
        persisted = {}
        while time.time() < deadline:
            persisted = psql_json(
                "SELECT json_build_object("
                "'dst_port_flows', count(*),"
                "'closed', count(*) FILTER (WHERE flow_state='closed'),"
                "'positive_bytes', count(*) FILTER (WHERE flow_bytes>0 AND flow_packets>0),"
                "'conntrack', count(*) FILTER (WHERE flow_sensor='conntrack')"
                f")::text FROM flow_records WHERE dst_ip='127.0.0.1' AND dst_port={dst_port}"
            )
            if persisted.get("dst_port_flows", 0) >= args.flows:
                break
            time.sleep(1)
        flow_counts["after_load"] = db_flow_counts()
        flow_counts["load_generated_flows"] = persisted
        flow_db_delta = {"dst_port": dst_port, **persisted}
        summary["flow_counts"] = flow_counts
        summary["flow_db_delta"] = flow_db_delta

        ag_base = baseline_phase["containers"]["aegis-agent"]
        ag_load = load_phase["containers"]["aegis-agent"]
        base_proc = ag_base["pid1"]
        load_proc = ag_load["pid1"]
        baseline_mem_growth = None
        if base_proc.get("memory_rss_end_mib") is not None and load_proc.get("memory_rss_peak_sampled_mib") is not None:
            baseline_mem_growth = round(load_proc["memory_rss_peak_sampled_mib"] - base_proc["memory_rss_end_mib"], 3)
        checks = {
            "warmup_flows_completed": summary["checks_warmup"]["warmup_flows_completed"],
            "load_generator_completed": load_result.get("flows_completed") == args.flows and not load_result.get("flow_errors"),
            "load_generated_flows_persisted": persisted.get("dst_port_flows") == args.flows,
            "load_flows_closed": persisted.get("closed") == args.flows,
            "load_flows_with_counters": persisted.get("positive_bytes") == args.flows,
            "load_flows_conntrack": persisted.get("conntrack") == args.flows,
            "baseline_agent_cpu_within_target": base_proc["cpu_one_core_percent"] <= summary["thresholds"]["baseline_agent_cpu_one_core_max_percent"],
            "baseline_agent_memory_within_target": (base_proc["memory_rss_peak_sampled_mib"] or 1e9) <= summary["thresholds"]["baseline_agent_memory_max_mib"],
            "load_agent_cpu_within_target": load_proc["cpu_one_core_percent"] <= summary["thresholds"]["load_agent_cpu_one_core_max_percent"],
            "load_agent_memory_growth_within_target": baseline_mem_growth is not None and baseline_mem_growth <= summary["thresholds"]["load_agent_memory_growth_max_mib"],
        }
        summary["checks"] = checks
        summary["baseline"] = baseline_phase
        summary["load"] = load_phase
        summary["agent_process"] = {"baseline": base_proc, "load": load_proc, "load_peak_growth_mib": baseline_mem_growth}

        # Load-stack totals over the measured containers (sum of per-container deltas).
        for phase_name, phase in (("baseline", baseline_phase), ("load", load_phase)):
            totals = {
                "cpu_one_core_percent_sum": round(sum(
                    phase["containers"][svc]["cpu_one_core_percent"] for svc in MEASURED_SERVICES
                ), 4),
                "memory_peak_sampled_mib_sum": round(sum(
                    phase["containers"][svc]["memory_peak_sampled_mib"] or 0 for svc in MEASURED_SERVICES
                ), 3),
                "memory_end_mib_sum": round(sum(
                    phase["containers"][svc]["memory_end_mib"] or 0 for svc in MEASURED_SERVICES
                ), 3),
            }
            phase["measured_totals"] = totals

        for svc in ("aegis-agent", "aegis-brain"):
            proc = compose(["logs", "--no-color", svc], check=False, timeout=60)
            logs[svc] = proc.stdout or ""
        all_logs = "\n".join(logs.values())
        secret_leaks = [name for name, value in secrets_map.items() if value and value in all_logs]
        token_file = runtime / "state/token.json"
        if token_file.exists():
            try:
                token = json.loads(token_file.read_text(encoding="utf-8")).get("token")
                if token and len(token) >= 16:
                    secret_values.append(token)
                    if token in all_logs:
                        secret_leaks.append("agent_token")
            except Exception:
                pass
        summary["log_scan"] = {"secret_values_in_logs": secret_leaks}
        checks["no_secrets_in_logs"] = not secret_leaks
        if secret_leaks:
            raise flow_e2e.HarnessError(f"secret values in benchmark logs: {secret_leaks}")

    except Exception as exc:  # noqa: BLE001
        failure = str(exc)
        print(f"CONSUMPTION_BENCH_FAIL: {failure}", file=sys.stderr)
        if started:
            for svc in ("aegis-agent", "aegis-brain"):
                if svc not in logs:
                    proc = compose(["logs", "--no-color", svc], check=False, timeout=60)
                    logs[svc] = proc.stdout or ""
    finally:
        flow_e2e.run(["docker", "rm", "-f", load_container], check=False, timeout=30)
        if started:
            down = compose(["down", "-v", "--remove-orphans"], check=False, timeout=180)
            cleanup_info["compose_down_exit"] = down.returncode
            if down.returncode != 0:
                cleanup_info["compose_down_output"] = flow_e2e.redact(down.stdout or "", secret_values)[-2000:]
        for resource, command in (
            ("residual_containers", ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"]),
            ("residual_networks", ["docker", "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"]),
            ("residual_volumes", ["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"]),
        ):
            cleanup_info[resource] = flow_e2e.run(command, check=False).stdout.strip().split()
        cleanup_info["residual_load_containers"] = flow_e2e.run(
            ["docker", "ps", "-aq", "--filter", f"name=^{load_container}$"], check=False
        ).stdout.strip().split()
        cleanup_info["images_created"] = []
        cleanup_info["ports_released"] = flow_e2e.port_free(flow_e2e.BRAIN_PORT) and flow_e2e.port_free(flow_e2e.FRONTEND_PORT)
        summary["cleanup"] = cleanup_info
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
            summary["passed"] = failure is None and bool(summary.get("checks")) and all(summary["checks"].values())
            summary["failure"] = failure
            summary["cleanup_ok"] = not (
                cleanup_info.get("residual_containers") or cleanup_info.get("residual_networks")
                or cleanup_info.get("residual_volumes") or cleanup_info.get("residual_load_containers")
            ) and cleanup_info.get("compose_down_exit", 0) == 0
            (output_dir / "summary.json").write_text(
                flow_e2e.redact(json.dumps(summary, indent=2, sort_keys=True), secret_values), encoding="utf-8"
            )
            lines = [
                f"checked_at_utc={summary['checked_at_utc']}",
                f"commit={summary.get('commit')}",
                f"branch={summary.get('branch')}",
                f"host_platform={summary['host'].get('platform')}",
                f"docker_server={summary['host'].get('docker_server')}",
                f"docker_kernel={summary['host'].get('docker_kernel')}",
                f"docker_info={summary['host'].get('docker_info')}",
                f"warmup_seconds={args.warmup_seconds}",
                f"baseline_seconds={args.baseline_seconds}",
                f"load_seconds={args.load_seconds}",
                f"agents=1 flows={args.flows} rate={args.rate} hold={args.hold}",
                "command=python scripts/agent_consumption_bench.py --output " + str(output_dir),
                f"passed={summary['passed']} cleanup_ok={summary['cleanup_ok']} failure={failure}",
            ]
            (output_dir / "runtime.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
            for svc, content in logs.items():
                (output_dir / f"{svc}.log").write_text(flow_e2e.redact(content, secret_values), encoding="utf-8")
            if compose_file.exists():
                shutil.copy2(compose_file, output_dir / "compose.yml")
            for phase_name, samples in (("baseline", baseline_samples), ("load", load_samples)):
                with (output_dir / f"samples-{phase_name}.jsonl").open("w", encoding="utf-8") as handle:
                    for sample in samples:
                        handle.write(json.dumps(sample, sort_keys=True) + "\n")
            table_lines = []
            for phase_name, phase in (("baseline", baseline_phase), ("load", load_phase)):
                if not phase:
                    continue
                table_lines.append(f"[{phase_name}] elapsed={phase['elapsed_s']}s")
                table_lines.append("container\tcpu1c%\tcpuhost%\tcg_mem_end_MiB\tcg_mem_peak_MiB\tpid1_cpu1c%\tpid1_rss_end_MiB\tpid1_rss_peak_MiB\teth0_rx_B\teth0_tx_B\tlo_rx_B\tlo_tx_B\tio_r_B\tio_w_B")
                for svc in MEASURED_SERVICES:
                    c = phase["containers"][svc]
                    p = c["pid1"]
                    net = c["network"]
                    io = c.get("io") or {}
                    table_lines.append(
                        f"{svc}\t{c['cpu_one_core_percent']}\t{c['cpu_host_relative_percent']}\t"
                        f"{c['memory_end_mib']}\t{c['memory_peak_sampled_mib']}\t"
                        f"{p['cpu_one_core_percent']}\t{p['memory_rss_end_mib']}\t{p['memory_rss_peak_sampled_mib']}\t"
                        f"{net['eth0_rx_bytes']}\t{net['eth0_tx_bytes']}\t{net['lo_rx_bytes']}\t{net['lo_tx_bytes']}\t"
                        f"{io.get('rbytes')}\t{io.get('wbytes')}"
                    )
                table_lines.append(f"TOTAL\t{phase['measured_totals']['cpu_one_core_percent_sum']}\t\t"
                                   f"{phase['measured_totals']['memory_end_mib_sum']}\t"
                                   f"{phase['measured_totals']['memory_peak_sampled_mib_sum']}\t\t\t\t")
            table_lines.append("checks=" + json.dumps(summary.get("checks", {}), sort_keys=True))
            table_lines.append("flow_db_delta=" + json.dumps(flow_db_delta, sort_keys=True))
            (output_dir / "summary.txt").write_text("\n".join(table_lines) + "\n", encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            print(f"warning: could not write evidence: {exc}", file=sys.stderr)
        if args.keep_runtime:
            print(f"runtime kept at {runtime}", file=sys.stderr)
        else:
            shutil.rmtree(runtime, ignore_errors=True)

    ok = summary.get("passed") is True and summary.get("cleanup_ok") is True
    print(f"CONSUMPTION_BENCH_{'PASS' if ok else 'FAIL'} output={output_dir}")
    if ok:
        print(json.dumps({
            "agent_process": summary.get("agent_process"),
            "baseline_agent_container": baseline_phase["containers"]["aegis-agent"],
            "load_agent_container": load_phase["containers"]["aegis-agent"],
            "baseline_totals": baseline_phase["measured_totals"],
            "load_totals": load_phase["measured_totals"],
            "flow_db_delta": flow_db_delta,
            "checks": summary.get("checks"),
            "cleanup_ok": summary.get("cleanup_ok"),
        }, sort_keys=True))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
