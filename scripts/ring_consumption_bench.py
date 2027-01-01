#!/usr/bin/env python3
"""Repeatable consumption benchmark for the opt-in continuous pcap ring.

Runs a disposable stack (own Compose project and loopback ports), enrolls one
real Linux sensor agent built from the current tree with
``AEGIS_CAPTURE_CONTINUOUS=true`` (lo, 2 s / 1 MiB segments, 2 MiB total,
3 kept segments), then measures:

  warm-up (excluded) -> 20 s idle baseline -> 60 s load (200 loopback UDP
  datagrams/s of 512 B, captured by the ring).

Agent PID 1 CPU/RSS, cgroup CPU/memory/IO/network and the real ring files are
sampled. The UDP generator runs in a sidecar sharing the agent network
namespace, outside the agent cgroup. No live/soak stack is used; cleanup
removes containers, networks, volumes and the temporary runtime directory.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_consumption_bench as acb  # noqa: E402
import flow_e2e  # noqa: E402

ROOT = flow_e2e.ROOT
MEASURED_SERVICE = "aegis-agent"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--project", default=flow_e2e.DEFAULT_PROJECT)
    parser.add_argument("--brain-image", default="apn-aegis-brain:latest")
    parser.add_argument("--frontend-image", default="apn-aegis-frontend:latest")
    parser.add_argument("--warmup-seconds", type=int, default=10)
    parser.add_argument("--baseline-seconds", type=int, default=20)
    parser.add_argument("--load-seconds", type=int, default=60)
    parser.add_argument("--ring-rate", type=float, default=200.0)
    parser.add_argument("--ring-size", type=int, default=512)
    parser.add_argument("--keep-runtime", action="store_true")
    args = parser.parse_args(argv)

    project = args.project
    checked_at = dt.datetime.now(dt.timezone.utc)
    output_dir = (args.output or (ROOT / ".tmp" / f"apn-ring-consumption-{checked_at.strftime('%Y%m%dT%H%M%SZ')}")).resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        print(f"output directory is not empty: {output_dir}", file=sys.stderr)
        return 2
    runtime = Path(tempfile.mkdtemp(prefix="apn-ring-bench-", dir=str(ROOT / ".tmp")))
    secrets_map = flow_e2e.make_secrets()
    secret_values = list(secrets_map.values())
    compose_file = runtime / "compose.yml"
    env_file = runtime / ".env"
    load_container = f"{project}-ring-load"
    summary: dict = {
        "kind": "ring-consumption-bench",
        "checked_at_utc": checked_at.isoformat(),
        "project": project,
        "command": "python scripts/ring_consumption_bench.py --output " + str(output_dir),
        "commit": None,
        "branch": None,
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpu_count_host_python": os.cpu_count(),
        },
        "protocol": {
            "stack_containers": ["postgres", "redis", "aegis-brain", "aegis-frontend (not measured)", "aegis-agent"],
            "measured_service": MEASURED_SERVICE,
            "agent_profile": "sensor",
            "agent_os": "linux/amd64 container",
            "agent_config": {"heartbeat_interval_s": 10, "telemetry_interval_s": 10},
            "ring_settings": {
                "AEGIS_CAPTURE_CONTINUOUS": "true",
                "AEGIS_CAPTURE_IFACE": "lo",
                "AEGIS_CAPTURE_SEGMENT_SECONDS": "2",
                "AEGIS_CAPTURE_SEGMENT_MB": "1",
                "AEGIS_CAPTURE_TOTAL_MB": "2",
                "AEGIS_CAPTURE_KEEP_SEGMENTS": "3",
            },
            "warmup_seconds": args.warmup_seconds,
            "baseline_seconds": args.baseline_seconds,
            "load_seconds": args.load_seconds,
            "agents": 1,
            "load_datagrams_per_s": args.ring_rate,
            "load_datagram_size_bytes": args.ring_size,
            "load_shape": "real loopback UDP datagrams on 127.0.0.1, captured by the AF_PACKET ring tap",
            "load_generator_placement": "ephemeral python:3.12-slim sidecar sharing the agent network namespace; outside the agent cgroup",
            "sampling": "cgroup v2 cpu.stat usage_usec and memory.current every 2 s; PID 1 /proc stat/status; /sys/class/net; io.stat; ring files inspected on the agent filesystem",
        },
        "thresholds": {
            "load_agent_memory_growth_max_mib": 20.0,
            "ring_files_max_count": 3,
            "ring_total_bytes_max": 2 * 1024 * 1024,
        },
        "does_not_prove": [
            "Not a dedicated quiet-host measurement: Windows 11 dev laptop + Docker Desktop/WSL2, other host processes and the pre-existing live stack may affect scheduling.",
            "Single 60 s loopback UDP load with one agent; not the R6 2000 flows/s ceiling, not a 7-day soak, not RSS-flat over hours, not a production capacity claim.",
            "The load phase includes normal agent work (heartbeat, flow producer, conntrack) plus ring capture; only the idle baseline exposes the ring-running baseline on this stack.",
            "The UDP generator sidecar shares the network namespace but not the agent cgroup; ring writes still consume container overlay filesystem I/O.",
            "Not Windows ETW/polling, OpenWrt/router, Kubernetes/HA, multi-agent or battery drain.",
        ],
    }
    logs: dict[str, str] = {}
    started = False
    failure: str | None = None
    cleanup_info: dict = {}
    baseline_phase: dict = {}
    load_phase: dict = {}
    warmup_traffic: dict = {}
    load_traffic: dict = {}
    load_result: dict = {}
    ring_inspect: dict = {}
    ring_caps: dict = {}
    base_agent: dict = {}
    load_agent: dict = {}
    baseline_samples: list[dict] = []
    load_samples: list[dict] = []
    ncpu = 1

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
        docker_info = flow_e2e.run(["docker", "info", "--format", "NCPU={{.NCPU}} MemTotal={{.MemTotal}}"]).stdout.strip()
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
        shutil.copy2(ROOT / "scripts/ring_traffic_gen.py", runtime / "ring_traffic.py")
        flow_e2e.write_agent_files(runtime, secrets_map)
        config_path = runtime / "state/config.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config["heartbeat_interval"] = 10
        config["telemetry_interval"] = 10
        config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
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
        container_id = compose(["ps", "-q", MEASURED_SERVICE], timeout=30).stdout.strip().splitlines()[-1]
        summary["container_id"] = container_id

        def run_sidecar(rate: float, seconds: float, size: int, timeout: int) -> dict:
            proc = flow_e2e.run([
                "docker", "run", "--rm", "--name", load_container,
                "--network", f"container:{container_id}",
                "-v", f"{(runtime / 'ring_traffic.py').as_posix()}:/traffic.py:ro",
                "python:3.12-slim", "python", "/traffic.py",
                "--rate", str(rate), "--seconds", str(seconds), "--size", str(size),
            ], timeout=timeout)
            return json.loads(proc.stdout.strip().splitlines()[-1])

        def run_agent_phase(name: str, duration: int, action=None, output_samples: list | None = None) -> tuple[dict, object]:
            before = acb.docker_exec_stat(container_id)
            sampler = acb.start_sampler(container_id, MEASURED_SERVICE, max(2, duration // 2 + 1))
            wall_start = time.monotonic()
            action_result = action() if action else None
            remaining = duration - (time.monotonic() - wall_start)
            if remaining > 0:
                time.sleep(remaining)
            wall_end = time.monotonic()
            after = acb.docker_exec_stat(container_id)
            elapsed = wall_end - wall_start
            try:
                out, _ = sampler.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                sampler.kill()
                out, _ = sampler.communicate()
            samples = acb.parse_sampler_lines(out, MEASURED_SERVICE)
            if output_samples is not None:
                output_samples.extend(samples)
            metrics = acb.phase_metrics(before, after, samples, elapsed, ncpu)
            return {"name": name, "target_duration_s": duration, "elapsed_s": round(elapsed, 3),
                    "container": metrics, "before": before, "after": after}, action_result

        def get_agent_now() -> dict:
            out = compose(["exec", "-T", "--user", "aegis", "aegis-brain", "python",
                           "/probe/probe.py", "get-agent", flow_e2e.HOSTNAME])
            return json.loads(out.stdout.strip().splitlines()[-1]).get("agent") or {}

        ring_inspect_script = """import glob, json, os
base = "/state/capture/continuous"
files = sorted(glob.glob(base + "/ring-*.pcap"))
info = []
for path in files:
    with open(path, "rb") as handle:
        head = handle.read(24)
    info.append({"name": os.path.basename(path), "size": os.path.getsize(path), "magic": head[:4].hex()})
print(json.dumps({"dir": base, "count": len(info), "total_bytes": sum(item["size"] for item in info),
                  "files": info}, sort_keys=True))
"""

        def inspect_ring() -> dict:
            out = compose(["exec", "-T", "aegis-agent", "python", "-"], input_text=ring_inspect_script, timeout=30)
            return json.loads(out.stdout.strip().splitlines()[-1])

        # Warm-up: short ring capture so the tap, rotation and first segment exist.
        warmup_traffic = run_sidecar(50.0, 5.0, 256, timeout=60)
        summary["warmup_traffic"] = warmup_traffic
        summary["warmup_ring_before_idle"] = inspect_ring()
        time.sleep(args.warmup_seconds)

        baseline_phase, _ = run_agent_phase(
            "baseline", args.baseline_seconds, output_samples=baseline_samples
        )
        summary["baseline_ring_idle"] = inspect_ring()

        def run_load():
            return run_sidecar(args.ring_rate, args.load_seconds, args.ring_size, timeout=args.load_seconds + 60)

        load_phase, load_result = run_agent_phase(
            "load", args.load_seconds, action=run_load, output_samples=load_samples
        )
        load_traffic = load_result
        summary["load_traffic"] = load_result
        # Give the 10 s heartbeat one beat to persist the latest ring counters.
        deadline = time.time() + 15
        last_agent = {}
        while time.time() < deadline:
            last_agent = get_agent_now()
            caps = last_agent.get("capabilities") or {}
            if caps.get("capture_continuous_state") == "running" and int(caps.get("capture_continuous_packets") or 0) > 0:
                break
            time.sleep(1)
        ring_caps = {
            key: (last_agent.get("capabilities") or {}).get(key)
            for key in (
                "capture_continuous", "capture_continuous_state", "capture_continuous_reason",
                "capture_continuous_segments", "capture_continuous_bytes",
                "capture_continuous_packets", "capture_continuous_dropped",
            )
        }
        ring_inspect = inspect_ring()
        summary["ring_capabilities"] = ring_caps
        summary["ring_files_after_load"] = ring_inspect

        base_agent = baseline_phase["container"]["pid1"]
        load_agent = load_phase["container"]["pid1"]
        memory_growth = None
        if base_agent.get("memory_rss_end_mib") is not None and load_agent.get("memory_rss_peak_sampled_mib") is not None:
            memory_growth = round(load_agent["memory_rss_peak_sampled_mib"] - base_agent["memory_rss_end_mib"], 3)
        checks = {
            "warmup_traffic_completed": warmup_traffic.get("datagrams_received", 0) > 0 and not warmup_traffic.get("errors"),
            "load_traffic_completed": (
                load_result.get("datagrams_sent", 0) > 0
                and load_result.get("datagrams_received", 0) > 0
                and not load_result.get("errors")
            ),
            "baseline_agent_cpu_measured": base_agent.get("cpu_one_core_percent") is not None,
            "load_agent_memory_growth_within_target": (
                memory_growth is not None and memory_growth <= summary["thresholds"]["load_agent_memory_growth_max_mib"]
            ),
            "ring_state_running_after_load": ring_caps.get("capture_continuous_state") == "running",
            "ring_packets_captured": int(ring_caps.get("capture_continuous_packets") or 0) > 0,
            "ring_files_bounded": (
                ring_inspect.get("count", 99) <= summary["thresholds"]["ring_files_max_count"]
                and ring_inspect.get("total_bytes", 0) <= summary["thresholds"]["ring_total_bytes_max"]
            ),
            "ring_files_present_and_magic_valid": (
                ring_inspect.get("count", 0) >= 1
                and all(
                    item.get("magic") == "d4c3b2a1" and item.get("name", "").startswith("ring-")
                    and item.get("name", "").endswith(".pcap")
                    for item in ring_inspect.get("files", [])
                )
            ),
        }
        summary["agent_process"] = {
            "baseline": base_agent,
            "load": load_agent,
            "baseline_pid1_rss_end_mib": base_agent.get("memory_rss_end_mib"),
            "load_pid1_rss_peak_mib": load_agent.get("memory_rss_peak_sampled_mib"),
            "load_peak_growth_mib": memory_growth,
        }
        summary["baseline"] = baseline_phase
        summary["load"] = load_phase

        for svc in ("aegis-agent", "aegis-brain"):
            proc = compose(["logs", "--no-color", svc], check=False, timeout=60)
            logs[svc] = proc.stdout or ""
        all_logs = "\n".join(logs.values())
        secret_leaks = [name for name, value in secrets_map.items() if value and value in all_logs]
        token_file = runtime / "state" / "token.json"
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
        summary["checks"] = checks
        if secret_leaks:
            raise flow_e2e.HarnessError(f"secret values in benchmark logs: {secret_leaks}")

    except Exception as exc:  # noqa: BLE001
        failure = str(exc)
        print(f"RING_BENCH_FAIL: {failure}", file=sys.stderr)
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
            (output_dir / "ring-state.json").write_text(
                flow_e2e.redact(json.dumps({"capabilities": ring_caps, "files": ring_inspect}, indent=2, sort_keys=True), secret_values),
                encoding="utf-8",
            )
            for svc, content in logs.items():
                (output_dir / f"{svc}.log").write_text(flow_e2e.redact(content, secret_values), encoding="utf-8")
            if compose_file.exists():
                shutil.copy2(compose_file, output_dir / "compose.yml")
            for phase_name, samples in (("baseline", baseline_samples), ("load", load_samples)):
                with (output_dir / f"samples-{phase_name}.jsonl").open("w", encoding="utf-8") as handle:
                    for sample in samples:
                        handle.write(json.dumps(sample, sort_keys=True) + "\n")
            lines = [
                f"checked_at_utc={summary['checked_at_utc']}",
                f"commit={summary.get('commit')}",
                f"branch={summary.get('branch')}",
                f"host_platform={summary['host'].get('platform')}",
                f"docker_server={summary['host'].get('docker_server')}",
                f"docker_kernel={summary['host'].get('docker_kernel')}",
                f"docker_info={summary['host'].get('docker_info')}",
                f"warmup_seconds={args.warmup_seconds} baseline_seconds={args.baseline_seconds} load_seconds={args.load_seconds}",
                f"ring_rate={args.ring_rate} ring_size={args.ring_size}",
                f"agent_binary={summary.get('agent_binary')}",
                f"passed={summary['passed']} cleanup_ok={summary['cleanup_ok']} failure={failure}",
                "",
                f"baseline elapsed={baseline_phase.get('elapsed_s')}s: {json.dumps(base_agent, sort_keys=True)}",
                f"load elapsed={load_phase.get('elapsed_s')}s: {json.dumps(load_agent, sort_keys=True)}",
                f"load_traffic={json.dumps(load_traffic, sort_keys=True)}",
                f"ring_capabilities={json.dumps(ring_caps, sort_keys=True)}",
                f"ring_inspect={json.dumps(ring_inspect, sort_keys=True)}",
                f"checks={json.dumps(summary.get('checks', {}), sort_keys=True)}",
            ]
            (output_dir / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            print(f"warning: could not write evidence: {exc}", file=sys.stderr)
        if args.keep_runtime:
            print(f"runtime kept at {runtime}", file=sys.stderr)
        else:
            shutil.rmtree(runtime, ignore_errors=True)

    ok = summary.get("passed") is True and summary.get("cleanup_ok") is True
    print(f"RING_BENCH_{'PASS' if ok else 'FAIL'} output={output_dir}")
    if ok:
        print(json.dumps({
            "agent_process": summary.get("agent_process"),
            "ring_capabilities": ring_caps,
            "ring_files": {"count": ring_inspect.get("count"), "total_bytes": ring_inspect.get("total_bytes")},
            "checks": summary.get("checks"),
            "cleanup_ok": summary.get("cleanup_ok"),
        }, sort_keys=True))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
