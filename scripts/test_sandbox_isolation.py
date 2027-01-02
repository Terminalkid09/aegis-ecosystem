#!/usr/bin/env python3
"""Exercise the Kraken sandbox isolation policy without executing malware.

This is an infrastructure test, not a detonation test: it uses a harmless text
sample to prove that the same policy used by the broker (network=none,
read-only root, cap-drop ALL, no-new-privileges, bounded pids/memory, tmpfs)
runs, cannot reach the network, and can be killed. A real detonation worker
must be supplied separately with an authorized sample and its own lab.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KRAKEN = ROOT / "services" / "kraken"
DOCKERFILE = KRAKEN / "Dockerfile.sandbox"


def run(command: list[str], check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        command, check=check, timeout=timeout, text=True, capture_output=True
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default="kraken-sandbox-isolation:test")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--json-out", default="")
    args = parser.parse_args()
    if not DOCKERFILE.is_file():
        print(f"[X] sandbox Dockerfile missing: {DOCKERFILE}", file=sys.stderr)
        return 1
    if shutil.which("docker") is None:
        print("[X] docker is required for the isolation test", file=sys.stderr)
        return 1
    evidence: dict = {
        "probe": "sandbox_isolation_docker",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "image": args.image,
        "dockerfile": "services/kraken/Dockerfile.sandbox",
        "checks": {},
    }
    server_version = run(["docker", "version", "--format", "{{.Server.Version}}"], check=False)
    evidence["docker_server_version"] = server_version.stdout.strip() or None
    before_ids = sorted(run(["docker", "ps", "-q"], check=False).stdout.split())
    evidence["running_containers_before"] = len(before_ids)
    if args.skip_build:
        present = run(["docker", "image", "inspect", args.image], check=False)
        evidence["checks"]["image_present"] = present.returncode == 0
        if present.returncode != 0:
            print(f"[X] sandbox image not present: {args.image}", file=sys.stderr)
            return 1
    else:
        build = run(
            ["docker", "build", "-f", str(DOCKERFILE), "-t", args.image, str(KRAKEN)],
            check=False,
            timeout=300,
        )
        evidence["checks"]["image_build"] = build.returncode == 0
        if build.returncode != 0:
            print(build.stderr[-2000:], file=sys.stderr)
            return 1

    name = f"kraken-isolation-{uuid.uuid4().hex[:8]}"
    common = [
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "64",
        "--memory",
        "128m",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=16m",
    ]
    try:
        with tempfile.TemporaryDirectory(prefix="aegis-isolation-") as tmp:
            sample = Path(tmp) / "sample.txt"
            sample.write_text("harmless isolation probe\n", encoding="utf-8")
            read = run(
                [
                    "docker", "run", *common,
                    "-v", f"{sample}:/sample/sample.txt:ro",
                    "--entrypoint", "/bin/sh", args.image,
                    "-c", "cat /sample/sample.txt >/dev/null && echo read-ok",
                ],
                check=False,
            )
            evidence["checks"]["sample_read_only_mount"] = (
                read.returncode == 0 and "read-ok" in read.stdout
            )
            if read.returncode != 0 or "read-ok" not in read.stdout:
                print(f"[X] sandbox read test failed: {read.stderr[-1000:]}", file=sys.stderr)
                return 1

            user = run(
                [
                    "docker", "run", *common,
                    "--entrypoint", "/bin/sh", args.image,
                    "-c", "id -un",
                ],
                check=False,
            )
            evidence["checks"]["runs_as_sandbox_user"] = (
                user.returncode == 0 and user.stdout.strip() == "sandbox"
            )
            if not evidence["checks"]["runs_as_sandbox_user"]:
                print(f"[X] sandbox user check failed: {user.stdout!r} {user.stderr[-500:]}", file=sys.stderr)
                return 1

            root_write = run(
                [
                    "docker", "run", *common,
                    "--entrypoint", "/bin/sh", args.image,
                    "-c", "touch /etc/kraken-probe",
                ],
                check=False,
            )
            evidence["checks"]["rootfs_read_only"] = root_write.returncode != 0
            if root_write.returncode == 0:
                print("[X] sandbox wrote to a read-only rootfs", file=sys.stderr)
                return 1

            network = run(
                [
                    "docker", "run", *common,
                    "--entrypoint", "/bin/sh", args.image,
                    "-c", "curl -fsS --max-time 2 http://1.1.1.1 >/dev/null",
                ],
                check=False,
            )
            evidence["checks"]["network_none_blocks_egress"] = network.returncode != 0
            if network.returncode == 0:
                print("[X] sandbox reached the network despite network=none", file=sys.stderr)
                return 1

            timeout_started = time.perf_counter()
            timed = run(
                [
                    "docker", "run", *common,
                    "--entrypoint", "/bin/sh", args.image,
                    "-c", "timeout 1 sleep 5",
                ],
                check=False,
                timeout=20,
            )
            timeout_elapsed = time.perf_counter() - timeout_started
            evidence["checks"]["timeout_enforced_in_image"] = (
                timed.returncode == 124 and timeout_elapsed < 4.5
            )
            evidence["timeout_probe"] = {
                "exit_code": timed.returncode,
                "elapsed_s": round(timeout_elapsed, 2),
            }
            if not evidence["checks"]["timeout_enforced_in_image"]:
                print(
                    f"[X] sandbox timeout check failed: rc={timed.returncode} elapsed={timeout_elapsed:.2f}s",
                    file=sys.stderr,
                )
                return 1

            run(
                [
                    "docker", "run", "-d", "--name", name,
                    *common,
                    "--entrypoint", "/bin/sh", args.image,
                    "-c", "sleep 60",
                ],
                check=True,
            )
            killed = run(["docker", "kill", name], check=False)
            evidence["checks"]["kill_switch"] = killed.returncode == 0
            if killed.returncode != 0:
                print(f"[X] kill switch failed: {killed.stderr[-1000:]}", file=sys.stderr)
                return 1
            running = run(
                ["docker", "inspect", "-f", "{{.State.Running}}", name],
                check=False,
            )
            if running.returncode == 0 and running.stdout.strip() == "true":
                evidence["checks"]["kill_switch"] = False
                print("[X] container is still running after kill", file=sys.stderr)
                return 1
            run(["docker", "rm", "-f", name], check=False)
            after_ids = sorted(run(["docker", "ps", "-q"], check=False).stdout.split())
            evidence["running_containers_after"] = len(after_ids)
            evidence["shared_stack_unchanged"] = before_ids == after_ids
            evidence["added_outside"] = sorted(set(after_ids) - set(before_ids))
            evidence["removed_outside"] = sorted(set(before_ids) - set(after_ids))
            if not evidence["shared_stack_unchanged"]:
                print("[X] shared container set changed during the sandbox test", file=sys.stderr)
                return 1
            print("sandbox isolation PASS (read-only, no network, bounded, kill switch)")
            return 0
    finally:
        run(["docker", "rm", "-f", name], check=False)
        if "running_containers_after" not in evidence:
            after_ids = sorted(run(["docker", "ps", "-q"], check=False).stdout.split())
            evidence["running_containers_after"] = len(after_ids)
            evidence["shared_stack_unchanged"] = before_ids == after_ids
            evidence["added_outside"] = sorted(set(after_ids) - set(before_ids))
            evidence["removed_outside"] = sorted(set(before_ids) - set(after_ids))
        evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
        evidence["passed"] = (
            bool(evidence["checks"])
            and all(evidence["checks"].values())
            and bool(evidence.get("shared_stack_unchanged"))
        )
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
