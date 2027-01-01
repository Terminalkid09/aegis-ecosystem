#!/usr/bin/env python3
"""Build a pre-provisioned Linux golden image for Kraken's native VM runtime.

Run as root on the Linux VM host (for example WSL Ubuntu with loop devices and
QEMU tools).  The source cloud image is never modified: it is converted to a
sparse raw working copy, mounted through a loop device, customized offline and
converted back to a compressed qcow2 golden image with an approved manifest.

The golden image:
- installs the Kraken reference guest agent at /opt/kraken_agent.py;
- enables kraken-agent.service at multi-user.target;
- disables cloud-init and masks network-online wait / snapd / unattended
  upgrades so no network or cloud metadata is needed at boot;
- contains no sample, no session data and no credentials;
- expects read-only raw virtio disks with serials KRAKENSAMPLE and
  KRAKENCONFIG, and writes evidence on /dev/ttyS0 before powering off.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

AGENT_PATH = "/opt/kraken_agent.py"
SERVICE_PATH = "/etc/systemd/system/kraken-agent.service"
SERVICE_UNIT = """[Unit]
Description=Kraken guest analysis agent
After=local-fs.target systemd-udevd.service
ConditionPathExists=/opt/kraken_agent.py

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/kraken_agent.py
TimeoutStartSec=300
StandardOutput=null
StandardError=journal

[Install]
WantedBy=multi-user.target
"""
MASKED_UNITS = (
    "systemd-networkd-wait-online.service",
    "cloud-init-local.service",
    "cloud-init.service",
    "cloud-config.service",
    "cloud-final.service",
    "snapd.service",
    "snapd.seeded.service",
    "snapd.autoimport.service",
    "snapd.apparmor.service",
    "snapd.socket",
    "unattended-upgrades.service",
    "apt-daily.timer",
    "apt-daily-upgrade.timer",
    "pollinate.service",
    "e2scrub_reap.service",
    "lxd-installer.socket",
    "serial-getty@ttyS0.service",
    "getty@tty1.service",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_runtime_module():
    repo_service = Path(__file__).resolve().parents[1]
    module_path = repo_service / "app" / "services" / "qemu_vm_runtime.py"
    spec = importlib.util.spec_from_file_location("kraken_qemu_vm_runtime", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load runtime module: {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(argv: List[str], *, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(argv)}: "
            + (result.stderr.strip() or result.stdout.strip())[-500:]
        )
    return result


def loop_partitions(loop_device: str) -> List[Dict[str, Any]]:
    result = run(["lsblk", "-J", "-o", "NAME,LABEL,FSTYPE", loop_device])
    data = json.loads(result.stdout)
    devices = data.get("blockdevices") or []
    if not devices:
        return []
    return list(devices[0].get("children") or [])


def find_root_partition(loop_device: str) -> str:
    for part in loop_partitions(loop_device):
        if str(part.get("label") or "") == "cloudimg-rootfs":
            name = str(part.get("name") or "")
            if name:
                return f"/dev/{name}"
    return f"{loop_device}p1"


def symlink_force(path: Path, target: str) -> None:
    if path.is_symlink() or path.exists():
        path.unlink()
    os.symlink(target, path)


def customize_root(root: Path, agent_script: str) -> None:
    opt = root / "opt"
    opt.mkdir(parents=True, exist_ok=True)
    agent_file = root / AGENT_PATH.lstrip("/")
    agent_file.write_text(agent_script, encoding="utf-8")
    os.chmod(agent_file, 0o755)

    systemd_dir = root / "etc/systemd/system"
    systemd_dir.mkdir(parents=True, exist_ok=True)
    service_file = root / SERVICE_PATH.lstrip("/")
    service_file.write_text(SERVICE_UNIT, encoding="utf-8")
    os.chmod(service_file, 0o644)
    wants = systemd_dir / "multi-user.target.wants"
    wants.mkdir(parents=True, exist_ok=True)
    symlink_force(wants / "kraken-agent.service", SERVICE_PATH)

    for unit in MASKED_UNITS:
        symlink_force(systemd_dir / unit, "/dev/null")

    cloud_dir = root / "etc/cloud"
    cloud_dir.mkdir(parents=True, exist_ok=True)
    (cloud_dir / "cloud-init.disabled").write_text("", encoding="utf-8")

    hostname = root / "etc/hostname"
    hostname.write_text("kraken-sandbox\n", encoding="utf-8")
    hosts = root / "etc/hosts"
    try:
        hosts_text = hosts.read_text(encoding="utf-8") if hosts.exists() else ""
    except OSError:
        hosts_text = ""
    if "kraken-sandbox" not in hosts_text:
        with open(hosts, "a", encoding="utf-8") as handle:
            if hosts_text and not hosts_text.endswith("\n"):
                handle.write("\n")
            handle.write("127.0.1.1 kraken-sandbox\n")

    tmp_dir = root / "tmp"
    if tmp_dir.exists():
        try:
            os.chmod(tmp_dir, 0o1777)
        except OSError:
            pass


def cmd_build(args: argparse.Namespace) -> int:
    if platform_is_not_linux():
        print("golden image build requires Linux (run as root on the VM host)", file=sys.stderr)
        return 2
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("golden image build requires root (loop mount)", file=sys.stderr)
        return 2
    runtime_mod = load_runtime_module()
    base = Path(args.base_image).resolve()
    output = Path(args.output_image).resolve()
    manifest_path = Path(args.manifest).resolve()
    if not base.is_file():
        print(f"source cloud image not found: {base}", file=sys.stderr)
        return 2
    if output == base:
        print("output golden image must differ from the source cloud image", file=sys.stderr)
        return 2
    if output.exists() and not args.force:
        print(f"output golden image already exists: {output} (use --force to replace)", file=sys.stderr)
        return 2
    output.parent.mkdir(parents=True, exist_ok=True)
    work_dir = Path(args.work_dir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    raw_path = work_dir / f"{output.stem}.raw"
    tmp_output = output.with_suffix(output.suffix + ".tmp")
    loop_device: Optional[str] = None
    mount_dir = Path(tempfile.mkdtemp(prefix="kraken-golden-", dir=str(work_dir)))
    mounted = False
    source_sha = sha256_file(base)
    try:
        agent_script = runtime_mod.render_guest_agent_script()
        compile(agent_script, AGENT_PATH, "exec")
        run(["qemu-img", "convert", "-O", "raw", "-S", "4k", str(base), str(raw_path)])
        loop_result = run(["losetup", "-fP", "--show", str(raw_path)])
        loop_device = loop_result.stdout.strip()
        if not loop_device.startswith("/dev/loop"):
            raise RuntimeError(f"unexpected loop device: {loop_device!r}")
        root_partition = find_root_partition(loop_device)
        run(["mount", root_partition, str(mount_dir)])
        mounted = True
        customize_root(mount_dir, agent_script)
        run(["sync"])
        run(["umount", str(mount_dir)])
        mounted = False
        run(["qemu-img", "convert", "-O", "qcow2", "-c", "-S", "4k", str(raw_path), str(tmp_output)])
        if tmp_output.exists() and output.exists():
            output.unlink()
        os.replace(tmp_output, output)
        os.chmod(output, 0o444)
        digest = sha256_file(output)
        expected_agent = str(getattr(runtime_mod, "_SUPPORTED_GUEST_AGENT", "kraken-reference-agent/1"))
        manifest = {
            "schema": 2,
            "snapshot_id": args.snapshot_id,
            "guest_os": "linux",
            "guest_version": args.guest_version,
            "golden_image": True,
            "guest_agent": expected_agent,
            "image_sha256": digest,
            "source_image": str(base),
            "source_image_sha256": source_sha,
            "approved": True,
            "approved_by": args.approved_by,
            "approved_at": utc_now(),
            "isolation": {
                "egress_mode": "deny_by_default",
                "egress_verified": False,
                "egress_verified_at": None,
                "evidence": "",
            },
        }
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_manifest = manifest_path.with_suffix(manifest_path.suffix + ".tmp")
        tmp_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp_manifest, manifest_path)
        print(json.dumps({
            "output_image": str(output),
            "image_sha256": digest,
            "source_image_sha256": source_sha,
            "manifest": str(manifest_path),
            "guest_agent": expected_agent,
        }, indent=2))
        return 0
    finally:
        if mounted:
            run(["umount", str(mount_dir)], check=False)
        if loop_device:
            run(["losetup", "-d", loop_device], check=False)
        shutil.rmtree(mount_dir, ignore_errors=True)
        for path in (raw_path, tmp_output):
            try:
                if path.exists():
                    path.unlink()
            except OSError:
                pass


def platform_is_not_linux() -> bool:
    return sys.platform != "linux"


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a Kraken pre-provisioned golden VM image")
    parser.add_argument("--base-image", required=True)
    parser.add_argument("--output-image", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--snapshot-id", required=True)
    parser.add_argument("--guest-version", default="Ubuntu 24.04 minimal cloud image + Kraken guest agent")
    parser.add_argument("--approved-by", default="local-gate-operator")
    parser.add_argument("--work-dir", default="/var/lib/kraken-native-gate/work")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    return cmd_build(args)


if __name__ == "__main__":
    raise SystemExit(main())
