#!/usr/bin/env python3
"""Idempotent guided provisioning for the Deception high-interaction VM.

Creates or reuses, under one output directory:

* a free Debian genericcloud qcow2 base image (downloaded once from the
  official Debian cloud image URL and verified against SHA512SUMS when the
  default URL is used), or uses an operator-provided qcow2 image;
* an ed25519 SSH key pair for the decoy guest;
* a cloud-init NoCloud seed ISO with the public key;
* a ``deception-vm.env`` file with the DECEPTION_VM_* settings for Kraken.

It never starts a VM and never modifies an existing base image.  Running the
command again reuses the image/key and rebuilds only the small seed/env files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import urllib.request
from pathlib import Path

DEFAULT_IMAGE_URL = (
    "https://cloud.debian.org/images/cloud/bookworm/latest/"
    "debian-12-genericcloud-amd64.qcow2"
)
DEFAULT_SHA512_URL = (
    "https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS"
)
DEFAULT_IMAGE_NAME = "debian-12-genericcloud-amd64.qcow2"
QCOW2_MAGIC = b"QFI\xfb"

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from honeypot import identity  # noqa: E402


def _log(message: str) -> None:
    print(f"[provision] {message}", flush=True)


def _run(cmd: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess:
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[:400]
        raise RuntimeError(f"{' '.join(cmd[:3])} failed: {detail or result.returncode}")
    return result


def check_prerequisites() -> None:
    if platform.system().lower() != "linux":
        raise RuntimeError("The Deception VM runtime requires a Linux host with KVM.")
    kvm = Path("/dev/kvm")
    if not kvm.exists() or not os.access(kvm, os.R_OK | os.W_OK):
        raise RuntimeError(
            "/dev/kvm is missing or not readable/writable by this process; "
            "run with KVM permissions (for example the kvm group)."
        )
    missing = [
        tool for tool in ("qemu-system-x86_64", "qemu-img", "cloud-localds", "ssh-keygen")
        if not shutil.which(tool)
    ]
    if missing:
        raise RuntimeError(
            "Missing provisioning tools: " + ", ".join(missing)
            + ". Install qemu-system-x86, qemu-utils, cloud-image-utils and openssh-client."
        )


def _sha512(path: Path) -> str:
    digest = hashlib.sha512()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download(url: str, target: Path, *, expected_sha512: str | None) -> None:
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    partial = target.with_suffix(target.suffix + ".part")
    _log(f"downloading {url}")
    with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as out:
        shutil.copyfileobj(response, out)
    if expected_sha512:
        actual = _sha512(partial)
        if actual.lower() != expected_sha512.lower():
            partial.unlink(missing_ok=True)
            raise RuntimeError(
                "Downloaded image SHA512 mismatch; refusing to use it "
                f"(expected {expected_sha512[:16]}..., got {actual[:16]}...)"
            )
    with partial.open("rb") as handle:
        if handle.read(4) != QCOW2_MAGIC:
            partial.unlink(missing_ok=True)
            raise RuntimeError("Downloaded file is not a qcow2 image")
    partial.replace(target)


def _expected_sha512(url: str, filename: str) -> str | None:
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            text = response.read().decode("utf-8", errors="replace")
    except Exception as exc:
        raise RuntimeError(f"Could not fetch checksum list {url}: {exc}") from exc
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == filename:
            return parts[0]
    raise RuntimeError(f"Checksum for {filename} not found in {url}")


def ensure_base_image(
    out_dir: Path,
    *,
    base_image: str | None,
    image_url: str,
    sha512_url: str | None,
) -> Path:
    target = out_dir / DEFAULT_IMAGE_NAME
    if base_image:
        source = Path(base_image).expanduser().resolve()
        if not source.exists() or not source.is_file():
            raise RuntimeError(f"Operator-provided base image not found: {source}")
        with source.open("rb") as handle:
            if handle.read(4) != QCOW2_MAGIC:
                raise RuntimeError(f"Operator-provided base image is not qcow2: {source}")
        return source
    if target.exists():
        with target.open("rb") as handle:
            if handle.read(4) != QCOW2_MAGIC:
                raise RuntimeError(f"Existing base image is not qcow2: {target}")
        _log(f"reusing existing base image {target}")
        return target
    expected = None
    if sha512_url:
        expected = _expected_sha512(sha512_url, target.name)
    _download(image_url, target, expected_sha512=expected)
    _log(f"base image ready: {target}")
    return target


def ensure_keypair(out_dir: Path) -> Path:
    private = out_dir / "id_ed25519"
    public = out_dir / "id_ed25519.pub"
    if private.exists() and public.exists():
        _log(f"reusing existing SSH key {private}")
    else:
        _run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private)])
    try:
        private.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return public


def _user_data(public_key: str, guest_user: str, hostname: str, *, desktop_rdp: bool = False) -> str:
    lock_passwd = "false" if desktop_rdp else "true"
    return f"""#cloud-config
hostname: {hostname}
users:
  - name: {guest_user}
    gecos: Finance User
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: {lock_passwd}
    ssh_authorized_keys:
      - {public_key}
ssh_pwauth: false
disable_root: true
package_update: false
package_upgrade: false
runcmd:
  - [ sh, -c, "echo KRAKEN_VM_SERIAL_READY > /dev/ttyS0" ]
"""


def ensure_seed_iso(
    out_dir: Path,
    public_key_path: Path,
    *,
    guest_user: str,
    hostname: str,
    desktop_rdp: bool = False,
) -> Path:
    user_data = out_dir / "user-data"
    meta_data = out_dir / "meta-data"
    seed = out_dir / "seed.iso"
    user_data.write_text(
        _user_data(
            public_key_path.read_text().strip(),
            guest_user,
            hostname,
            desktop_rdp=desktop_rdp,
        ),
        encoding="utf-8",
    )
    estate_id = str(identity.current()["estate_id"])[:8]
    instance_id = f"kraken-{estate_id}-{'desktop' if desktop_rdp else 'vm'}"
    meta_data.write_text(
        f"instance-id: {instance_id}\nlocal-hostname: {hostname}\n", encoding="utf-8"
    )
    tmp_seed = out_dir / "seed.iso.tmp"
    tmp_seed.unlink(missing_ok=True)
    _run(["cloud-localds", str(tmp_seed), str(user_data), str(meta_data)])
    tmp_seed.replace(seed)
    _log(f"cloud-init seed ready: {seed}")
    return seed


def write_env_file(
    out_dir: Path,
    *,
    base_image: Path,
    seed: Path | None,
    ssh_port: int,
    memory_mb: int,
    cpus: int,
    ttl_seconds: int,
    extra_ports: str = "",
) -> Path:
    env_path = out_dir / "deception-vm.env"
    work_dir = out_dir / "work"
    values = {
        "DECEPTION_VM_ENABLED": "true",
        "DECEPTION_VM_BASE_IMAGE": str(base_image.resolve()),
        "DECEPTION_VM_SEED_ISO": str(seed.resolve()) if seed is not None else "",
        "DECEPTION_VM_WORK_DIR": str(work_dir.resolve()),
        "DECEPTION_VM_BIND_HOST": "127.0.0.1",
        "DECEPTION_VM_GUEST_PORT": str(ssh_port),
        "DECEPTION_VM_EXTRA_PORTS": extra_ports,
        "DECEPTION_VM_MEMORY_MB": str(memory_mb),
        "DECEPTION_VM_CPUS": str(cpus),
        "DECEPTION_VM_TTL_SECONDS": str(ttl_seconds),
    }
    content = "\n".join(f"{key}={value}" for key, value in values.items()) + "\n"
    tmp = env_path.with_suffix(".tmp")
    tmp.write_text(content, encoding="utf-8")
    try:
        tmp.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    tmp.replace(env_path)
    return env_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", default="/var/lib/kraken/deception-vm")
    parser.add_argument("--base-image", default="", help="Use an existing operator-provided qcow2 image")
    parser.add_argument("--image-url", default=DEFAULT_IMAGE_URL)
    parser.add_argument("--sha512-url", default=DEFAULT_SHA512_URL)
    parser.add_argument("--guest-user", default=None, help="Decoy guest user (default: active estate)")
    parser.add_argument("--hostname", default=None, help="Decoy guest hostname (default: active estate)")
    parser.add_argument("--guest-port", type=int, default=22)
    parser.add_argument(
        "--desktop-rdp",
        action="store_true",
        help="Provision an XFCE desktop base guest and publish guest port 3389 for RDP",
    )
    parser.add_argument(
        "--guest-password",
        default=None,
        help="Decoy desktop password (default: per-instance estate value; never printed)",
    )
    parser.add_argument(
        "--rebuild-desktop",
        action="store_true",
        help="Rebuild the XFCE/xrdp base image if it already exists",
    )
    parser.add_argument("--memory-mb", type=int, default=None, help="Guest RAM MiB (default: 3072 desktop, 1024 otherwise)")
    parser.add_argument("--cpus", type=int, default=None, help="Guest vCPU count (default: 2 desktop, 1 otherwise)")
    parser.add_argument("--ttl-seconds", type=int, default=900)
    parser.add_argument("--check-only", action="store_true", help="Validate prerequisites only")
    args = parser.parse_args(argv)

    try:
        check_prerequisites()
        if args.check_only:
            _log("host prerequisites OK (KVM, qemu-system-x86_64, qemu-img, cloud-localds, ssh-keygen)")
            return 0
        vm = identity.current()["vm"]
        estate_id = str(identity.current()["estate_id"])
        guest_user = args.guest_user or str(vm["username"])
        hostname = args.hostname or str(vm["hostname"])
        guest_password = args.guest_password or str(vm["password"])
        memory_mb = args.memory_mb if args.memory_mb is not None else (3072 if args.desktop_rdp else 1024)
        cpus = args.cpus if args.cpus is not None else (2 if args.desktop_rdp else 1)
        if not (1 <= args.guest_port <= 65535):
            raise RuntimeError("--guest-port must be between 1 and 65535")
        if not (512 <= memory_mb <= 4096):
            raise RuntimeError("--memory-mb must be between 512 and 4096")
        if not (1 <= cpus <= 2):
            raise RuntimeError("--cpus must be between 1 and 2")
        if not (10 <= args.ttl_seconds <= 900):
            raise RuntimeError("--ttl-seconds must be between 10 and 900")
        out_dir = Path(args.output_dir).expanduser().resolve()
        out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        public_key = ensure_keypair(out_dir)
        base = ensure_base_image(
            out_dir,
            base_image=args.base_image or None,
            image_url=args.image_url,
            sha512_url=args.sha512_url if not args.base_image else None,
        )
        extra_ports = ""
        desktop_image = None
        if args.desktop_rdp:
            from build_deception_desktop_image import build_desktop_base

            desktop_image = build_desktop_base(
                source_image=base,
                output_image=out_dir / f"desktop-rdp-base-{estate_id[:8]}.qcow2",
                guest_user=guest_user,
                guest_password=guest_password,
                hostname=hostname,
                ssh_public_key=public_key.read_text(encoding="utf-8"),
                force=args.rebuild_desktop,
                log=_log,
            )
            base = desktop_image
            if args.guest_port == 3389:
                extra_ports = ""
            else:
                extra_ports = "3389"
        seed = None
        if not args.desktop_rdp:
            seed = ensure_seed_iso(
                out_dir,
                public_key,
                guest_user=guest_user,
                hostname=hostname,
                desktop_rdp=False,
            )
        env_path = write_env_file(
            out_dir,
            base_image=base,
            seed=seed,
            ssh_port=args.guest_port,
            memory_mb=memory_mb,
            cpus=cpus,
            ttl_seconds=args.ttl_seconds,
            extra_ports=extra_ports,
        )
        result = {
            "output_dir": str(out_dir),
            "estate_id": estate_id,
            "base_image": str(base),
            "seed_iso": str(seed) if seed is not None else "",
            "ssh_key": str(out_dir / "id_ed25519"),
            "env_file": str(env_path),
            "next": f"set -a; . {env_path}; set +a; then enable/restart Kraken",
        }
        if desktop_image is not None:
            result["desktop_rdp"] = {
                "image": str(desktop_image),
                "guest_user": guest_user,
                "hostname": hostname,
                "guest_password_note": "set only in the decoy desktop image; never printed",
                "rdp_guest_port": 3389,
                "rdp_host_forward": "ephemeral loopback port in /api/v1/ops/deception/vm forwards",
                "rebuild_policy": (
                    "desktop image path is bound to the estate id; a new estate builds a "
                    "new image, and --rebuild-desktop forces a rebuild for the same estate"
                ),
            }
        print(json.dumps(result, indent=2))
        return 0
    except Exception as exc:
        print(f"[provision] ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
