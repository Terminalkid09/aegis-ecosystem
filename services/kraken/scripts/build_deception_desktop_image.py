#!/usr/bin/env python3
"""Build a disposable Debian desktop (XFCE + xrdp) high-interaction decoy image.

For operator use on a Linux/KVM host during provisioning only.  The build boots
a temporary copy of the source cloud qcow2 with unrestricted QEMU user
networking to download XFCE/xrdp and configure a decoy desktop account, waits
for cloud-init to finish and power off, and writes a new standalone qcow2 base
image.  The source image is never modified.

Runtime sessions subsequently launch this image through Kraken with
``restrict=on`` and loopback-only host forwards (SSH 22 and RDP 3389 when
``DECEPTION_VM_EXTRA_PORTS=3389`` is configured).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.services import deception_hardware  # noqa: E402
from honeypot import identity  # noqa: E402
from provision_deception_vm import QCOW2_MAGIC, check_prerequisites, _run  # noqa: E402

READY_MARKER = "WORKSTATION_IMAGE_READY"
FAILED_MARKER = "WORKSTATION_IMAGE_FAILED"
READY_FILE = "/var/lib/misc/workstation-ready"
DECOY_DISK_GB = 64
SAFE_PASSWORD_RE = re.compile(r"^[A-Za-z0-9_.!@#%+=,-]{8,128}$")
SAFE_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def _log(message: str) -> None:
    print(f"[desktop-build] {message}", flush=True)


def build_user_data(
    *,
    guest_user: str | None = None,
    guest_password: str | None = None,
    hostname: str | None = None,
    ssh_public_key: str = "",
) -> str:
    vm = identity.current()["vm"]
    guest_user = guest_user or str(vm["username"])
    guest_password = guest_password or str(vm["password"])
    hostname = hostname or str(vm["hostname"])
    domain = str(vm["domain"])
    dns_search = str(vm["dns_search"])
    dns_server = str(vm["dns_server"])
    nic_mac = str(vm["hardware"]["nic_mac"])
    gateway = str(vm["network_host"])
    cidr_prefix = ipaddress.ip_network(str(vm["network_cidr"]), strict=False).prefixlen
    if not SAFE_USER_RE.match(guest_user):
        raise ValueError("guest user contains unsupported characters")
    if not SAFE_PASSWORD_RE.match(guest_password):
        raise ValueError(
            "guest password must be 8-128 characters from [A-Za-z0-9_.!@#%+=,-]"
        )
    if not re.match(r"^[A-Za-z0-9.-]+$", hostname):
        raise ValueError("hostname contains unsupported characters")
    # Keep only algorithm and key blob: no operator hostname/user comment ends
    # up in the guest's authorized_keys file.
    key_parts = ssh_public_key.strip().split()
    if len(key_parts) >= 2 and key_parts[0].startswith(("ssh-", "ecdsa-")):
        authorized_key = f"{key_parts[0]} {key_parts[1]}"
    else:
        authorized_key = ""
    ssh_block = ""
    ssh_runcmd = ""
    if authorized_key:
        ssh_block = f"""  - path: /home/{guest_user}/.ssh/authorized_keys
    permissions: '0600'
    owner: root:root
    content: |
      {authorized_key}
"""
        ssh_runcmd = f"  - [ sh, -c, \"chmod 700 /home/{guest_user}/.ssh && chown -R {guest_user}:{guest_user} /home/{guest_user}/.ssh\" ]\n"
    return f"""#cloud-config
hostname: {hostname}
users:
  - name: {guest_user}
    gecos: Finance Workstation
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: false
ssh_pwauth: false
disable_root: true
write_files:
  - path: /usr/local/sbin/kraken-image-finalize.sh
    permissions: '0755'
    owner: root:root
    content: |
      #!/bin/sh
      # cloud-final is still running while runcmd executes; purging cloud-init
      # from runcmd aborts cloud-final before the ready marker.  This detached
      # finalizer waits for cloud-final to exit, then purges cloud-init,
      # removes build logs, writes the decoy estate DNS files and powers off.
      for i in $(seq 1 90); do
        state=$(systemctl is-active cloud-final.service 2>/dev/null || true)
        case "$state" in
          active|activating|deactivating|reloading) sleep 1 ;;
          *) break ;;
        esac
      done
      sleep 2
      export DEBIAN_FRONTEND=noninteractive
      apt-get purge -y cloud-init >/dev/null 2>&1 || true
      apt-get autoremove -y >/dev/null 2>&1 || true
      apt-get clean || true
      rm -rf /lib/modules/*cloud* /var/lib/cloud /etc/cloud /etc/netplan/*.yaml /etc/netplan/*.yml         /var/log/cloud-init.log /var/log/cloud-init-output.log         /var/log/apt-install.log /var/log/apt/history.log         /var/log/apt/term.log /var/log/dpkg.log /var/cache/apt/archives/*.deb
      printf '127.0.0.1 localhost\\n127.0.1.1 {hostname}.{domain} {hostname}\\n' > /etc/hosts
      # /etc/resolv.conf is a symlink into /run (tmpfs) in the cloud image;
      # replace it so the static estate resolver survives reboot.
      rm -f /etc/resolv.conf
      printf 'search {dns_search}\\nnameserver {dns_server}\\n' > /etc/resolv.conf
      # Write the estate static network only after the build apt install has
      # finished, so the build VM keeps its provisioning DHCP/internet path.
      cat > /etc/systemd/network/10-decoy-estate.network <<'EOF'
      [Match]
      PermanentMACAddress={nic_mac}
      [Network]
      Address={vm["guest_ip"]}/{cidr_prefix}
      Gateway={gateway}
      DNS={dns_server}
      Domains={dns_search}
      LinkLocalAddressing=no
      IPv6AcceptRA=no
      ConfigureWithoutCarrier=yes
      EOF
      chmod 0644 /etc/systemd/network/10-decoy-estate.network
      if test -x /usr/sbin/xrdp && ls /boot/vmlinuz-* 2>/dev/null | grep -qv cloud; then
        mkdir -p /var/lib/misc && echo ok > {READY_FILE} && echo {READY_MARKER} > /dev/ttyS0
      else
        echo {FAILED_MARKER} > /dev/ttyS0
      fi
      sync
      poweroff -f
  - path: /etc/xrdp/startwm.sh
    permissions: '0755'
    owner: root:root
    content: |
      #!/bin/sh
      unset DBUS_SESSION_BUS_ADDRESS
      unset XDG_RUNTIME_DIR
      exec startxfce4
{ssh_block}  - path: /home/{guest_user}/Documents/quarterly_plan.txt
    permissions: '0644'
    owner: root:root
    content: |
      Workstation notes
      - Q3 close: consolidated by accounting on the 5th working day.
      - Vendor statements are archived on the internal file server.
      - Remote access uses the corporate VPN portal.
  - path: /home/{guest_user}/Documents/vendor_contacts.csv
    permissions: '0644'
    owner: root:root
    content: |
      vendor,contact,email,status
      Northwind Supplies,Accounts Payable,ap@northwind.example,active
      Contoso Office Services,Facilities,facilities@contoso.example,active
      Fabrikam Logistics,Operations,ops@fabrikam.example,review
  - path: /home/{guest_user}/Desktop/readme.txt
    permissions: '0644'
    owner: root:root
    content: |
      Do not store personal files on this workstation.
      Report IT issues to the service desk.
  - path: /home/{guest_user}/Downloads/invoice_2026-11.txt
    permissions: '0644'
    owner: root:root
    content: |
      INVOICE 2026-11-4471
      Supplier: Northwind Supplies
      Total: EUR 1,284.50
      Payment terms: 30 days
  - path: /home/{guest_user}/.bash_history
    permissions: '0600'
    owner: root:root
    content: |
      ls -la
      df -h
      systemctl status xrdp
      tail -n 20 /var/log/syslog
      cat ~/Documents/quarterly_plan.txt
      rsync -av ~/Documents /tmp/backup_check/
      rm -rf /tmp/backup_check
runcmd:
  # The build NIC is virtio-net (the Debian cloud kernel has no e1000e
  # driver); wait for DNS, then install the desktop and the standard Debian
  # kernel with AHCI support before switching the runtime disk to SATA.
  - [ sh, -c, "for i in $(seq 1 60); do getent hosts deb.debian.org >/dev/null 2>&1 && break; sleep 2; done; DEBIAN_FRONTEND=noninteractive apt-get update -q; DEBIAN_FRONTEND=noninteractive apt-get install -y fontconfig-config >/dev/null 2>&1 || true; DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confold xfce4 xfce4-terminal xrdp dbus-x11 xauth linux-image-amd64 dmidecode > /var/log/apt-install.log 2>&1 || true" ]
  - [ sh, -c, "echo '{guest_user}:{guest_password}' | chpasswd" ]
  # Debian's xrdp key.pem symlinks to /etc/ssl/private (root:ssl-cert 0710);
  # without this group xrdp falls back to legacy RDP security and logs
  # 'Cannot read private key file', breaking TLS negotiation for clients.
  - [ usermod, -aG, ssl-cert, xrdp ]
  - [ sh, -c, "runuser -u xrdp -- test -r /etc/xrdp/key.pem" ]
  # write_files runs before users-groups, so decoy home files are written as
  # root and handed to the decoy user here.
  - [ sh, -c, "chown -R {guest_user}:{guest_user} /home/{guest_user}" ]
{ssh_runcmd}  # The build VM uses virtio-blk; expand the root filesystem before the
  # image is switched to the SATA disk presented at runtime.
  - [ sh, -c, "dev=/dev/$(lsblk -ndo NAME | head -n1); growpart $dev 1 || true; resize2fs ${{dev}}1 || true" ]
  # The Debian cloud kernel has no AHCI driver, so the runtime SATA disk
  # (Dell OptiPlex identity) cannot boot with it.  Install the regular Debian
  # kernel and remove the cloud kernel files so GRUB boots the AHCI-capable
  # kernel.  Add ahci explicitly to the initramfs for the SATA root disk.
  - [ sh, -c, "if ls /boot/vmlinuz-* 2>/dev/null | grep -qv cloud; then DEBIAN_FRONTEND=noninteractive apt-get purge -y linux-image-cloud-amd64 linux-image-$(uname -r) >/dev/null 2>&1 || true; rm -f /boot/vmlinuz-*cloud* /boot/initrd.img-*cloud* /boot/config-*cloud* /boot/System.map-*cloud*; rm -rf /lib/modules/*cloud*; fi; grep -qx ahci /etc/initramfs-tools/modules 2>/dev/null || echo ahci >> /etc/initramfs-tools/modules; update-initramfs -u -k all; update-grub || true" ]
  # Remove build-only package artifacts, cloud kernel modules and build
  # install logs so the guest does not expose the image provenance.
  - [ sh, -c, "rm -rf /lib/modules/*cloud* /var/log/apt-install.log /var/log/apt/history.log /var/log/apt/term.log /var/log/dpkg.log /var/cache/apt/archives/*.deb; apt-get clean || true" ]
  # Remove the cloud serial console from the kernel command line so the guest
  # does not expose an obvious cloud-image boot profile.
  - [ sh, -c, "sed -i 's/earlyprintk=ttyS0[^ ]*//g; s/console=ttyS0[^ ]*//g; s/console=tty0[^ ]*//g' /etc/default/grub /etc/default/grub.d/*.cfg 2>/dev/null || true; update-grub || true" ]
  - [ systemctl, enable, --now, xrdp ]
  # The runtime does not need cloud-init: the SSH key is baked into the image
  # and no NoCloud seed ISO is attached to a desktop session.  Launch a
  # detached finalizer instead of purging cloud-init directly here (purging
  # inside the running cloud-final aborts it before the marker); it waits for
  # cloud-final, then purges cloud-init, strips build logs, writes /etc/hosts
  # and /etc/resolv.conf for the active estate, writes the ready marker and
  # powers off the build VM.  systemd-run puts it in its own
  # transient unit so cloud-final teardown cannot kill it with its cgroup.
  - [ systemd-run, --unit=kraken-image-finalize, --collect, --quiet, /usr/local/sbin/kraken-image-finalize.sh ]
"""


def build_storage_args(image: Path, seed_iso: Path) -> list[str]:
    """Temporary build-only storage: virtio-blk is present in the cloud initramfs.

    The finished image is booted at runtime with the SATA Dell OptiPlex disk
    identity from ``deception_hardware.storage_args``; AHCI is added to the
    initramfs inside the guest during the build.
    """
    return [
        "-drive", f"file={image},if=none,id=disk0,format=qcow2,cache=writeback",
        "-device", "virtio-blk-pci,drive=disk0,id=vd0",
        "-drive", f"file={seed_iso},if=none,id=seed0,format=raw,readonly=on",
        "-device", "virtio-blk-pci,drive=seed0,id=seedcd",
    ]


def build_qemu_command(image: Path, seed_iso: Path, serial_log: Path) -> list[str]:
    cmd = [
        "qemu-system-x86_64",
        "-name", "workstation-image-build",
        *deception_hardware.machine_args(),
        *deception_hardware.cpu_args(),
        "-smp", "2",
        "-m", "2048",
        *deception_hardware.smbios_args(),
        "-nodefaults",
        *build_storage_args(image, seed_iso),
        "-netdev", "user,id=net0",
        "-device", (
            "virtio-net-pci,netdev=net0,"
            f"mac={deception_hardware.hardware()['nic_mac']}"
        ),
        *deception_hardware.display_args(),
        "-display", "none",
        "-monitor", "none",
        "-serial", f"file:{serial_log}",
        "-no-reboot",
    ]
    return cmd


def build_desktop_base(
    *,
    source_image: Path,
    output_image: Path,
    guest_user: str | None = None,
    guest_password: str | None = None,
    hostname: str | None = None,
    ssh_public_key: str = "",
    timeout: int = 1200,
    force: bool = False,
    log=_log,
) -> Path:
    """Create ``output_image`` from ``source_image``; reuse if already built."""
    vm = identity.current()["vm"]
    guest_user = guest_user or str(vm["username"])
    guest_password = guest_password or str(vm["password"])
    hostname = hostname or str(vm["hostname"])
    instance_id = f"{identity.current()['estate_id'][:8]}-{hostname}-build"
    nic_mac = str(vm["hardware"]["nic_mac"])
    source = Path(source_image).expanduser().resolve()
    output = Path(output_image).expanduser().resolve()
    if not source.exists() or not source.is_file():
        raise RuntimeError(f"source qcow2 not found: {source}")
    with source.open("rb") as handle:
        if handle.read(4) != QCOW2_MAGIC:
            raise RuntimeError(f"source is not a qcow2 image: {source}")
    if output.exists() and not force:
        with output.open("rb") as handle:
            if handle.read(4) != QCOW2_MAGIC:
                raise RuntimeError(f"existing desktop image is not qcow2: {output}")
        log(f"reusing existing desktop image {output}")
        return output
    user_data = build_user_data(
        guest_user=guest_user,
        guest_password=guest_password,
        hostname=hostname,
        ssh_public_key=ssh_public_key,
    )
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    partial = output.with_suffix(".building.qcow2")
    partial.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="kraken-desktop-build-", dir=output.parent) as tmp_raw:
        tmp = Path(tmp_raw)
        seed_user = tmp / "user-data"
        seed_meta = tmp / "meta-data"
        seed_net = tmp / "network-config"
        seed_iso = tmp / "seed.iso"
        serial_log = tmp / "serial.log"
        stderr_log = tmp / "qemu.stderr.log"
        seed_user.write_text(user_data, encoding="utf-8")
        seed_meta.write_text(
            f"instance-id: {instance_id}\nlocal-hostname: {hostname}\ndsmode: local\n",
            encoding="utf-8",
        )
        # cloud-init in Debian genericcloud needs a network-config to configure
        # the build NIC before network-online.target; without it the boot
        # deadlocks in systemd-networkd-wait-online before the network stage.
        seed_net.write_text(
            "version: 2\nethernets:\n  buildnic:\n    match:\n"
            f"      macaddress: '{nic_mac}'\n"
            "    dhcp4: true\n",
            encoding="utf-8",
        )
        # dsmode=local lets cloud-init-local read the NoCloud seed and apply
        # DHCP before network-online.target; the default (net) would deadlock
        # in systemd-networkd-wait-online on first boot.
        _run([
            "cloud-localds", "-N", str(seed_net), str(seed_iso),
            str(seed_user), str(seed_meta),
        ])
        log(f"copying base image to {partial}")
        shutil.copyfile(source, partial)
        _run(["qemu-img", "resize", str(partial), f"{DECOY_DISK_GB}G"])
        cmd = build_qemu_command(partial, seed_iso, serial_log)
        log("booting build VM (XFCE + xrdp installation; network enabled only for provisioning)")
        with stderr_log.open("wb") as err:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err,
            )
            deadline = time.monotonic() + timeout
            try:
                while proc.poll() is None and time.monotonic() < deadline:
                    if serial_log.exists() and FAILED_MARKER in serial_log.read_text(
                        encoding="utf-8", errors="replace"
                    ):
                        raise RuntimeError("desktop build VM reported a failed installation")
                    time.sleep(2.0)
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
                    raise RuntimeError(f"desktop image build timed out after {timeout}s")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
        serial_text = serial_log.read_text(encoding="utf-8", errors="replace") if serial_log.exists() else ""
        if READY_MARKER not in serial_text:
            detail = ""
            for path in (stderr_log, serial_log):
                try:
                    detail += (path.read_text(encoding="utf-8", errors="replace")[-800:])
                except OSError:
                    pass
            partial.unlink(missing_ok=True)
            raise RuntimeError(
                f"desktop build did not emit {READY_MARKER} (qemu exit {proc.returncode}): {detail[-1200:]}"
            )
        if proc.returncode != 0:
            partial.unlink(missing_ok=True)
            raise RuntimeError(f"desktop build VM exited with code {proc.returncode}")
    with partial.open("rb") as handle:
        if handle.read(4) != QCOW2_MAGIC:
            partial.unlink(missing_ok=True)
            raise RuntimeError("built desktop image is not qcow2")
    partial.replace(output)
    log(f"desktop XFCE/xrdp base image ready: {output}")
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-image", required=True, help="Debian genericcloud source qcow2")
    parser.add_argument("--output-image", required=True, help="Destination XFCE/xrdp qcow2")
    parser.add_argument("--guest-user", default=None, help="Decoy desktop user (default: active estate)")
    parser.add_argument(
        "--guest-password",
        default=None,
        help="Decoy desktop password (default: per-instance estate value; never printed)",
    )
    parser.add_argument("--hostname", default=None, help="Decoy hostname (default: active estate)")
    parser.add_argument("--ssh-public-key", default="", help="Provisioned public key baked into the decoy image")
    parser.add_argument("--timeout", type=int, default=1200)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    try:
        check_prerequisites()
        public_key = ""
        if args.ssh_public_key:
            public_key = Path(args.ssh_public_key).expanduser().read_text(encoding="utf-8").strip()
        vm = identity.current()["vm"]
        output = build_desktop_base(
            source_image=Path(args.source_image),
            output_image=Path(args.output_image),
            guest_user=args.guest_user or str(vm["username"]),
            guest_password=args.guest_password or str(vm["password"]),
            hostname=args.hostname or str(vm["hostname"]),
            ssh_public_key=public_key,
            timeout=args.timeout,
            force=args.force,
        )
        print(json.dumps({
            "desktop_image": str(output),
            "estate_id": identity.current()["estate_id"],
            "guest_user": args.guest_user or str(vm["username"]),
            "hostname": args.hostname or str(vm["hostname"]),
            "rdp_guest_port": 3389,
            "ready_marker": READY_MARKER,
        }, indent=2))
        return 0
    except Exception as exc:
        print(f"[desktop-build] ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
