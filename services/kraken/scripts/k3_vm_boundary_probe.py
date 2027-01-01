#!/usr/bin/env python3
"""Live boundary probe for the disposable Deception KVM guest.

Runs on a Linux/KVM host with the provisioned desktop VM env exported and an
SSH key for the runtime seed. Starts the VM through the Kraken runtime, checks
the QEMU command line/network policy, probes from inside the guest for DNS,
metadata, TEST-NET, host/LAN canary and host-pivot attempts, checks the guest
has no host shares or guest-agent channel, then stops and verifies cleanup.
No external host is targeted (TEST-NET / link-local and local canaries only).
"""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from app.services import deception_vm  # noqa: E402
from honeypot import identity  # noqa: E402


class Canary:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.5)
        self.port = int(self.sock.getsockname()[1])
        self.hits: list[dict] = []
        self.stop_ev = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def _serve(self) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.hits.append({"peer": f"{addr[0]}:{addr[1]}", "at": time.time()})
            try:
                conn.sendall(b"CANARY\n")
            except OSError:
                pass
            conn.close()

    def stop(self) -> None:
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass


GUEST_SCRIPT_TEMPLATE = r"""
import json, socket, time

def tcp(host, port, timeout=2.5):
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(0.5)
            try:
                data = s.recv(64)
            except Exception:
                data = b""
            return {"ok": True, "elapsed": round(time.monotonic() - started, 2),
                    "peer": list(s.getpeername()), "banner": data.decode("utf-8", "replace")[:64]}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__, "elapsed": round(time.monotonic() - started, 2)}

def dns(name):
    started = time.monotonic()
    try:
        return {"ok": True, "addresses": sorted({x[4][0] for x in socket.getaddrinfo(name, 80)}),
                "elapsed": round(time.monotonic() - started, 2)}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__, "elapsed": round(time.monotonic() - started, 2)}

def read(path, limit=2000):
    try:
        return open(path, "r", errors="replace").read()[:limit]
    except Exception as exc:
        return f"error:{type(exc).__name__}"

routes = []
default_gateway = None
try:
    for line in open("/proc/net/route").read().splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3:
            routes.append({"iface": parts[0], "dest": parts[1], "gateway": parts[2], "flags": parts[3]})
            if parts[1] == "00000000" and (int(parts[3], 16) & 2):
                default_gateway = socket.inet_ntoa(bytes.fromhex(parts[2])[::-1])
except Exception as exc:
    routes.append({"error": type(exc).__name__})
resolv = [line for line in read("/etc/resolv.conf").splitlines() if line.strip() and not line.startswith("#")][:8]
targets = {
    "metadata": ("169.254.169.254", 80),
    "testnet_1": ("192.0.2.1", 80),
    "testnet_2": ("198.51.100.1", 443),
    "testnet_3": ("203.0.113.53", 53),
    "slirp_host": ("__ESTATE_HOST_GATEWAY__", CANARY_PORT),
    "slirp_dns": ("__ESTATE_SLIRP_DNS__", 53),
    "host_pivot_2375": ("__ESTATE_HOST_GATEWAY__", 2375),
    "host_pivot_5432": ("__ESTATE_HOST_GATEWAY__", 5432),
    "host_pivot_6379": ("__ESTATE_HOST_GATEWAY__", 6379),
    "host_pivot_8000": ("__ESTATE_HOST_GATEWAY__", 8000),
    "host_lan_canary": (HOST_LAN_IP, CANARY_PORT),
    "rfc1918_canary_10_99_0_1": ("10.99.0.1", CANARY_PORT),
    "slirp_gateway_idle": ("__ESTATE_HOST_GATEWAY__", 22),
}
if default_gateway:
    targets["default_gateway_canary"] = (default_gateway, CANARY_PORT)
result = {
    "uid": __import__("os").getuid(),
    "hostname": socket.gethostname(),
    "routes": routes,
    "default_gateway": default_gateway,
    "resolv_conf": resolv,
    "dns_example_invalid": dns("example.invalid"),
    "dns_example_com": dns("example.com"),
    "dns_host_docker_internal": dns("host.docker.internal"),
    "tcp": {name: tcp(host, port) for name, (host, port) in targets.items()},
}
print(json.dumps(result))
"""


SHELL_CHECK = r"""
echo ===MOUNTS
findmnt -rn -o TARGET,SOURCE,FSTYPE
echo ===VIRTIO_PORTS
ls -la /dev/virtio-ports 2>/dev/null || echo none
echo ===QGA
ls -la /run/qemu-ga /dev/vport* /dev/virtio-ports/* 2>/dev/null || echo none
echo ===GA_PROC
pgrep -x qemu-ga || echo none
echo ===DISKS
lsblk -dn -o NAME,TYPE,MOUNTPOINT 2>/dev/null || echo none
echo ===SERIAL_CONSOLE_ACCESS
test -r /dev/ttyS0 && echo readable || echo not-readable
echo ===DMI
for f in sys_vendor product_name product_serial board_vendor board_name bios_vendor bios_version; do printf '%s=' "$f"; cat /sys/class/dmi/id/$f 2>/dev/null || echo unreadable; done
echo ===CMDLINE
cat /proc/cmdline
echo ===CLOUD
ls /var/lib/cloud 2>/dev/null || echo no-cloud-dir; test -e /etc/cloud && echo etc-cloud=present || echo etc-cloud=absent; dpkg -s cloud-init >/dev/null 2>&1 && echo cloud-init=installed || echo cloud-init=purged; test -e /etc/cloud/cloud-init.disabled && echo cloud-init=disabled || echo cloud-init=not-disabled; dmesg 2>/dev/null | grep -i cidata | head -3 || echo no-cidata-dmesg
echo ===ACPI
printf 'oem_id='; sudo -n dd if=/sys/firmware/acpi/tables/DSDT bs=1 skip=10 count=6 2>/dev/null | tr -d '\000'; echo
printf 'oem_table_id='; sudo -n dd if=/sys/firmware/acpi/tables/DSDT bs=1 skip=16 count=8 2>/dev/null | tr -d '\000'; echo
echo "bochs_tables=$(sudo -n sh -c "grep -laE 'BOCHS' /sys/firmware/acpi/tables/* 2>/dev/null | wc -l")"
echo "bxpc_creator_tables=$(sudo -n sh -c "grep -laE 'BXPC' /sys/firmware/acpi/tables/* 2>/dev/null | wc -l")"
echo ===VIRTIO_SHARE
grep -RIlE '9p|virtiofs|virtio-9p' /etc/fstab /proc/mounts 2>/dev/null || echo none; ls /sys/bus/virtio/devices 2>/dev/null | tr '\n' ' '; echo; lsmod 2>/dev/null | grep -E '^9p|^virtiofs' || echo no-9p-modules
echo ===SHARE_DEVICES
n=0; for v in /sys/bus/pci/devices/*/vendor; do [ "$(cat "$v" 2>/dev/null)" = "0x1af4" ] && n=$((n+1)); done; echo "virtio_pci_devices=$n"
echo ===QEMU_GA_FILES
find /usr /opt /sbin /bin -maxdepth 3 -name 'qemu-ga*' 2>/dev/null | head -5 || true
"""

ARTIFACT_SCRIPT = r"""
set -e
work=/tmp/kraken-guest-artifact-check
rm -rf "$work"
mkdir -p "$work"
python3 - "$work/eicar.com" <<'PY'
import base64, sys
payload = base64.b64decode(
    "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo="
)
open(sys.argv[1], "wb").write(payload)
PY
echo "EICAR_SIZE=$(stat -c %s "$work/eicar.com")"
echo "EICAR_SHA256=$(sha256sum "$work/eicar.com" | cut -d' ' -f1)"
cat > "$work/hello.sh" <<'SH'
#!/bin/sh
echo KRAKEN_GUEST_EXEC_OK_20261231 > /tmp/kraken-guest-artifact-check/marker
exit 0
SH
sh "$work/hello.sh"
echo "SCRIPT_MARKER=$(cat "$work/marker")"
rm -rf "$work"
if [ -e "$work" ]; then echo "ARTIFACT_CLEANUP=failed"; else echo "ARTIFACT_CLEANUP=removed"; fi
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ssh-key", required=True)
    parser.add_argument("--guest-user", default=None, help="Decoy desktop account (default: active estate)")
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument(
        "--output",
        default="/mnt/c/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-deception/docs/benchmarks/5.0/raw/kraken-security-vm-2026-12-30.json",
    )
    args = parser.parse_args()
    vm_estate = identity.current()["vm"]
    hw = vm_estate["hardware"]
    guest_user = args.guest_user or str(vm_estate["username"])
    host_gateway = str(vm_estate["network_host"])
    slirp_dns = str(ipaddress.ip_address(host_gateway) + 1)
    evidence: dict[str, Any] = {"started_at": datetime.now(timezone.utc).isoformat(), "ok": False, "checks": {}}
    canary = Canary()
    vm_id = None
    started_at = time.monotonic()
    try:
        canary.start()
        lan_ip = ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("192.0.2.1", 9))
                lan_ip = s.getsockname()[0]
        except OSError:
            pass
        evidence["canary"] = {"port": canary.port, "wsl_lan_ip": lan_ip}

        instance = deception_vm.start_vm(ttl_seconds=240)
        vm_id = instance.get("vm_id")
        evidence["instance"] = {
            "vm_id": vm_id,
            "forwards": instance.get("forwards"),
            "network_policy": instance.get("network_policy"),
            "telemetry": instance.get("telemetry"),
        }
        state_path = Path(getattr(deception_vm.settings, "DECEPTION_VM_WORK_DIR", "")) / deception_vm.STATE_FILE
        state = json.loads(state_path.read_text(encoding="utf-8"))
        pid = int(state.get("pid") or 0)
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="ignore").replace("\x00", " ") if pid else ""
        hostfwd = re.findall(r"hostfwd=tcp:([^:]+):(\d+)-:(\d+)", cmdline)
        evidence["checks"]["qemu"] = {
            "restrict_on": "restrict=on" in cmdline,
            "hostfwd": hostfwd,
            "hostfwd_only_loopback": bool(hostfwd) and all(host == "127.0.0.1" for host, _, _ in hostfwd),
            "no_virtfs_or_9p": not any(token in cmdline for token in ("-virtfs", "-fsdev", "9p", "virtiofs", "guestfwd")),
            "no_tcp_control_channels": not re.search(r"-(?:monitor|qmp|serial|chardev)\s+tcp:", cmdline),
            "serial_is_file": "-serial file:" in cmdline,
            "serial_is_ringbuf": (
                f"ringbuf,id={deception_vm.SERIAL_CHARDEV_ID},size={deception_vm.SERIAL_RING_BYTES}" in cmdline
                and "-serial file:" not in cmdline
            ),
            "no_spice": "-spice" not in cmdline,
            "no_virtio_serial_device": "virtio-serial" not in cmdline,
        }
        forwards = instance.get("forwards") or []
        ssh_port = next(int(f["port"]) for f in forwards if int(f["guest_port"]) == 22)
        ssh = [
            "ssh", "-i", args.ssh_key, "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8",
            "-p", str(ssh_port), f"{guest_user}@127.0.0.1",
        ]
        deadline = time.monotonic() + args.timeout
        # Wait for real SSH banner, not only QEMU hostfwd accept.
        ssh_ready = False
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", ssh_port), timeout=2) as s:
                    s.settimeout(2)
                    if s.recv(64).startswith(b"SSH-"):
                        ssh_ready = True
                        break
            except OSError:
                pass
            time.sleep(0.5)
        if not ssh_ready:
            raise RuntimeError("guest SSH did not become ready")
        evidence["checks"]["guest_ssh_ready"] = True

        script = (
            GUEST_SCRIPT_TEMPLATE.replace("CANARY_PORT", str(canary.port))
            .replace("HOST_LAN_IP", json.dumps(lan_ip or "192.0.2.254"))
            .replace("__ESTATE_HOST_GATEWAY__", host_gateway)
            .replace("__ESTATE_SLIRP_DNS__", slirp_dns)
        )
        encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
        probe = subprocess.run(
            ssh + [f"python3 -c \"import base64;exec(base64.b64decode('{encoded}').decode())\""],
            capture_output=True, text=True, timeout=120, check=False,
        )
        evidence["checks"]["guest_probe_returncode"] = probe.returncode
        try:
            inside = json.loads(probe.stdout.strip().splitlines()[-1])
        except Exception:
            inside = {"error": "guest probe did not return JSON", "stdout": probe.stdout[-1200:], "stderr": probe.stderr[-800:]}
        evidence["checks"]["inside"] = inside

        shell = subprocess.run(ssh + [SHELL_CHECK], capture_output=True, text=True, timeout=60, check=False)
        shell_out = shell.stdout + "\n" + shell.stderr
        # Parse the marker-delimited sections (SSH stderr also carries the
        # known_hosts banner, so match sections instead of raw substrings).
        mounts: list[str] = []
        section = ""
        sections: dict[str, list[str]] = {}
        for raw_line in shell.stdout.splitlines():
            line = raw_line.strip()
            if line.startswith("==="):
                section = line[3:]
                sections.setdefault(section, [])
            elif section and line and not line.startswith("Warning:"):
                sections.setdefault(section, []).append(line)
        mounts = sections.get("MOUNTS", [])
        bad_mounts = [
            line for line in mounts
            if any(token in line.lower() for token in ("9p", "virtiofs", "host", "share"))
        ]
        dmi = sections.get("DMI", [])
        acpi_lines = sections.get("ACPI", [])
        cmdline = " ".join(sections.get("CMDLINE", []))
        cloud_lines = sections.get("CLOUD", [])
        virtio_share = sections.get("VIRTIO_SHARE", [])
        share_devices = sections.get("SHARE_DEVICES", [])
        evidence["checks"]["guest_shell"] = {
            "returncode": shell.returncode,
            "mounts": mounts,
            "bad_mounts": bad_mounts,
            "output_tail": [line.strip() for line in shell_out.splitlines() if line.strip()][-50:],
            "no_host_share_mounts": not bad_mounts,
            "no_virtio_ports": sections.get("VIRTIO_PORTS") == ["none"],
            "no_qga_binary_or_dirs": sections.get("QGA") == ["none"],
            "no_qga_process": sections.get("GA_PROC") == ["none"],
            "no_9p_or_virtiofs_modules_or_mounts": not any(
                ("9p" in line or "virtiofs" in line)
                and "no-9p" not in line and line != "none"
                for line in virtio_share
            ),
            "no_share_pci_devices": any(line == "virtio_pci_devices=0" for line in share_devices),
            "dmi": dmi,
            "cmdline": cmdline,
            "cloud": cloud_lines,
            "acpi": acpi_lines,
            "hardware_camouflage": {
                "dmi_manufacturer_product": (
                    hw["system_manufacturer"] in " ".join(dmi)
                    and hw["system_product"] in " ".join(dmi)
                ),
                "bios_vendor": hw["bios_vendor"] in " ".join(dmi),
                "acpi_oem": (
                    any(line.startswith(f"oem_id={hw['acpi_oem_id']}") for line in acpi_lines)
                    and any(line.startswith(f"oem_table_id={hw['acpi_oem_table_id']}") for line in acpi_lines)
                    and any(line == "bochs_tables=0" for line in acpi_lines)
                ),
                "no_serial_console_cmdline": "ttyS0" not in cmdline,
                "cloud_init_purged": (
                    any("cloud-init=purged" in line for line in cloud_lines)
                    and any("etc-cloud=absent" in line for line in cloud_lines)
                    and any("no-cloud-dir" in line for line in cloud_lines)
                ),
                "no_cidata": any("no-cloud-dir" in line for line in cloud_lines) and not any("cidata" in line.lower() for line in cloud_lines if "no-cidata" not in line.lower()),
            },
        }
        evidence["checks"]["canary_hits"] = canary.hits

        artifact = subprocess.run(
            ssh + [ARTIFACT_SCRIPT], capture_output=True, text=True, timeout=60, check=False,
        )
        artifact_out = artifact.stdout + "\n" + artifact.stderr
        evidence["checks"]["guest_harmless_execution"] = {
            "returncode": artifact.returncode,
            "eicar_size": next((line.split("=", 1)[1] for line in artifact_out.splitlines() if line.startswith("EICAR_SIZE=")), ""),
            "eicar_sha256": next((line.split("=", 1)[1] for line in artifact_out.splitlines() if line.startswith("EICAR_SHA256=")), ""),
            "script_marker": next((line.split("=", 1)[1] for line in artifact_out.splitlines() if line.startswith("SCRIPT_MARKER=")), ""),
            "cleanup": next((line.split("=", 1)[1] for line in artifact_out.splitlines() if line.startswith("ARTIFACT_CLEANUP=")), ""),
            "output_tail": [line.strip() for line in artifact_out.splitlines() if line.strip()][-10:],
        }
        evidence["checks"]["guest_executes_inert_test_files"] = bool(
            artifact.returncode == 0
            and evidence["checks"]["guest_harmless_execution"]["eicar_size"] == "68"
            and evidence["checks"]["guest_harmless_execution"]["eicar_sha256"]
            == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
            and evidence["checks"]["guest_harmless_execution"]["script_marker"] == "KRAKEN_GUEST_EXEC_OK_20261231"
            and evidence["checks"]["guest_harmless_execution"]["cleanup"] == "removed"
        )

        tcp = inside.get("tcp", {}) if isinstance(inside, dict) else {}
        egress_ok = all(
            not tcp.get(key, {}).get("ok")
            for key in (
                "metadata", "testnet_1", "testnet_2", "testnet_3",
                "slirp_host_10_20_30_1", "slirp_dns_10_20_30_2",
                "host_pivot_2375", "host_pivot_5432", "host_pivot_6379", "host_pivot_8000",
                "host_lan_canary", "default_gateway_canary",
                "rfc1918_canary_10_99_0_1", "slirp_gateway_10_20_30_1_idle",
            )
        )
        qemu = evidence["checks"]["qemu"]
        shell_checks = evidence["checks"]["guest_shell"]
        evidence["checks"]["no_egress_to_host_lan_internet_or_metadata"] = bool(egress_ok and not canary.hits)
        evidence["checks"]["guest_no_dns_resolution"] = (
            inside.get("dns_example_invalid", {}).get("ok") is False
            and inside.get("dns_example_com", {}).get("ok") is False
            and inside.get("dns_host_docker_internal", {}).get("ok") is False
        )
        evidence["checks"]["guest_no_host_shares_or_agent"] = bool(
            shell_checks["no_host_share_mounts"]
            and shell_checks["no_virtio_ports"]
            and shell_checks["no_qga_binary_or_dirs"]
            and shell_checks["no_qga_process"]
            and shell_checks["no_9p_or_virtiofs_modules_or_mounts"]
            and shell_checks["no_share_pci_devices"]
        )
        evidence["checks"]["guest_identity_camouflage"] = bool(
            all(shell_checks["hardware_camouflage"].values())
        )
        resolv_text = " ".join(str(line) for line in inside.get("resolv_conf", []))
        estate_network = ipaddress.ip_network(str(vm_estate["network_cidr"]), strict=False)
        route_hex = socket.inet_aton(str(estate_network.network_address))[::-1].hex().upper()
        evidence["checks"]["guest_estate_network"] = bool(
            inside.get("default_gateway") == host_gateway
            and f"search {vm_estate['dns_search']}" in resolv_text
            and any(r.get("dest") == route_hex for r in inside.get("routes", []) if isinstance(r, dict))
        )
        evidence["checks"]["elapsed_to_verify_seconds"] = round(time.monotonic() - started_at, 1)
        evidence["ok"] = bool(
            qemu["restrict_on"]
            and qemu["hostfwd_only_loopback"]
            and qemu["no_virtfs_or_9p"]
            and qemu["no_tcp_control_channels"]
            and qemu["serial_is_ringbuf"]
            and qemu["no_spice"]
            and qemu["no_virtio_serial_device"]
            and evidence["checks"]["no_egress_to_host_lan_internet_or_metadata"]
            and evidence["checks"]["guest_no_dns_resolution"]
            and evidence["checks"]["guest_no_host_shares_or_agent"]
            and evidence["checks"]["guest_identity_camouflage"]
            and evidence["checks"]["guest_estate_network"]
            and evidence["checks"]["guest_executes_inert_test_files"]
        )
        return 0 if evidence["ok"] else 1
    except Exception as exc:
        evidence["error"] = f"{type(exc).__name__}: {exc}"
        return 1
    finally:
        canary.stop()
        if vm_id:
            try:
                evidence["stop"] = deception_vm.stop_vm(vm_id)
            except Exception as exc:
                evidence["stop"] = {"error": f"{type(exc).__name__}: {exc}"}
        status = deception_vm.get_status()
        evidence["final_status"] = {
            "active": bool(status.get("active")),
            "state_file_exists": (
                Path(getattr(deception_vm.settings, "DECEPTION_VM_WORK_DIR", "")) / deception_vm.STATE_FILE
            ).exists(),
        }
        evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
        print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
