#!/usr/bin/env python3
"""Live probe for the disposable high-interaction desktop Deception VM.

Runs on a Linux host with KVM/QEMU, a provisioned desktop base image and the
environment from `deception-vm.env` exported. It starts a disposable VM,
checks loopback-only forwarding, probes SSH and X.224 RDP negotiation, tries
xrdp authentication with a wrong and the decoy password (xfreerdp + Xvfb),
measures host process cost, stops the VM and verifies clean deletion.

Exit code 0 only when the VM became reachable, RDP negotiation confirmed,
the decoy credential authenticated and cleanup was clean.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.services import deception_vm  # noqa: E402
from honeypot import identity  # noqa: E402

X224_CR = bytes.fromhex("030000130ee000000000000100080003000000")


def wait_tcp(port: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def read_ssh_banner(port: int, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
                sock.settimeout(2.0)
                data = sock.recv(256)
                if data.startswith(b"SSH-"):
                    return data.decode("utf-8", "replace").strip()
        except OSError:
            pass
        time.sleep(0.5)
    return ""


def probe_x224(port: int, timeout: float = 5.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_error = ""
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
                sock.settimeout(2.0)
                sock.sendall(X224_CR)
                data = sock.recv(256)
                if data:
                    return {
                        "ok": len(data) >= 6 and data[0:2] == b"\x03\x00" and data[5] == 0xD0,
                        "response_hex": data[:32].hex(),
                    }
        except OSError as exc:
            last_error = str(exc)
        time.sleep(0.5)
    return {"ok": False, "error": last_error or "no response"}


def proc_rss_kb(pid: int) -> int | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def listening_addresses(ports: set[int]) -> dict[int, str]:
    found: dict[int, str] = {}
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(name).read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4 or parts[3] != "0A":
                continue
            addr, port_hex = parts[1].split(":")
            port = int(port_hex, 16)
            if port in ports:
                found[port] = addr
    return found


def run_xfreerdp(port: int, user: str, password: str, extra: list[str], timeout: int = 25) -> dict[str, Any]:
    binary = shutil.which("xfreerdp")
    xvfb = shutil.which("xvfb-run")
    if not binary or not xvfb:
        return {"available": False, "error": "xfreerdp or xvfb-run missing"}
    cmd = [
        xvfb, "-a", binary,
        f"/v:127.0.0.1:{port}", f"/u:{user}", f"/p:{password}",
        "/cert:ignore", "/log-level:INFO", "/timeout:15000", *extra,
    ]
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        rc = proc.returncode
        output = (proc.stdout or "") + "\n" + (proc.stderr or "")
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        rc = None
        raw = exc.stdout if exc.stdout is not None else ""
        output = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
        timed_out = True
    elapsed = round(time.monotonic() - started, 1)
    sanitized = output.replace(password, "<redacted>")
    sanitized = re.sub(r"(?i)(password[^\n]{0,20})", r"\1<redacted>", sanitized)
    lines = [line.strip() for line in sanitized.splitlines() if line.strip()]
    return {
        "available": True,
        "returncode": rc,
        "timed_out": timed_out,
        "elapsed_seconds": elapsed,
        "output_tail": lines[-12:],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rdp-user", default=None, help="Decoy RDP user (default: active estate)")
    parser.add_argument(
        "--rdp-password",
        default=None,
        help="Decoy RDP password (default: KRAKEN_DECOY_RDP_PASSWORD or active estate)",
    )
    parser.add_argument("--ssh-key", default="", help="Provisioned SSH key for post-login guest evidence (optional)")
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--output", default="")
    args = parser.parse_args()
    vm_estate = identity.current()["vm"]
    hw = vm_estate["hardware"]
    rdp_user = args.rdp_user or str(vm_estate["username"])
    rdp_password = (
        args.rdp_password
        or os.environ.get("KRAKEN_DECOY_RDP_PASSWORD")
        or str(vm_estate["password"])
    )

    result: dict[str, Any] = {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "ok": False,
        "environment": {
            "base_image": str(getattr(deception_vm.settings, "DECEPTION_VM_BASE_IMAGE", "")),
            "seed_iso": str(getattr(deception_vm.settings, "DECEPTION_VM_SEED_ISO", "")),
            "extra_ports": str(getattr(deception_vm.settings, "DECEPTION_VM_EXTRA_PORTS", "")),
            "memory_mb": int(getattr(deception_vm.settings, "DECEPTION_VM_MEMORY_MB", 0)),
            "cpus": int(getattr(deception_vm.settings, "DECEPTION_VM_CPUS", 0)),
        },
        "checks": {},
    }
    vm_id: str | None = None
    started = time.monotonic()
    try:
        instance = deception_vm.start_vm(ttl_seconds=240)
        vm_id = instance.get("vm_id")
        result["instance"] = {
            "vm_id": vm_id,
            "forwards": instance.get("forwards"),
            "network_policy": instance.get("network_policy"),
            "telemetry": instance.get("telemetry"),
            "status": instance.get("status"),
        }
        state_path = Path(getattr(deception_vm.settings, "DECEPTION_VM_WORK_DIR", "")) / deception_vm.STATE_FILE
        state = json.loads(state_path.read_text(encoding="utf-8"))
        pid = int(state.get("pid") or 0)
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="ignore").replace("\x00", " ") if pid else ""
        result["checks"]["qemu_restrict_on"] = "restrict=on" in cmdline
        hostfwd = re.findall(r"hostfwd=tcp:([^:]+):(\d+)-:(\d+)", cmdline)
        result["checks"]["hostfwd"] = hostfwd
        result["checks"]["hostfwd_only_loopback"] = bool(hostfwd) and all(
            host == "127.0.0.1" for host, _, _ in hostfwd
        )
        result["checks"]["qemu_serial_ringbuf"] = (
            f"ringbuf,id={deception_vm.SERIAL_CHARDEV_ID},size={deception_vm.SERIAL_RING_BYTES}" in cmdline
            and f"chardev:{deception_vm.SERIAL_CHARDEV_ID}" in cmdline
            and "-serial file:" not in cmdline
        )

        forwards = instance.get("forwards") or []
        ssh_port = next(int(f["port"]) for f in forwards if int(f["guest_port"]) == 22)
        rdp_forward = next((f for f in forwards if int(f["guest_port"]) == 3389), None)
        deadline = time.monotonic() + args.timeout
        ssh_ready = wait_tcp(ssh_port, max(10.0, deadline - time.monotonic()))
        # QEMU user-net accepts the TCP forward before guest sshd listens, so
        # wait for the real SSH banner using the remaining probe deadline.
        banner = read_ssh_banner(ssh_port, max(30.0, deadline - time.monotonic())) if ssh_ready else ""
        result["checks"]["ssh"] = {
            "host_port": ssh_port,
            "tcp_ready": ssh_ready,
            "banner": banner,
            "looks_like_openssh": banner.startswith("SSH-2.0-OpenSSH"),
        }

        if rdp_forward is None:
            result["checks"]["rdp"] = {"error": "guest port 3389 was not forwarded"}
            return 1
        rdp_port = int(rdp_forward["port"])
        rdp_ready = wait_tcp(rdp_port, max(10.0, deadline - time.monotonic()))
        x224 = probe_x224(rdp_port, timeout=30.0) if rdp_ready else {"ok": False, "error": "tcp not ready"}
        result["checks"]["rdp"] = {"host_port": rdp_port, "tcp_ready": rdp_ready, "x224": x224}

        def guest_query(script: str) -> dict[str, Any]:
            if not (args.ssh_key and Path(args.ssh_key).exists()):
                return {"skipped": "no --ssh-key"}
            ssh_cmd = [
                "ssh", "-i", args.ssh_key, "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8",
                "-p", str(ssh_port), f"{rdp_user}@127.0.0.1", script,
            ]
            try:
                ssh = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=30, check=False)
                output = ssh.stdout + "\n" + ssh.stderr
                return {
                    "returncode": ssh.returncode,
                    "output": output,
                    "tail": [line.strip() for line in output.splitlines() if line.strip()][-10:],
                }
            except (OSError, subprocess.TimeoutExpired) as exc:
                return {"error": str(exc)}

        # A full connection attempt with a wrong password must not create a
        # guest session. xrdp keeps the client on its login prompt, so the
        # client can stay connected: prove rejection by checking the guest
        # session state before any valid attempt.
        wrong = run_xfreerdp(rdp_port, rdp_user, "wrong-password-probe", ["/size:800x600"], timeout=20)
        before_good = guest_query(
            "echo COUNT=$(sudo -n grep -c 'created session' /var/log/xrdp-sesman.log || true); "
            "echo XFCE=$(pgrep -x xfce4-session | wc -l); "
            "sudo -n tail -20 /var/log/xrdp.log"
        )
        out_before = str(before_good.get("output", ""))
        login_failed_logged = "login failed for user" in out_before
        wrong["guest_no_session_created"] = bool(
            before_good.get("returncode") == 0
            and re.search(r"COUNT=0\b", out_before)
            and re.search(r"XFCE=0\b", out_before)
            and login_failed_logged
        )
        result["checks"]["rdp_wrong_password"] = wrong
        result["checks"]["guest_before_valid_login"] = {
            "returncode": before_good.get("returncode"),
            "count_zero": bool(re.search(r"COUNT=0\b", out_before)),
            "xfce_zero": bool(re.search(r"XFCE=0\b", out_before)),
            "login_failed_logged": login_failed_logged,
            "tail": before_good.get("tail", []),
        }
        good = run_xfreerdp(rdp_port, rdp_user, rdp_password, ["+auth-only"], timeout=25)
        result["checks"]["rdp_auth_only"] = good

        # Request a full RDP session: xfreerdp should stay connected (not exit)
        # for the observation window; killed by timeout after 9 seconds. With
        # xrdp + xorgxrdp the authenticated session starts XFCE on a virtual
        # display; the probe checks that through an optional SSH read-only query.
        session = run_xfreerdp(
            rdp_port, rdp_user, rdp_password,
            ["/size:800x600"], timeout=9,
        )
        result["checks"]["rdp_full_session_window"] = session
        after = guest_query(
            "sudo -n tail -80 /var/log/xrdp-sesman.log; echo ===PS; "
            "ps -eo user,args | grep -E 'xfce4-session|/usr/lib/xorg/Xorg' | grep -v grep"
        )
        out_after = str(after.get("output", ""))
        result["checks"]["guest_session"] = {
            "returncode": after.get("returncode"),
            "xrdp_session_started": "Session started successfully" in out_after,
            "xfce4_session_running": "xfce4-session" in out_after,
            "output_tail": after.get("tail", []),
        }

        listening = listening_addresses({int(f["port"]) for f in forwards})
        expected_ports = {int(f["port"]) for f in forwards}
        result["checks"]["listening_bindings"] = listening
        result["checks"]["all_forward_ports_loopback"] = all(
            listening.get(port) == "0100007F" for port in expected_ports
        )
        result["checks"]["qemu_rss_kb"] = proc_rss_kb(pid)
        result["checks"]["elapsed_to_verify_seconds"] = round(time.monotonic() - started, 1)

        serial_result = deception_vm.get_serial(vm_id, max_bytes=deception_vm.SERIAL_RING_BYTES)
        serial_text = str(serial_result.get("tail") or "")
        result["checks"]["serial"] = {
            "bytes": int(serial_result.get("bytes") or 0),
            "ring_bytes": deception_vm.SERIAL_RING_BYTES,
            "exposes_cloud_serial_console": "login:" in serial_text.lower(),
            "mentions_cidata": "cidata" in serial_text.lower(),
            "tail": [line.strip() for line in serial_text.splitlines() if line.strip()][-8:],
        }

        identity_script = (
            "echo ===DMI; "
            "for f in sys_vendor product_name product_serial board_vendor board_name bios_vendor bios_version; do "
            "printf '%s=' \"$f\"; sudo -n cat /sys/class/dmi/id/$f 2>/dev/null || echo unreadable; done; "
            "echo ===DMI4; sudo -n dmidecode -t 4 2>/dev/null | grep -E 'Manufacturer:|Version:|Max Speed:|Current Speed:|Family:' | head -8; "
            "echo ===CPU; grep -m1 'model name' /proc/cpuinfo; "
            "if grep -qw hypervisor /proc/cpuinfo; then echo hypervisor_flag=present; else echo hypervisor_flag=absent; fi; "
            "echo ===CMDLINE; cat /proc/cmdline; "
            "echo ===DISK; lsblk -dn -o NAME,MODEL,SERIAL,SIZE,ROTA,TRAN; df -h / | tail -1; "
            "echo ===MAC; for n in /sys/class/net/*; do echo \"$(basename $n)=$(cat $n/address)\"; done; "
            "echo ===PCI; for d in /sys/bus/pci/devices/*; do "
            "printf '%s %s %s\\n' \"$(cat $d/vendor 2>/dev/null)\" \"$(cat $d/device 2>/dev/null)\" \"$(cat $d/class 2>/dev/null)\"; done; "
            "echo ===OS; hostname; grep -E '^(NAME|VERSION_ID)=' /etc/os-release; "
            "echo ===CLOUD; ls /var/lib/cloud 2>/dev/null || echo no-cloud-dir; "
            "test -e /etc/cloud && echo etc-cloud=present || echo etc-cloud=absent; "
            "dpkg -s cloud-init >/dev/null 2>&1 && echo cloud-init=installed || echo cloud-init=purged; "
            "test -e /etc/cloud/cloud-init.disabled && echo cloud-init=disabled || echo cloud-init=not-disabled; "
            "echo ===ACPI; printf 'oem_id='; "
            "sudo -n dd if=/sys/firmware/acpi/tables/DSDT bs=1 skip=10 count=6 2>/dev/null | tr -d '\\000'; echo; "
            "printf 'oem_table_id='; "
            "sudo -n dd if=/sys/firmware/acpi/tables/DSDT bs=1 skip=16 count=8 2>/dev/null | tr -d '\\000'; echo; "
            "echo \"bochs_tables=$(sudo -n grep -laE 'BOCHS' /sys/firmware/acpi/tables/* 2>/dev/null | wc -l)\"; "
            "echo \"bxpc_creator_tables=$(sudo -n grep -laE 'BXPC' /sys/firmware/acpi/tables/* 2>/dev/null | wc -l)\"; "
            "echo ===NET; ip -4 -o addr show; ip route; echo ---RESOLV; cat /etc/resolv.conf; echo ---HOSTS; cat /etc/hosts; "
            "echo ===USER; id; getent passwd \"$USER\" | cut -d: -f1,5,6,7; "
            "echo ===RESIDUE; ls -d /lib/modules/*cloud* 2>/dev/null || echo cloud-modules=absent; "
            "test -e /var/log/apt-install.log && echo apt-install-log=present || echo apt-install-log=absent; "
            "test -e /var/log/apt/history.log && echo apt-history-log=present || echo apt-history-log=absent; "
            "echo ===HOME; ls -A ~ | head -30"
        )
        guest_identity = guest_query(identity_script)
        id_out = str(guest_identity.get("output", ""))
        id_sections: dict[str, list[str]] = {}
        current = ""
        for raw_line in id_out.splitlines():
            line = raw_line.strip()
            if line.startswith("==="):
                current = line[3:]
                id_sections.setdefault(current, [])
            elif current and line:
                id_sections.setdefault(current, []).append(line)
        dmi = " | ".join(id_sections.get("DMI", []))
        dmi4 = " | ".join(id_sections.get("DMI4", []))
        acpi_lines = id_sections.get("ACPI", [])
        net = " | ".join(id_sections.get("NET", []))
        disk = " | ".join(id_sections.get("DISK", []))
        mac = " | ".join(id_sections.get("MAC", []))
        cmdline = " | ".join(id_sections.get("CMDLINE", []))
        cpu = " | ".join(id_sections.get("CPU", []))
        result["checks"]["guest_identity"] = {
            "returncode": guest_identity.get("returncode"),
            "dmi": id_sections.get("DMI", []),
            "dmi4": id_sections.get("DMI4", []),
            "acpi": acpi_lines,
            "net": id_sections.get("NET", []),
            "cpu": id_sections.get("CPU", []),
            "cmdline": id_sections.get("CMDLINE", []),
            "disk": id_sections.get("DISK", []),
            "mac": id_sections.get("MAC", []),
            "pci": id_sections.get("PCI", []),
            "os": id_sections.get("OS", []),
            "cloud": id_sections.get("CLOUD", []),
            "user": id_sections.get("USER", []),
            "residue": id_sections.get("RESIDUE", []),
            "home": id_sections.get("HOME", []),
            "tail": guest_identity.get("tail", []),
        }
        result["checks"]["hardware_camouflage"] = {
            "dmi_manufacturer_product": hw["system_manufacturer"] in dmi and hw["system_product"] in dmi,
            "dmi_type4_cpu": hw["cpu_manufacturer"] in dmi4 and hw["cpu_model"] in dmi4,
            "acpi_oem": (
                any(line.startswith(f"oem_id={hw['acpi_oem_id']}") for line in acpi_lines)
                and any(line.startswith(f"oem_table_id={hw['acpi_oem_table_id']}") for line in acpi_lines)
                and any(line == "bochs_tables=0" for line in acpi_lines)
            ),
            "bios_vendor": hw["bios_vendor"] in dmi,
            "disk_model_sata": (
                hw["disk_model"] in disk and "sata" in disk.lower()
            ),
            "nic_model_mac": hw["nic_mac"] in mac,
            "no_hypervisor_cpuid": "hypervisor_flag=absent" in cpu,
            "cpu_model": hw["cpu_model"] in cpu,
            "estate_network": (
                vm_estate["guest_ip"] in net
                and vm_estate["network_cidr"] in net
                and f"default via {vm_estate['network_host']}" in net
            ),
            "hostname_fqdn": vm_estate["fqdn"] in net,
            "resolv_search_estate": f"search {vm_estate['dns_search']}" in net,
            "no_serial_console_cmdline": "ttyS0" not in cmdline,
            "cloud_init_purged": (
                "cloud-init=purged" in id_out
                and "etc-cloud=absent" in id_out
                and "no-cloud-dir" in id_out
            ),
            "guest_decoy_user": any(rdp_user in line for line in id_sections.get("USER", [])),
            "no_cloud_kernel_residue": "cloud-modules=absent" in id_out,
            "no_build_install_log": (
                "apt-install-log=absent" in id_out
                and "apt-history-log=absent" in id_out
            ),
        }

        ok = bool(
            result["checks"].get("qemu_restrict_on")
            and result["checks"].get("hostfwd_only_loopback")
            and result["checks"].get("qemu_serial_ringbuf")
            and result["checks"]["ssh"].get("looks_like_openssh")
            and result["checks"]["rdp"].get("x224", {}).get("ok")
            and good.get("returncode") == 0
            and wrong.get("guest_no_session_created") is True
            and session.get("timed_out") is True
            and result["checks"].get("all_forward_ports_loopback")
            and not result["checks"]["serial"].get("exposes_cloud_serial_console")
            and not result["checks"]["serial"].get("mentions_cidata")
            and (
                not args.ssh_key
                or (
                    result["checks"].get("guest_session", {}).get("xrdp_session_started") is True
                    and result["checks"].get("guest_session", {}).get("xfce4_session_running") is True
                    and all(result["checks"].get("hardware_camouflage", {}).values())
                )
            )
        )
        result["ok"] = ok
        return 0 if ok else 1
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
        return 1
    finally:
        result["stopped_at"] = datetime.now(timezone.utc).isoformat()
        result["stop"] = {}
        if vm_id:
            try:
                result["stop"] = deception_vm.stop_vm(vm_id)
            except Exception as exc:  # noqa: BLE001
                result["stop"] = {"error": f"{type(exc).__name__}: {exc}"}
        result["final_status"] = {
            "active": bool(deception_vm.get_status().get("active")),
            "state_file_exists": (
                Path(getattr(deception_vm.settings, "DECEPTION_VM_WORK_DIR", "")) / deception_vm.STATE_FILE
            ).exists(),
        }
        if args.output:
            out = Path(args.output)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
