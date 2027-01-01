"""Realistic hardware identity for the high-interaction Deception guest.

A default QEMU guest exposes obvious virtualisation markers: QEMU/SeaBIOS DMI
strings, a QEMU HARDDISK, a virtio NIC with a 52:54:00 MAC and the KVM CPUID
leaf.  Malware checks these before running its payload.  This module derives a
single decoy workstation identity from the active instance estate so both the
image builder and the runtime command agree with the protocol sensors.

The identity is decoy data, not a host secret.  It cannot hide every
virtualisation side channel (KVM clock/timing, absence of Internet by design,
and CPU feature flags inherited from the host); see the claim matrix for the
explicit limits.
"""
from __future__ import annotations

from typing import Any

from honeypot import identity

# QEMU seccomp sandbox: deny obsolete syscalls and spawning child processes.
# Kept conservative because `elevate` is not accepted by every distro build.
SANDBOX_ARGS = ["-sandbox", "on,obsolete=deny,spawn=deny"]


def vm_estate() -> dict[str, Any]:
    return identity.current()["vm"]


def hardware() -> dict[str, Any]:
    return dict(vm_estate()["hardware"])


def hardware_summary() -> str:
    return str(vm_estate()["hardware_summary"])


def cpu_args() -> list[str]:
    h = hardware()
    return ["-cpu", f"host,kvm=off,-hypervisor,model-id={h['cpu_model']}"]


def machine_args() -> list[str]:
    h = hardware()
    return [
        "-machine",
        (
            "q35,accel=kvm,"
            f"x-oem-id={h['acpi_oem_id']},x-oem-table-id={h['acpi_oem_table_id']}"
        ),
    ]


def smbios_args() -> list[str]:
    h = hardware()
    return [
        "-smbios",
        f"type=0,vendor={h['bios_vendor']},version={h['bios_version']},date={h['bios_date']}",
        "-smbios",
        (
            f"type=1,manufacturer={h['system_manufacturer']},product={h['system_product']},"
            f"version={h['system_version']},serial={h['system_serial']},"
            f"uuid={h['system_uuid']},sku={h['system_sku']},family={h['system_family']}"
        ),
        "-smbios",
        (
            f"type=2,manufacturer={h['board_manufacturer']},product={h['board_product']},"
            f"version={h['board_version']},serial={h['board_serial']},"
            "asset=Not Specified"
        ),
        "-smbios",
        (
            f"type=3,manufacturer={h['chassis_manufacturer']},version={h['chassis_version']},"
            f"serial={h['chassis_serial']},asset=Not Specified"
        ),
        "-smbios",
        (
            f"type=4,manufacturer={h['cpu_manufacturer']},version={h['cpu_model']},"
            "serial=Not Specified,asset=Not Specified,part=Not Specified,"
            f"max-speed={h['cpu_max_speed_mhz']},"
            f"current-speed={h['cpu_current_speed_mhz']}"
        ),
    ]


def storage_args(overlay: str, seed_iso: str | None) -> list[str]:
    h = hardware()
    args = [
        "-drive", f"file={overlay},if=none,id=disk0,format=qcow2,cache=writeback",
        "-device",
        (
            f"ide-hd,drive=disk0,bus=ide.0,model={h['disk_model']},"
            f"serial={h['disk_serial']},rotation_rate=1"
        ),
    ]
    if seed_iso is not None:
        args += [
            "-drive", f"file={seed_iso},if=none,id=seed0,format=raw,readonly=on",
            "-device",
            f"ide-cd,drive=seed0,bus=ide.2,model={h['optical_model']},serial=KRAKENSEED01",
        ]
    return args


def nic_args(netdev: str) -> list[str]:
    h = hardware()
    return [
        "-netdev", netdev,
        "-device", f"{h['nic_model']},netdev=net0,mac={h['nic_mac']},id=nic0",
    ]


def display_args() -> list[str]:
    h = hardware()
    return ["-vga", "none", "-device", h["gpu"]]


def __getattr__(name: str) -> Any:
    """Backward-compatible constants derived from the active estate."""
    h = hardware()
    legacy = {
        "ACPI_OEM_ID": h["acpi_oem_id"],
        "ACPI_OEM_TABLE_ID": h["acpi_oem_table_id"],
        "DECOY_NETWORK_CIDR": vm_estate()["network_cidr"],
        "DECOY_NETWORK_HOST": vm_estate()["network_host"],
        "DECOY_GUEST_IP": vm_estate()["guest_ip"],
        "DECOY_DNS_SERVER": vm_estate()["dns_server"],
        "DECOY_DNS_SEARCH": vm_estate()["dns_search"],
        "DECOY_HARDWARE": h,
        "DECOY_CPU_MODEL": h["cpu_model"],
        "CPU_ARGS": cpu_args(),
        "HARDWARE_SUMMARY": hardware_summary(),
    }
    if name in legacy:
        return legacy[name]
    raise AttributeError(name)
