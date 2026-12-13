"""A4: arp output parsing against real-format fixtures (no shell)."""
from app.api.v1.discovery import _parse_arp_output

WINDOWS_ARP = (
    "\r\nInterface: 192.168.1.10 --- 0x5\r\n"
    "  Internet Address      Physical Address      Type\r\n"
    "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\r\n"
    "  192.168.1.20          00-00-00-00-00-00     dynamic\r\n"
    "  192.168.1.30          11:22:33:44:55:66     static\r\n"
).encode()

LINUX_ARP = (
    "Address                  HWtype  HWaddress           Flags Mask            Iface\n"
    "192.168.1.1              ether   aa:bb:cc:dd:ee:ff   C                     eth0\n"
    "192.168.1.40             ether   00:00:00:00:00:00   C                     eth0\n"
    "incomplete               ether   00:00:00:00:00:00   C                     eth0\n"
).encode()


def test_parse_windows_arp_fixture():
    got = _parse_arp_output(WINDOWS_ARP, is_windows=True)
    assert got == [
        {"ip": "192.168.1.1", "mac": "AA:BB:CC:DD:EE:FF"},
        {"ip": "192.168.1.30", "mac": "11:22:33:44:55:66"},
    ]


def test_parse_linux_arp_fixture():
    got = _parse_arp_output(LINUX_ARP, is_windows=False)
    assert got == [{"ip": "192.168.1.1", "mac": "AA:BB:CC:DD:EE:FF"}]
