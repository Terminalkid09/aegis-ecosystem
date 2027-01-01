"""Desktop image builder cloud-init payload: detached finalizer and estate files."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

from honeypot import identity

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


@pytest.fixture(scope="module")
def builder():
    if str(SCRIPTS) not in sys.path:
        sys.path.insert(0, str(SCRIPTS))
    import build_deception_desktop_image

    return build_deception_desktop_image


def test_finalizer_runs_detached_after_cloud_final(builder):
    vm = identity.current()["vm"]
    guest_user = vm["username"]
    guest_password = "TestPass123!"
    hostname = vm["hostname"]
    user_data = builder.build_user_data(
        guest_user=guest_user,
        guest_password=guest_password,
        hostname=hostname,
        ssh_public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest operator@host",
    )
    config = yaml.safe_load(user_data)
    files = {entry["path"]: entry for entry in config["write_files"]}
    finalizer = files["/usr/local/sbin/kraken-image-finalize.sh"]
    assert finalizer["permissions"] == "0755"
    script = finalizer["content"]
    assert "systemctl is-active cloud-final.service" in script
    assert "apt-get purge -y cloud-init" in script
    assert "/var/lib/cloud /etc/cloud" in script
    assert "/etc/netplan/*.yaml" in script
    assert "/var/log/apt/history.log" in script
    assert f"rm -f /etc/resolv.conf\nprintf 'search {vm['dns_search']}\\nnameserver {vm['dns_server']}\\n' > /etc/resolv.conf" in script
    assert f"127.0.1.1 {hostname}.{vm['domain']} {hostname}" in script
    assert "echo WORKSTATION_IMAGE_READY > /dev/ttyS0" in script
    assert "poweroff -f" in script

    network = "/etc/systemd/network/10-decoy-estate.network"
    assert network not in files
    assert "cat > /etc/systemd/network/10-decoy-estate.network <<'EOF'" in script
    cidr_prefix = vm["network_cidr"].split("/")[1]
    assert f"PermanentMACAddress={vm['hardware']['nic_mac']}" in script
    assert f"Address={vm['guest_ip']}/{cidr_prefix}" in script
    assert f"Gateway={vm['gateway']}" in script
    assert f"DNS={vm['dns_server']}" in script
    assert f"Domains={vm['dns_search']}" in script
    assert "IPv6AcceptRA=no" in script
    assert script.index("cat > /etc/systemd/network/10-decoy-estate.network") < script.index("if test -x /usr/sbin/xrdp")

    runcmd = config["runcmd"]
    assert runcmd[-1] == [
        "systemd-run",
        "--unit=kraken-image-finalize",
        "--collect",
        "--quiet",
        "/usr/local/sbin/kraken-image-finalize.sh",
    ]
    joined = " ".join(str(step) for step in runcmd)
    assert "apt-get purge -y cloud-init" not in joined
    assert "poweroff" not in joined


def test_ssh_key_comment_is_not_baked_into_cloud_config(builder):
    vm = identity.current()["vm"]
    user_data = builder.build_user_data(
        guest_user=vm["username"],
        guest_password="TestPass123!",
        hostname=vm["hostname"],
        ssh_public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest operator@host",
    )
    assert "operator@host" not in user_data
    config = yaml.safe_load(user_data)
    key_file = next(
        entry for entry in config["write_files"] if entry["path"].endswith("authorized_keys")
    )
    assert key_file["content"].strip() == "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"
