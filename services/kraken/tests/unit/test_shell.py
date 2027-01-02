from honeypot import identity
from honeypot.shell import FakeShell


def test_fake_shell_looks_like_a_real_ubuntu_host():
    estate = identity.current()
    shell_estate = estate["shell"]
    shell = FakeShell()
    assert f"root@{shell_estate['hostname']}:/root#" in shell.prompt()
    assert f'PRETTY_NAME="{estate["os"]["baseline"]}"' in shell.execute("cat /etc/os-release")
    assert shell_estate["ip"] in shell.execute("ip addr")
    assert "sshd" in shell.execute("ps aux")
    assert "command not found" not in shell.execute("ls -la")


def test_fake_shell_tracks_cwd_and_never_executes():
    estate = identity.current()
    shell = FakeShell()
    assert shell.execute("cd /srv/backup") == ""
    assert shell.execute("pwd").strip() == "/srv/backup"
    assert estate["ftp"]["finance_file"] in shell.execute("ls")
    uploaded = shell.execute("touch note.txt")
    assert uploaded == ""
    assert "note.txt" in shell.execute("ls")
    assert "Connection refused" in shell.execute("curl http://" + estate["shell"]["dns_ip"])


def test_fake_shell_recon_commands_are_consistent():
    estate = identity.current()
    shell_estate = estate["shell"]
    shell = FakeShell()
    assert shell.execute("hostname -I").strip() == shell_estate["ip"]
    assert shell.execute("hostname -f").strip() == estate["hosts"]["ssh"]
    assert shell.execute("nproc").strip() == str(shell_estate["cpu"]["cores"])
    assert shell_estate["cpu"]["model"] in shell.execute("cat /proc/cpuinfo")
    uptime_first = shell.execute("cat /proc/uptime").split()[0]
    assert uptime_first.endswith(".23")
    assert int(uptime_first.split(".", 1)[0]) >= 60
    assert "MemTotal:" in shell.execute("cat /proc/meminfo")
    assert estate["os"]["baseline"] in shell.execute("lsb_release -a")
    assert "Hypervisor vendor:     KVM" in shell.execute("lscpu")
    assert f"{shell_estate['ip']}/{shell_estate['cidr'].split('/')[1]}" in shell.execute("ip -4 addr")
    assert f"default via {shell_estate['gateway']}" in shell.execute("ip route")
    hosts_head = shell.execute("head -n 2 /etc/hosts").splitlines()
    assert hosts_head[0] == "127.0.0.1 localhost"
    assert estate["hosts"]["ssh"] in hosts_head[1]
    assert shell_estate["dc_ip"] in shell.execute(
        f"grep -i {shell_estate['dc_host'].split('.', 1)[0]} /etc/hosts"
    )
    assert "/usr/sbin/sshd" in shell.execute("which sshd")
    assert shell_estate["hostname"] in shell.execute("tail -n 2 /var/log/syslog")
    assert shell.execute("wc -l /etc/hosts").split()[0] == "4"
    assert shell.execute("cd ~") == ""
    assert shell.execute("pwd").strip() == "/root"
