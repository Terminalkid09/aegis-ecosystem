"""Deterministic shell used when the isolated sandbox is unavailable.

The honeypot must not answer every command with ``command not found``: that is
an immediate fingerprint.  This module provides a small, read-only view of a
plausible Ubuntu host built from the active decoy estate.  It never executes
anything on the host.  When the broker is healthy the real sandbox is used
instead.
"""
from __future__ import annotations

import posixpath
import shlex
import time
from datetime import datetime, timezone

from honeypot import identity

_CODENAME_NAMES = {"jammy": "Jammy Jellyfish", "focal": "Focal Fossa", "noble": "Noble Numbat"}
_INTEL_FLAGS = (
    "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 "
    "clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp "
    "lm constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology cpuid "
    "tsc_known_freq pni pclmulqdq dtes64 monitor ds_cpl vmx smx est tm2 ssse3 "
    "sdbg fma cx16 xtpr pdcm pcid sse4_1 sse4_2 x2apic movbe popcnt "
    "tsc_deadline_timer aes xsave avx f16c rdrand lahf_lm abm 3dnowprefetch "
    "cpuid_fault invpcid_single ssbd ibrs ibpb stibp tpr_shadow vnmi flexpriority "
    "ept vpid ept_ad fsgsbase tsc_adjust bmi1 hle avx2 smep bmi2 erms invpcid "
    "rtm mpx rdseed adx smap clflushopt xsaveopt xsavec xgetbv1 xsaves"
)


def _cpuinfo_text(cpu: dict) -> str:
    blocks = []
    cores = int(cpu.get("cores", 4))
    for index in range(cores):
        blocks.append(
            "processor\t: {index}\n"
            "vendor_id\t: {vendor}\n"
            "cpu family\t: {family}\n"
            "model\t\t: {model_id}\n"
            "model name\t: {model}\n"
            "stepping\t: {stepping}\n"
            "microcode\t: {microcode}\n"
            "cpu MHz\t\t: {mhz:.3f}\n"
            "cache size\t: {cache} KB\n"
            "physical id\t: 0\n"
            "siblings\t: {cores}\n"
            "core id\t\t: {index}\n"
            "cpu cores\t: {cores}\n"
            "flags\t\t: {flags}\n"
            "vmx flags\t: vnmi preemption_timer posted_intr invvpid ept_x_only "
            "ept_ad flexpriority ept vpid\n"
            "bugs\t\t: spectre_v1 spectre_v2 spec_store_bypass swapgs "
            "itlb_multihit srbds\n"
            "bogomips\t: {bogomips:.2f}\n"
            "clflush size\t: 64\n"
            "cache_alignment\t: 64\n"
            "address sizes\t: 39 bits physical, 48 bits virtual\n"
            "power management:\n\n".format(
                index=index,
                vendor=cpu.get("vendor", "GenuineIntel"),
                family=cpu.get("family", 6),
                model_id=cpu.get("model_id", 158),
                model=cpu.get("model", ""),
                stepping=cpu.get("stepping", 13),
                microcode=cpu.get("microcode", "0xf4"),
                mhz=float(cpu.get("mhz", 3000.0)),
                cache=int(cpu.get("cache_kb", 8192)),
                cores=cores,
                flags=_INTEL_FLAGS,
                bogomips=float(cpu.get("bogomips", 6000.0)),
            )
        )
    return "".join(blocks)


def _lscpu_text(cpu: dict) -> str:
    cores = int(cpu.get("cores", 4))
    mhz = float(cpu.get("mhz", 3000.0))
    cache_kb = int(cpu.get("cache_kb", 8192))
    return (
        "Architecture:            x86_64\n"
        "  CPU op-mode(s):        32-bit, 64-bit\n"
        "  Address sizes:         39 bits physical, 48 bits virtual\n"
        "  Byte Order:            Little Endian\n"
        f"CPU(s):                  {cores}\n"
        f"  On-line CPU(s) list:   0-{cores - 1}\n"
        f"Vendor ID:               {cpu.get('vendor', 'GenuineIntel')}\n"
        f"  Model name:            {cpu.get('model', '')}\n"
        f"    CPU family:          {cpu.get('family', 6)}\n"
        f"    Model:               {cpu.get('model_id', 158)}\n"
        "    Thread(s) per core:  1\n"
        f"    Core(s) per socket:  {cores}\n"
        "    Socket(s):           1\n"
        f"    Stepping:            {cpu.get('stepping', 13)}\n"
        f"    CPU max MHz:         {mhz:.4f}\n"
        f"    CPU min MHz:         {mhz * 0.235:.4f}\n"
        f"    BogoMIPS:            {float(cpu.get('bogomips', 6000.0)):.2f}\n"
        "    Flags:               " + _INTEL_FLAGS + "\n"
        "Virtualization features:\n"
        "  Virtualization:        VT-x\n"
        "  Hypervisor vendor:     KVM\n"
        "  Virtualization type:   full\n"
        "Caches (sum of all):\n"
        f"  L1d:                   64 KiB ({cores} instances)\n"
        f"  L1i:                   64 KiB ({cores} instances)\n"
        f"  L2:                    4 MiB ({cores} instances)\n"
        f"  L3:                    {cache_kb // 1024} MiB (1 instance)\n"
    )


def _gib(kb: int) -> str:
    value = kb / 1048576
    return f"{value:.1f}Gi" if value >= 1 else f"{int(kb / 1024)}Mi"


def _uptime_seconds(shell: dict) -> int:
    return max(60, int(time.time()) - int(shell.get("boot_time", int(time.time()) - 3600)))


class FakeShell:
    def __init__(
        self,
        hostname: str | None = None,
        user: str = "root",
    ):
        estate = identity.current()
        shell = estate["shell"]
        os_profile = estate["os"]
        cpu = shell["cpu"]
        docs = shell["files"]
        self.estate = estate
        self.shell = shell
        self.hostname = hostname or identity.short_hostname("ssh")
        self.user = user or "root"
        self.home = f"/home/{self.user}" if self.user != "root" else "/root"
        self.cwd = self.home
        self.history: list[str] = []
        self.dirs = {
            "/", "/root", "/home", "/tmp", "/var", "/var/www",
            "/var/www/html", "/etc", "/etc/nginx", "/opt", "/srv",
            "/srv/backup", "/proc", "/sys", "/var/log", self.cwd,
        }
        passwd_extra = ""
        if self.user != "root":
            passwd_extra = (
                f"{self.user}:x:1000:1000:{self.user}:{self.cwd}:/bin/bash\n"
            )
        fqdn = self.hostname if "." in self.hostname else f"{self.hostname}.{identity.DOMAIN}"
        uptime = _uptime_seconds(shell)
        boot_dt = datetime.fromtimestamp(int(shell["boot_time"]), timezone.utc)
        log_month = boot_dt.strftime("%b %d")
        pids = shell["pids"]
        mem_total = int(shell["mem_total_kb"])
        load = shell["load"]
        codename = os_profile.get("codename", "jammy")
        version_name = _CODENAME_NAMES.get(codename, codename.title())
        self.files = {
            "/etc/hostname": self.hostname + "\n",
            "/etc/machine-id": docs["machine_id"] + "\n",
            "/etc/hosts": (
                "127.0.0.1 localhost\n"
                "127.0.1.1 " + fqdn + " " + self.hostname + "\n"
                f"{shell['dc_ip']} {shell['dc_host']} {shell['dc_host'].split('.', 1)[0]}\n"
                f"{shell['vault_ip']} {shell['vault_host']} {shell['vault_host'].split('.', 1)[0]}\n"
            ),
            "/etc/resolv.conf": (
                f"nameserver {shell['dns_ip']}\nsearch {identity.DOMAIN}\n"
            ),
            "/etc/lsb-release": (
                f"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={os_profile['release']}\n"
                f"DISTRIB_CODENAME={codename}\n"
                f'DISTRIB_DESCRIPTION="{os_profile["baseline"]}"\n'
            ),
            "/proc/version": (
                f"Linux version {os_profile['kernel']} (buildd@{os_profile['build_id']}) "
                f"({os_profile['gcc_pkg']}, GNU ld "
                f"(GNU Binutils for Ubuntu) {os_profile['binutils']}) "
                f"#{os_profile['kernel_build']}\n"
            ),
            "/proc/cpuinfo": _cpuinfo_text(cpu),
            "/proc/meminfo": (
                f"MemTotal:        {mem_total} kB\n"
                f"MemFree:          {int(shell['mem_free_kb'])} kB\n"
                f"MemAvailable:    {int(shell['mem_available_kb'])} kB\n"
                f"Buffers:          {int(shell['buffers_kb'])} kB\n"
                f"Cached:          {int(shell['cached_kb'])} kB\n"
                "SwapCached:            0 kB\n"
                f"SwapTotal:       {int(shell['swap_total_kb'])} kB\n"
                f"SwapFree:        {int(shell['swap_free_kb'])} kB\n"
            ),
            "/proc/uptime": f"{uptime}.23 {uptime * 2}.01\n",
            "/proc/loadavg": (
                f"{load[0]:.2f} {load[1]:.2f} {load[2]:.2f} "
                f"1/{shell['tasks']} {shell['last_pid']}\n"
            ),
            "/var/log/syslog": (
                f"{log_month} 09:12:01 {self.hostname} systemd[1]: Started Daily apt download activities.\n"
                f"{log_month} 09:13:44 {self.hostname} sshd[{pids['sshd']}]: Server listening on 0.0.0.0 port 22.\n"
                f"{log_month} 09:15:10 {self.hostname} cron[{pids['cron']}]: (CRON) INFO (pidfile fd = 3)\n"
            ),
            "/etc/os-release": (
                f'PRETTY_NAME="{os_profile["baseline"]}"\n'
                'NAME="Ubuntu"\n'
                f'VERSION_ID="{os_profile["release"]}"\n'
                f'VERSION="{os_profile["baseline"]} ({version_name})"\n'
                'ID=ubuntu\nID_LIKE=debian\n'
                'HOME_URL="https://www.ubuntu.com/"\n'
            ),
            "/etc/passwd": (
                "root:x:0:0:root:/root:/bin/bash\n"
                "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
                + passwd_extra
            ),
            "/etc/issue": f"{os_profile['baseline']} \\n \\l\n\n",
            "/var/www/html/index.html": (
                f"<!DOCTYPE html><html><head><title>{estate['http']['portal_title']}</title></head>"
                f"<body><h1>{estate['http']['portal_title']}</h1>"
                "<p>Authorized users only.</p></body></html>\n"
            ),
            "/var/www/html/robots.txt": "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n",
            "/root/.bash_history": "\n".join(docs["bash_history"]) + "\n",
            "/srv/backup/README.txt": (
                f"Nightly backup target. Restore from {shell['vault_host']} "
                f"({shell['vault_ip']}).\n"
            ),
            f"/srv/backup/{docs['backup_file']}": (
                f"Nightly backup target: {shell['vault_host']}\n"
                "Retention: 14 days\n"
            ),
            f"/srv/backup/{docs['finance_file']}": docs["finance_content"],
        }
        if self.user != "root":
            self.files[f"/home/{self.user}/.bash_history"] = self.files["/root/.bash_history"]

    def prompt(self) -> str:
        short = self.cwd if self.cwd != "/" else "/"
        symbol = "#" if self.user == "root" else "$"
        return f"{self.user}@{self.hostname}:{short}{symbol} "

    def execute(self, line: str) -> str:
        line = line.strip()
        if not line:
            return ""
        self.history.append(line[:512])
        try:
            parts = shlex.split(line)
        except ValueError:
            return "bash: syntax error: unexpected end of file"
        if not parts:
            return ""
        cmd, args = parts[0], parts[1:]

        if cmd in {"exit", "logout", "quit"}:
            return ""
        if cmd == "pwd":
            return self.cwd + "\n"
        if cmd == "whoami":
            return self.user + "\n"
        if cmd == "id":
            if self.user == "root":
                return "uid=0(root) gid=0(root) groups=0(root)\n"
            return (
                f"uid=1000({self.user}) gid=1000({self.user}) "
                f"groups=1000({self.user}),27(sudo)\n"
            )
        if cmd == "hostname":
            if any(flag in args for flag in ("-I", "-i", "--ip-address", "--all-ip-addresses")):
                return self.shell["ip"] + "\n"
            if any(flag in args for flag in ("-f", "--fqdn", "--long")):
                return self.shell["fqdn"] + "\n"
            return self.hostname + "\n"
        if cmd == "nproc":
            return f"{int(self.shell['cpu'].get('cores', 4))}\n"
        if cmd == "lscpu":
            return _lscpu_text(self.shell["cpu"])
        if cmd == "lsb_release":
            os_profile = self.shell["os"]
            if "-a" in args or "--all" in args:
                return (
                    f"Distributor ID:\tUbuntu\nDescription:\t{os_profile['baseline']}\n"
                    f"Release:\t{os_profile['release']}\nCodename:\t{os_profile['codename']}\n"
                )
            if "-d" in args:
                return f"Description:\t{os_profile['baseline']}\n"
            if "-r" in args:
                return f"Release:\t{os_profile['release']}\n"
            if "-c" in args:
                return f"Codename:\t{os_profile['codename']}\n"
            return "Ubuntu\n"
        if cmd == "which":
            targets = {
                "bash": "/usr/bin/bash", "cat": "/usr/bin/cat", "curl": "/usr/bin/curl",
                "df": "/usr/bin/df", "find": "/usr/bin/find", "git": "/usr/bin/git",
                "grep": "/usr/bin/grep", "head": "/usr/bin/head", "hostname": "/usr/bin/hostname",
                "ls": "/usr/bin/ls", "nano": "/usr/bin/nano", "nproc": "/usr/bin/nproc",
                "python3": "/usr/bin/python3", "rsync": "/usr/bin/rsync", "scp": "/usr/bin/scp",
                "ssh": "/usr/bin/ssh", "sudo": "/usr/bin/sudo", "systemctl": "/usr/bin/systemctl",
                "tail": "/usr/bin/tail", "tar": "/usr/bin/tar", "vim": "/usr/bin/vim",
                "wget": "/usr/bin/wget", "which": "/usr/bin/which", "whoami": "/usr/bin/whoami",
                "wc": "/usr/bin/wc", "ip": "/usr/sbin/ip", "sshd": "/usr/sbin/sshd",
                "nginx": "/usr/sbin/nginx", "mysqld": "/usr/sbin/mysqld",
            }
            if args:
                found = [targets[arg] for arg in args if arg in targets]
                return "\n".join(found) + ("\n" if found else "")
            return ""
        if cmd in {"head", "tail"}:
            count = 10
            files = []
            i = 0
            while i < len(args):
                arg = args[i]
                if arg in ("-n", "--lines") and i + 1 < len(args):
                    try:
                        count = int(args[i + 1])
                    except ValueError:
                        pass
                    i += 2
                    continue
                if arg.startswith("-") and arg[1:].isdigit():
                    count = int(arg[1:])
                elif arg.startswith("-n") and arg[2:].isdigit():
                    count = int(arg[2:])
                elif not arg.startswith("-"):
                    files.append(arg)
                i += 1
            if not files:
                return ""
            path = self._resolve(files[0])
            if path not in self.files:
                return f"{cmd}: cannot open '{files[0]}' for reading: No such file or directory\n"
            lines = self.files[path].splitlines(keepends=True)
            if cmd == "head":
                return "".join(lines[: max(0, count)])
            return "".join(lines[-max(0, count):])
        if cmd == "wc":
            show_lines = any(a == "-l" or a.startswith("-") and "l" in a for a in args)
            show_words = any(a == "-w" or a.startswith("-") and "w" in a for a in args)
            show_bytes = any(a == "-c" or a.startswith("-") and "c" in a for a in args)
            files = [a for a in args if not a.startswith("-")]
            if not files:
                return ""
            path = self._resolve(files[0])
            if path not in self.files:
                return f"wc: {files[0]}: No such file or directory\n"
            content = self.files[path]
            counts: list[str] = []
            if show_lines:
                counts.append(str(len(content.splitlines())))
            if show_words:
                counts.append(str(len(content.split())))
            if show_bytes:
                counts.append(str(len(content.encode("utf-8"))))
            if not counts:
                counts = [str(len(content.splitlines())), str(len(content.split()))]
            return " ".join(counts) + f" {files[0]}\n"
        if cmd == "uname":
            os_profile = self.shell["os"]
            if "-a" in args:
                return (
                    f"Linux {self.hostname} {os_profile['kernel']} "
                    f"#{os_profile['kernel_build']} x86_64 x86_64 x86_64 GNU/Linux\n"
                )
            if "-r" in args:
                return os_profile["kernel"] + "\n"
            return "Linux\n"
        if cmd == "cd":
            return self._cd(args[0] if args else self.home)
        if cmd == "ls":
            return self._ls(args)
        if cmd == "cat":
            return self._cat(args)
        if cmd == "echo":
            text = " ".join(args)
            text = text.replace("$USER", self.user).replace("$HOSTNAME", self.hostname)
            return text + "\n"
        if cmd == "ps":
            pids = self.shell["pids"]
            return (
                "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                f"root           1  0.0  0.1 167424 11820 ?        Ss   Nov20   0:03 /sbin/init\n"
                f"root         {pids['sshd']:>4d}  0.0  0.2 235612 20112 ?        Ss   Nov20   0:00 /usr/sbin/sshd -D\n"
                f"www-data     {pids['nginx']:>4d}  0.0  0.3 456220 30212 ?        S    Nov20   0:01 nginx: worker process\n"
                f"root         {pids['cron']:>4d}  0.0  0.1  12112  4320 ?        Ss   Nov20   0:00 cron\n"
                f"mysql        {pids['mysqld']:>4d}  0.1  4.8 1212800 184220 ?      Ssl  Nov20   0:06 /usr/sbin/mysqld\n"
            )
        if cmd in {"ip", "ifconfig"}:
            prefix_len = sum(bin(int(part)).count("1") for part in self.shell["netmask"].split("."))
            if cmd == "ip" and args and args[0] == "route":
                return (
                    f"default via {self.shell['gateway']} dev eth0 proto static\n"
                    f"{self.shell['cidr']} dev eth0 proto kernel scope link src {self.shell['ip']}\n"
                )
            return (
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\n"
                f"    inet {self.shell['ip']}/{prefix_len} brd {self.shell['broadcast']} scope global eth0\n"
            )
        if cmd in {"ss", "netstat"}:
            pids = self.shell["pids"]
            return (
                "State   Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n"
                f"LISTEN  0      128    0.0.0.0:22          0.0.0.0:*     users:((\"sshd\",pid={pids['sshd']},fd=3))\n"
                f"LISTEN  0      511    0.0.0.0:80          0.0.0.0:*     users:((\"nginx\",pid={pids['nginx']},fd=6))\n"
                f"LISTEN  0      128    127.0.0.1:3306      0.0.0.0:*     users:((\"mysqld\",pid={pids['mysqld']},fd=22))\n"
            )
        if cmd == "df":
            return (
                "Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/sda1        79G   31G   44G  42% /\n"
                "tmpfs           1.6G     0  1.6G   0% /dev/shm\n"
            )
        if cmd == "free":
            total = int(self.shell["mem_total_kb"])
            free = int(self.shell["mem_free_kb"])
            buffers = int(self.shell["buffers_kb"])
            cached = int(self.shell["cached_kb"])
            available = int(self.shell["mem_available_kb"])
            used = max(0, total - free - buffers - cached)
            return (
                "               total        used        free      shared  buff/cache   available\n"
                f"Mem:           {_gib(total):>7}    {_gib(used):>7}    {_gib(free):>7}        12Mi    {_gib(buffers + cached):>7}    {_gib(available):>7}\n"
                f"Swap:          {_gib(int(self.shell['swap_total_kb'])):>7}          0B    {_gib(int(self.shell['swap_free_kb'])):>7}\n"
            )
        if cmd == "uptime":
            up = _uptime_seconds(self.shell)
            days, remainder = divmod(up, 86400)
            hours, remainder = divmod(remainder, 3600)
            minutes = remainder // 60
            if days:
                up_text = f"{days} days, {hours:2d}:{minutes:02d}"
            else:
                up_text = f"{hours:2d}:{minutes:02d}"
            load = self.shell["load"]
            now = datetime.now(timezone.utc)
            return (
                f" {now:%H:%M:%S} up {up_text},  1 user,  "
                f"load average: {load[0]:.2f}, {load[1]:.2f}, {load[2]:.2f}\n"
            )
        if cmd == "date":
            return datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y") + "\n"
        if cmd == "history":
            return "\n".join(f"{i + 1:5d}  {item}" for i, item in enumerate(self.history)) + "\n"
        if cmd == "env":
            return (
                f"USER={self.user}\nHOME={self.cwd}\nSHELL=/bin/bash\n"
                f"HOSTNAME={self.hostname}\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
                "LANG=en_US.UTF-8\n"
            )
        if cmd == "sudo":
            if "-l" in args:
                return (
                    f"Matching Defaults entries for {self.user} on {self.hostname}:\n"
                    "    env_reset, mail_badpass\n"
                )
            return "sudo: a terminal is required to read the password; either use the -S option\n"
        if cmd == "systemctl":
            unit = args[-1] if args else "nginx"
            return f"● {unit}.service - {unit}\n     Loaded: loaded (/lib/systemd/system/{unit}.service; enabled)\n     Active: active (running)\n"
        if cmd == "docker":
            return "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n"
        if cmd in {"wget", "curl"}:
            target = f"{self.shell['dc_ip']}:8080"
            return (
                f"curl: (7) Failed to connect to {target} after 3001 ms: Connection refused\n"
                if cmd == "curl"
                else f"Connecting to {target}... failed: Connection refused.\n"
            )
        if cmd in {"apt", "apt-get", "dpkg"}:
            return "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
        if cmd == "touch":
            for name in args:
                self.files[self._resolve(name)] = ""
            return ""
        if cmd == "mkdir":
            for name in [a for a in args if not a.startswith("-")]:
                self.dirs.add(self._resolve(name))
            return ""
        if cmd == "rm":
            for name in [a for a in args if not a.startswith("-")]:
                self.files.pop(self._resolve(name), None)
            return ""
        if cmd == "find":
            return "\n".join(sorted(self.files)) + "\n"
        if cmd == "grep":
            ignore_case = any(arg.startswith("-") and "i" in arg for arg in args)
            positional = [arg for arg in args if not arg.startswith("-")]
            if len(positional) >= 2:
                needle, path = positional[0], self._resolve(positional[1])
                if path in self.files:
                    haystack = needle.lower() if ignore_case else needle
                    multiple = len(positional) >= 3
                    hits = []
                    for row in self.files[path].splitlines():
                        probe = row.lower() if ignore_case else row
                        if haystack in probe:
                            hits.append(f"{path}:{row}" if multiple else row)
                    return "\n".join(hits) + ("\n" if hits else "")
            return ""
        return f"bash: {cmd}: command not found\n"

    def _resolve(self, path: str) -> str:
        if path in {"", "."}:
            return self.cwd
        if path == "~":
            return self.home
        if path.startswith("~/"):
            return posixpath.normpath(posixpath.join(self.home, path[2:]))
        if path == "..":
            return posixpath.dirname(self.cwd) or "/"
        if path.startswith("/"):
            return posixpath.normpath(path)
        return posixpath.normpath(posixpath.join(self.cwd, path))

    def _cd(self, path: str) -> str:
        target = self._resolve(path)
        if target in self.dirs:
            self.cwd = target
            return ""
        return f"bash: cd: {path}: No such file or directory\n"

    def _ls(self, args: list[str]) -> str:
        long = any(arg.startswith("-") and "l" in arg for arg in args)
        target = self._resolve(next((a for a in args if not a.startswith("-")), "."))
        if target in self.files:
            return target.split("/")[-1] + "\n"
        if target not in self.dirs:
            return f"ls: cannot access '{target}': No such file or directory\n"
        children = sorted(
            {p[len(target.rstrip('/')) + 1:].split("/")[0]
             for p in list(self.dirs) + list(self.files)
             if p.startswith(target.rstrip("/") + "/") and p != target}
        )
        if long:
            rows = [
                "total 32",
                "drwxr-xr-x  2 root root 4096 Nov 20 09:12 .",
                "drwxr-xr-x 18 root root 4096 Nov 19 18:04 ..",
            ]
            rows += [f"-rw-r--r--  1 root root  128 Nov 20 09:12 {name}" for name in children]
            return "\n".join(rows) + "\n"
        return "  ".join(children) + ("\n" if children else "")

    def _cat(self, args: list[str]) -> str:
        if not args:
            return ""
        path = self._resolve(args[0])
        if path in self.files:
            return self.files[path]
        return f"cat: {args[0]}: No such file or directory\n"
