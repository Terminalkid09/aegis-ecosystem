"""Generate a complete, instance-specific decoy estate.

The estate is the single source of truth for the fake company observed by an
attacker across all nine protocol sensors and the optional high-interaction
VM.  Every value is generated locally with a CSPRNG (or a caller-supplied seed
for deterministic tests/labs), so two Kraken instances do not share the same
domain, hosts, decoy documents, database/cache contents, internal credentials
or VM hardware.  All of this is decoy data: it is never used to authenticate a
real account or reach a real host.
"""
from __future__ import annotations

import hashlib
import ipaddress
import random
import secrets
import time
import uuid
from typing import Any

ESTATE_VERSION = 1

_WORD_PREFIXES = (
    "Alder", "Bracken", "Calder", "Dunmore", "Easton", "Fenwick",
    "Glenrock", "Hartwell", "Iver", "Juniper", "Kestrel", "Linden",
    "Marlow", "Northgate", "Oakhaven", "Pinecrest", "Quarry", "Redwood",
    "Stonebridge", "Thornbury", "Uplands", "Vale", "Westmere", "Yarrow",
)
_WORD_SUFFIXES = (
    "Systems", "Logistics", "Manufacturing", "Holdings", "Health",
    "Financial", "Analytics", "Foods", "Materials", "Networks",
    "Dynamics", "Solutions", "Group", "Industries", "Partners",
    "Supply", "Labs", "Distribution",
)

_OS_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "id": "ubuntu-2204-3",
        "baseline": "Ubuntu 22.04.3 LTS",
        "release": "22.04",
        "codename": "jammy",
        "kernel": "5.15.0-91-generic",
        "kernel_build": "101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023",
        "build_id": "lcy02-amd64-024",
        "gcc_pkg": "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0",
        "binutils": "2.38",
        "ssh": "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
        "apache": "Apache/2.4.52 (Ubuntu)",
        "apache_version": "2.4.52",
        "php": "8.1.2-1ubuntu2.14",
        "mysql": "8.0.36-0ubuntu0.22.04.1",
        "mysql_base": "8.0.36",
        "redis": "7.0.15",
        "vsftpd": "3.0.5",
    },
    {
        "id": "ubuntu-2204-4",
        "baseline": "Ubuntu 22.04.4 LTS",
        "release": "22.04",
        "codename": "jammy",
        "kernel": "5.15.0-105-generic",
        "kernel_build": "114-Ubuntu SMP Tue Feb 20 13:22:40 UTC 2024",
        "build_id": "lcy02-amd64-039",
        "gcc_pkg": "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0",
        "binutils": "2.38",
        "ssh": "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
        "apache": "Apache/2.4.52 (Ubuntu)",
        "apache_version": "2.4.52",
        "php": "8.1.2-1ubuntu2.17",
        "mysql": "8.0.36-0ubuntu0.22.04.1",
        "mysql_base": "8.0.36",
        "redis": "7.0.15",
        "vsftpd": "3.0.5",
    },
    {
        "id": "ubuntu-2204-5",
        "baseline": "Ubuntu 22.04.5 LTS",
        "release": "22.04",
        "codename": "jammy",
        "kernel": "5.15.0-122-generic",
        "kernel_build": "132-Ubuntu SMP Thu Aug 22 14:15:33 UTC 2024",
        "build_id": "lcy02-amd64-077",
        "gcc_pkg": "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0",
        "binutils": "2.38",
        "ssh": "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
        "apache": "Apache/2.4.52 (Ubuntu)",
        "apache_version": "2.4.52",
        "php": "8.1.2-1ubuntu2.19",
        "mysql": "8.0.39-0ubuntu0.22.04.1",
        "mysql_base": "8.0.39",
        "redis": "7.0.15",
        "vsftpd": "3.0.5",
    },
)

_CPU_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "model": "Intel(R) Xeon(R) E-2224 CPU @ 3.40GHz",
        "vendor": "GenuineIntel", "family": 6, "model_id": 158,
        "stepping": 13, "microcode": "0xf4", "mhz": 3399.998,
        "bogomips": 6799.99, "cache_kb": 8192, "cores": 4,
    },
    {
        "model": "Intel(R) Xeon(R) E-2276G CPU @ 3.80GHz",
        "vendor": "GenuineIntel", "family": 6, "model_id": 158,
        "stepping": 10, "microcode": "0xf4", "mhz": 3799.998,
        "bogomips": 7599.99, "cache_kb": 12288, "cores": 6,
    },
    {
        "model": "Intel(R) Xeon(R) Silver 4210R CPU @ 2.40GHz",
        "vendor": "GenuineIntel", "family": 6, "model_id": 85,
        "stepping": 7, "microcode": "0x5003604", "mhz": 2400.000,
        "bogomips": 4799.99, "cache_kb": 14080, "cores": 10,
    },
    {
        "model": "Intel(R) Core(TM) i7-9700 CPU @ 3.00GHz",
        "vendor": "GenuineIntel", "family": 6, "model_id": 158,
        "stepping": 13, "microcode": "0xea", "mhz": 3000.000,
        "bogomips": 6000.00, "cache_kb": 12288, "cores": 8,
    },
)

_MEMORY_PROFILES_KB = (2039000, 3942068, 8118000)

_DEPARTMENTS = (
    "finance", "operations", "procurement", "sales", "hr", "it", "legal",
)
_VENDORS = (
    "Cedarline Supply", "Brightpath Logistics", "Ironwood Consulting",
    "Harborview Services", "Larkspur Chemicals", "Meridian Freight",
    "Silverbrook Packaging", "Summit Ridge Energy", "Tidewater Parts",
    "Vespera Office Group", "Wrenfield Analytics", "Kestrel Facilities",
)
_DB_NAMES = ("corpdb", "erpdb", "intranet", "opsdb", "billing", "hrms")
_ADMIN_USERS = ("dbadmin", "sqladmin", "dbops", "mysqladmin")
_APP_USERS = ("appuser", "webapp", "svc_erp", "erp_svc")
_TABLE_POOL = (
    ("users", ("id", "username", "email", "created_at")),
    ("invoices", ("id", "vendor", "amount", "status")),
    ("sessions", ("id", "user_id", "token_hash", "expires_at")),
    ("audit_log", ("id", "actor", "action", "created_at")),
    ("customers", ("id", "name", "contact", "region")),
    ("orders", ("id", "customer_id", "total", "status")),
)
_WINDOWS_MODELS: tuple[dict[str, str], ...] = (
    {
        "manufacturer": "Dell Inc.", "family": "OptiPlex", "product": "OptiPlex 7090",
        "bios_vendor": "Dell Inc.", "bios_prefix": "1.", "board_prefix": "0",
        "acpi_oem_id": "DELL", "acpi_oem_table_id": "OPTIPLEX",
        "cpu_manufacturer": "Intel(R) Corporation",
        "cpu_model": "Intel(R) Core(TM) i7-11700 CPU @ 2.50GHz",
        "cpu_max_speed_mhz": 4900, "cpu_current_speed_mhz": 2500,
        "mac_prefix": "3c:52:82",
    },
    {
        "manufacturer": "HP", "family": "EliteDesk", "product": "HP EliteDesk 800 G6 Desktop Mini",
        "bios_vendor": "HP", "bios_prefix": "S21", "board_prefix": "8",
        "acpi_oem_id": "HP", "acpi_oem_table_id": "ELITEDESK",
        "cpu_manufacturer": "Intel(R) Corporation",
        "cpu_model": "Intel(R) Core(TM) i7-10700T CPU @ 2.00GHz",
        "cpu_max_speed_mhz": 4500, "cpu_current_speed_mhz": 2000,
        "mac_prefix": "3c:d9:2b",
    },
    {
        "manufacturer": "Lenovo", "family": "ThinkCentre", "product": "ThinkCentre M90q Gen 2",
        "bios_vendor": "Lenovo", "bios_prefix": "M2", "board_prefix": "3",
        "acpi_oem_id": "LENOVO", "acpi_oem_table_id": "THINKCEN",
        "cpu_manufacturer": "Intel(R) Corporation",
        "cpu_model": "Intel(R) Core(TM) i7-11700T CPU @ 1.40GHz",
        "cpu_max_speed_mhz": 4600, "cpu_current_speed_mhz": 1900,
        "mac_prefix": "54:e1:ad",
    },
)
_DISK_MODELS = (
    "SanDisk SD8SBAT-064G-1122",
    "Samsung SSD 870 EVO 500GB",
    "Kingston SA400S37240G",
    "WDC WD10EZEX-08WN4A0",
    "Crucial MX500 500GB",
)
_OPTICAL_MODELS = (
    "HL-DT-ST DVDRAM GH24NSD5",
    "PLDS DVD+-RW DU-8A5LH",
    "hp DVD Writer 1260t",
)


def _slug(value: str) -> str:
    return "".join(ch for ch in value.lower() if ch.isalnum())


def _serial(rng: random.Random, length: int = 7) -> str:
    alphabet = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    return "".join(rng.choice(alphabet) for _ in range(length))


def _digits(rng: random.Random, count: int) -> str:
    return "".join(rng.choice("0123456789") for _ in range(count))


def _hex(rng: random.Random, count: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(count))


def _password(rng: random.Random, length: int = 20) -> str:
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "!@#%+=_-"
    pool = upper + lower + digits + symbols
    chars = [
        rng.choice(upper), rng.choice(lower), rng.choice(digits),
        rng.choice(symbols),
    ]
    chars.extend(rng.choice(pool) for _ in range(length - len(chars)))
    rng.shuffle(chars)
    return "".join(chars)


def _mac(rng: random.Random, prefix: str) -> str:
    suffix = [rng.randint(0, 255) for _ in range(3)]
    return ":".join([prefix] + [f"{part:02x}" for part in suffix])


def _uuid(rng: random.Random) -> str:
    raw = bytearray(rng.getrandbits(8) for _ in range(16))
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    value = uuid.UUID(bytes=bytes(raw))
    return str(value)


def _format_date(rng: random.Random) -> str:
    month = rng.randint(1, 12)
    day = rng.randint(1, 28)
    year = rng.choice((2021, 2022, 2023))
    return f"{month:02d}/{day:02d}/{year}"


def _private_network(rng: random.Random) -> dict[str, str]:
    kind = rng.choices(("10", "172", "192"), weights=(55, 25, 20), k=1)[0]
    if kind == "10":
        base = f"10.{rng.randint(16, 240)}.{rng.randint(0, 250)}.0/24"
    elif kind == "172":
        base = f"172.{rng.randint(16, 31)}.{rng.randint(0, 250)}.0/24"
    else:
        base = f"192.168.{rng.randint(0, 250)}.0/24"
    network = ipaddress.IPv4Network(base, strict=True)
    prefix = str(network.network_address).rsplit(".", 1)[0]
    used: set[int] = {1, 10}

    def pick(low: int = 20, high: int = 220) -> str:
        while True:
            octet = rng.randint(low, high)
            if octet not in used:
                used.add(octet)
                return f"{prefix}.{octet}"

    return {
        "cidr": str(network),
        "netmask": str(network.netmask),
        "broadcast": str(network.broadcast_address),
        "subnet_prefix": prefix,
        "gateway": f"{prefix}.1",
        "dc_ip": f"{prefix}.10",
        "dns_ip": f"{prefix}.10",
        "vault_ip": pick(20, 27),
        "ssh_ip": pick(30, 80),
        "http_ip": pick(30, 80),
        "ftp_ip": pick(30, 80),
        "telnet_ip": pick(30, 80),
        "smtp_ip": pick(30, 80),
        "mysql_ip": pick(30, 80),
        "redis_ip": pick(30, 80),
        "db_client_ip": pick(100, 220),
        "rdp_ip": pick(80, 200),
    }


def _org_and_domain(rng: random.Random) -> tuple[str, str, str]:
    org = f"{rng.choice(_WORD_PREFIXES)} {rng.choice(_WORD_SUFFIXES)}"
    slug = _slug(org)
    suffix = rng.choices((".local", ".lan", ".corp"), weights=(60, 20, 20), k=1)[0]
    return org, f"{slug}{suffix}", slug.upper()[:15]


def _hostnames(rng: random.Random, domain: str) -> tuple[dict[str, str], dict[str, str]]:
    http_primary = rng.choice(("intranet", "portal", "hub", "connect"))
    http_secondary = "portal" if http_primary != "portal" else "intranet"
    smb_name = rng.choice(("FS", "FILESRV", "SRV-FS", "WIN-FILE")) + "-" + _digits(
        rng, 2
    ) if rng.random() < 0.5 else rng.choice(
        ("FS-FIN01", "FS-OPS02", "FILESRV03", "WIN-FS04")
    )
    dept = rng.choice(("fin", "ops", "hr", "acc", "it", "sup"))
    rdp_short = f"ws-{dept}-{rng.randint(2, 240):03d}"
    dc_short = rng.choice(("dc01", "dc02", "dc03"))
    vault_short = rng.choice(("vault01", "vault02", "backup01"))
    shorts = {
        "ssh": f"{rng.choice(('srv-app', 'srv-linux', 'app', 'ops-srv'))}{rng.randint(1, 39):02d}",
        "http": http_primary,
        "http_secondary": http_secondary,
        "ftp": f"{rng.choice(('srv-files', 'ftp', 'nas'))}{rng.randint(1, 39):02d}",
        "telnet": f"{rng.choice(('srv-legacy', 'legacy', 'srv-old'))}{rng.randint(1, 19):02d}",
        "smtp": f"{rng.choice(('mail', 'mx', 'smtp'))}{rng.randint(1, 9):02d}"
        if rng.random() < 0.7 else "mail",
        "mysql": f"{rng.choice(('srv-db', 'db', 'sql'))}{rng.randint(1, 39):02d}",
        "redis": f"{rng.choice(('cache', 'redis'))}{rng.randint(1, 39):02d}",
        "smb": smb_name if smb_name.startswith(("FS-", "WIN-", "SRV-")) else smb_name,
        "rdp": rdp_short,
        "dc": dc_short,
        "vault": vault_short,
    }
    hosts: dict[str, str] = {}
    for key in ("ssh", "http", "ftp", "telnet", "smtp", "mysql", "redis", "rdp"):
        hosts[key] = f"{shorts[key]}.{domain}"
    hosts["http_secondary"] = f"{shorts['http_secondary']}.{domain}"
    hosts["dc"] = f"{shorts['dc']}.{domain}"
    hosts["vault"] = f"{shorts['vault']}.{domain}"
    hosts["smb"] = shorts["smb"]
    return hosts, shorts


def _csv_rows(rng: random.Random, org: str) -> str:
    lines = ["department,vendor,amount,budget_period"]
    departments = rng.sample(_DEPARTMENTS, 4)
    for dept in departments:
        vendor = rng.choice(_VENDORS)
        amount = rng.randint(1200, 98000)
        period = rng.choice(("2024-Q4", "2025-Q1", "2025-Q2", "2025-Q3", "2026-Q1"))
        lines.append(f"{dept},{vendor},{amount},{period}")
    return "\n".join(lines) + "\n"


def _decoy_documents(
    rng: random.Random, org: str, hosts: dict[str, str], domain: str, slug: str,
) -> dict[str, Any]:
    year = rng.choice((2024, 2025, 2026))
    quarter = rng.randint(1, 4)
    finance_prefix = rng.choice(("finance", "revenue", "ledger", "budget"))
    finance_name = rng.choice(
        (
            f"{finance_prefix}_q{quarter}_{year}.csv",
            f"{finance_prefix}_{year}_{_digits(rng, 2)}.csv",
        )
    )
    backup_name = rng.choice(
        ("notes.txt", "README.txt", "schedule.txt", "retention.txt")
    )
    smb_backup_name = rng.choice(("backup-notes.txt", "it-notes.txt", "restore.txt"))
    csv_text = _csv_rows(rng, org)
    ftp_files = {
        "README.txt": f"{org} file transfer service\nAuthorized users only.\n",
        finance_name: csv_text,
        f"backup/{backup_name}": (
            f"Nightly backup target: {hosts['vault']}\n"
            f"Retention: {rng.choice((7, 14, 30))} days\n"
            f"Contact: it-operations@{domain}\n"
        ),
    }
    payroll_name = rng.choice(
        (f"payroll_{year}.csv", f"hr_payroll_{year}_{_digits(rng, 2)}.csv")
    )
    smb_csv = _csv_rows(rng, org)
    smb_files = {
        "README.txt": f"{org} Windows file server. Authorized users only.\n",
        finance_name: smb_csv,
        f"HR/{payroll_name}": (
            "employee_id,department,base_salary\n"
            f"E{_digits(rng, 5)},{rng.choice(_DEPARTMENTS)},{rng.randint(42000, 118000)}\n"
            f"E{_digits(rng, 5)},{rng.choice(_DEPARTMENTS)},{rng.randint(42000, 118000)}\n"
        ),
        f"IT/{smb_backup_name}": (
            f"File server: {hosts['smb']}\nDomain: {domain}\n"
            f"Backup target: {hosts['vault']}\nRestore owner: IT Operations\n"
        ),
    }
    return {
        "year": year,
        "ftp": {
            "files": ftp_files,
            "finance_file": finance_name,
            "backup_file": f"backup/{backup_name}",
        },
        "smb": {
            "files": smb_files,
            "finance_file": finance_name,
            "raw_decoy": {"name": finance_name, "content": smb_csv},
        },
        "shell": {
            "finance_file": finance_name,
            "finance_content": csv_text,
            "backup_file": backup_name,
            "machine_id": _hex(rng, 32),
            "bash_history": [
                "apt update",
                "systemctl status nginx",
                "ls -la /srv/backup",
                f"mysql -u {rng.choice(_ADMIN_USERS)} -p {rng.choice(_DB_NAMES)}",
                "tar czf /tmp/www.tgz /var/www/html",
            ],
        },
        "slug": slug,
    }


def _mysql_estate(
    rng: random.Random, os_profile: dict[str, Any], hosts: dict[str, str],
    network: dict[str, str], org: str, domain: str,
) -> dict[str, Any]:
    app_db = rng.choice(_DB_NAMES)
    chosen_tables = rng.sample(_TABLE_POOL, 4)
    app_tables = tuple(name for name, _cols in chosen_tables)
    table_data: dict[str, dict[str, Any]] = {}
    for name, cols in chosen_tables:
        rows: list[list[str]] = []
        for _ in range(rng.randint(2, 4)):
            row: list[str] = []
            for col in cols:
                if col == "id":
                    row.append(str(rng.randint(1, 9000)))
                elif col == "vendor":
                    row.append(rng.choice(_VENDORS))
                elif col == "amount" or col == "total":
                    row.append(str(rng.randint(100, 95000)))
                elif col == "status":
                    row.append(rng.choice(("open", "paid", "pending", "closed")))
                elif col == "username" or col == "name" or col == "contact":
                    row.append(f"{rng.choice(('j', 'm', 'a', 's', 'k'))}"
                               f"{rng.choice(('smith', 'miller', 'patel', 'jones', 'lee'))}")
                elif col == "email":
                    row.append(f"user{rng.randint(10, 99)}@{domain}")
                elif col == "actor":
                    row.append(rng.choice(("svc_backup", "webapp", "admin")))
                elif col == "action":
                    row.append(rng.choice(("login", "export", "update", "read")))
                elif col == "token_hash":
                    row.append(_hex(rng, 16))
                elif col == "expires_at" or col == "created_at":
                    row.append(f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d} "
                               f"{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:00")
                else:
                    row.append(f"val-{_digits(rng, 4)}")
            rows.append(row)
        table_data[name] = {
            "columns": list(cols),
            "rows": rows,
        }
    admin_user = rng.choice(_ADMIN_USERS)
    return {
        "hostname": hosts["mysql"],
        "port": "3306",
        "version": os_profile["mysql"],
        "innodb_version": os_profile["mysql_base"],
        "placeholder_db": app_db,
        "databases": (
            "information_schema", "mysql", "performance_schema", "sys", app_db,
        ),
        "system_tables": {
            "information_schema": (
                "TABLES", "COLUMNS", "SCHEMATA", "STATISTICS", "USER_PRIVILEGES",
            ),
            "mysql": ("user", "db", "tables_priv", "columns_priv", "plugin"),
            "performance_schema": ("threads", "processlist", "global_status"),
            "sys": ("version", "host_summary", "schema_table_statistics"),
        },
        "app_tables": app_tables,
        "table_data": table_data,
        "admin_user": admin_user,
        "app_user": rng.choice(_APP_USERS),
        "server_id": rng.randint(1, 120),
        "connection_base": rng.randint(1100, 8900),
        "processlist_client_ip": network["db_client_ip"],
        "processlist_app": rng.choice(("app", "webapp", "erp", "batch")),
        "org": org,
    }


def _redis_estate(
    rng: random.Random, os_profile: dict[str, Any], domain: str, org_slug: str, now: int,
) -> dict[str, Any]:
    secret = _password(rng, 18)
    boot_time = now - rng.randint(7200, 8 * 86400)
    app_name = f"{org_slug}-intranet" if rng.random() < 0.7 else f"{org_slug}-{rng.choice(('portal', 'erp', 'web'))}"
    version = f"{rng.randint(2, 4)}.{rng.randint(0, 9)}.{rng.randint(0, 4)}"
    session_ttl = str(rng.choice((900, 1800, 3600, 7200)))
    mail_queue = str(rng.randint(2, 180))
    return {
        "version": os_profile["redis"],
        "run_id": _hex(rng, 40),
        "build_id": _hex(rng, 40),
        "pid": rng.randint(900, 19000),
        "boot_time": boot_time,
        "rdb_last_save_time": boot_time + rng.randint(60, 3600),
        "requirepass": secret,
        "masterauth": secret,
        "app_name": app_name,
        "config_version": version,
        "session_ttl": session_ttl,
        "cache_maintenance": "Sunday 02:00-03:00 UTC",
        "mail_queue": mail_queue,
        "keyspace": {
            "config:app_name": app_name,
            "config:version": version,
            "config:session_ttl": session_ttl,
            "cache:maintenance": "Sunday 02:00-03:00 UTC",
            "queue:mail": mail_queue,
            "session:demo": "expired",
        },
        "config": {
            "dir": "/var/lib/redis",
            "save": "900 1 300 10",
            "appendonly": "no",
            "maxmemory": "0",
            "bind": "0.0.0.0",
            "protected-mode": "no",
            "port": "6379",
            "requirepass": secret,
            "masterauth": secret,
            "maxclients": "10000",
        },
        "domain": domain,
    }


def _shell_estate(
    rng: random.Random, org: str, org_slug: str, os_profile: dict[str, Any],
    cpu: dict[str, Any], memory_kb: int, network: dict[str, str],
    hosts: dict[str, str], docs: dict[str, Any], boot_time: int, now: int,
) -> dict[str, Any]:
    mem_total_kb = memory_kb
    mem_free = int(mem_total_kb * rng.uniform(0.06, 0.22))
    buffers = int(mem_total_kb * rng.uniform(0.02, 0.05))
    cached = int(mem_total_kb * rng.uniform(0.35, 0.58))
    mem_available = mem_free + cached + buffers
    swap_total = int(mem_total_kb * rng.choice((0.5, 0.5, 0.25)))
    swap_free = swap_total
    load = (
        round(rng.uniform(0.01, 0.25), 2),
        round(rng.uniform(0.01, 0.15), 2),
        round(rng.uniform(0.0, 0.08), 2),
    )
    proc_counts = {
        "init": 1,
        "sshd": rng.randint(600, 1500),
        "nginx": rng.randint(700, 1400),
        "cron": rng.randint(800, 1600),
        "mysqld": rng.randint(600, 1500),
    }
    if proc_counts["sshd"] == proc_counts["nginx"]:
        proc_counts["nginx"] += 17
    tasks = rng.randint(180, 420)
    last_pid = rng.randint(12000, 40000)
    return {
        "hostname": hosts["ssh"].split(".", 1)[0],
        "fqdn": hosts["ssh"],
        "ip": network["ssh_ip"],
        "netmask": network["netmask"],
        "broadcast": network["broadcast"],
        "cidr": network["cidr"],
        "gateway": network["gateway"],
        "dns_ip": network["dns_ip"],
        "domain": hosts["ssh"].split(".", 1)[1],
        "dc_host": hosts["dc"],
        "dc_ip": network["dc_ip"],
        "vault_host": hosts["vault"],
        "vault_ip": network["vault_ip"],
        "org": org,
        "org_slug": org_slug,
        "os": os_profile,
        "cpu": cpu,
        "mem_total_kb": mem_total_kb,
        "mem_free_kb": mem_free,
        "mem_available_kb": mem_available,
        "buffers_kb": buffers,
        "cached_kb": cached,
        "swap_total_kb": swap_total,
        "swap_free_kb": swap_free,
        "boot_time": boot_time,
        "load": load,
        "tasks": tasks,
        "last_pid": last_pid,
        "pids": proc_counts,
        "files": docs["shell"],
    }


def _vm_estate(
    rng: random.Random, domain: str, hosts: dict[str, str],
    network: dict[str, str], short_hosts: dict[str, str],
) -> dict[str, Any]:
    model = rng.choice(_WINDOWS_MODELS)
    serial = _serial(rng, 7)
    product_code = model["board_prefix"] + _serial(rng, 6)
    bios_version = (
        f"{model['bios_prefix']}.{rng.randint(0, 19)}.{rng.randint(0, 9)}"
        if model["manufacturer"] == "Dell Inc."
        else f"{model['bios_prefix']} Ver. {rng.randint(1, 9):02d}.{rng.randint(0, 99):02d}"
    )
    uuid_value = _uuid(rng)
    mac_value = _mac(rng, model["mac_prefix"])
    disk_model = rng.choice(_DISK_MODELS)
    optical_model = rng.choice(_OPTICAL_MODELS)
    sku = _hex(rng, 4).upper()
    hardware = {
        "bios_vendor": model["bios_vendor"],
        "bios_version": bios_version,
        "bios_date": _format_date(rng),
        "system_manufacturer": model["manufacturer"],
        "system_product": model["product"],
        "system_version": "01",
        "system_serial": serial,
        "system_uuid": uuid_value,
        "system_sku": sku,
        "system_family": model["family"],
        "board_manufacturer": model["manufacturer"],
        "board_product": product_code,
        "board_version": rng.choice(("A00", "A01", "A02", "1.0")),
        "board_serial": serial,
        "chassis_manufacturer": model["manufacturer"],
        "chassis_version": "01",
        "chassis_serial": serial,
        "disk_model": disk_model,
        "disk_serial": _serial(rng, 12),
        "nic_model": "e1000e",
        "nic_mac": mac_value,
        "optical_model": optical_model,
        "gpu": "ati-vga",
        "cpu_manufacturer": model["cpu_manufacturer"],
        "cpu_model": model["cpu_model"],
        "cpu_max_speed_mhz": model["cpu_max_speed_mhz"],
        "cpu_current_speed_mhz": model["cpu_current_speed_mhz"],
        "acpi_oem_id": model["acpi_oem_id"],
        "acpi_oem_table_id": model["acpi_oem_table_id"],
    }
    username = rng.choice(
        ("jmorris", "dthompson", "kmiller", "rpatel", "analyst01", "svc-desktop")
    )
    return {
        "hostname": short_hosts["rdp"],
        "fqdn": hosts["rdp"],
        "domain": domain,
        "username": username,
        "password": _password(rng, 20),
        "guest_ip": network["rdp_ip"],
        "network_cidr": network["cidr"],
        "network_host": network["gateway"],
        "gateway": network["gateway"],
        "dns_server": network["dns_ip"],
        "dns_search": domain,
        "hardware": hardware,
    }


def harden_estate(estate: dict[str, Any]) -> dict[str, Any]:
    """Validate the minimal schema and return the same mapping."""
    if not isinstance(estate, dict):
        raise ValueError("estate must be a JSON object")
    if estate.get("version") != ESTATE_VERSION:
        raise ValueError("unsupported estate version")
    for key in (
        "estate_id", "org", "domain", "netbios_domain", "os", "network",
        "hosts", "short_hosts", "http", "ftp", "smb", "mysql", "redis",
        "smtp", "ssh", "telnet", "shell", "vm",
    ):
        if key not in estate:
            raise ValueError(f"estate is missing key: {key}")
    return estate


def generate_estate(seed: bytes | str | None = None) -> dict[str, Any]:
    """Return a new estate; an explicit seed gives deterministic output."""
    raw_seed = seed.encode("utf-8") if isinstance(seed, str) else seed
    explicit_seed = raw_seed is not None
    if raw_seed is None:
        raw_seed = secrets.token_bytes(32)
    seed_digest = hashlib.sha256(raw_seed).digest()
    rng = random.Random(int.from_bytes(seed_digest, "big"))
    if explicit_seed:
        # A pinned seed is fully reproducible, including created_at/boot_time.
        # Production estates (no seed) still anchor times to the real clock.
        anchor = 1767225600  # 2026-01-01T00:00:00Z
        now = anchor + int.from_bytes(seed_digest[:4], "big") % (300 * 86400)
    else:
        now = int(time.time())
    org, domain, netbios = _org_and_domain(rng)
    slug = _slug(org)
    os_profile = dict(rng.choice(_OS_PROFILES))
    cpu = dict(rng.choice(_CPU_PROFILES))
    memory_kb = rng.choice(_MEMORY_PROFILES_KB)
    network = _private_network(rng)
    hosts, short_hosts = _hostnames(rng, domain)
    docs = _decoy_documents(rng, org, hosts, domain, slug)
    boot_time = now - rng.randint(4 * 86400, 70 * 86400)

    shell = _shell_estate(
        rng, org, slug, os_profile, cpu, memory_kb, network, hosts,
        docs, boot_time, now,
    )
    mysql = _mysql_estate(rng, os_profile, hosts, network, org, domain)
    redis = _redis_estate(rng, os_profile, domain, slug, now)
    vm = _vm_estate(rng, domain, hosts, network, short_hosts)

    http_primary = hosts["http"]
    http_secondary = hosts["http_secondary"]
    share_name = rng.choice(
        ("Finance$", "Finances", "CorpFinance$", "Files$", "Data$",
         "Backups$", "Projects$", "Shared$", "Payroll$")
    )
    vm_hw = vm["hardware"]
    hardware_summary = (
        f"{vm_hw['system_manufacturer']} {vm_hw['system_product']} SMBIOS with "
        f"{vm_hw['acpi_oem_id']}/{vm_hw['acpi_oem_table_id']} ACPI OEM IDs, "
        f"{vm_hw['cpu_model']} SMBIOS processor, SATA {vm_hw['disk_model']}, "
        f"Intel {vm_hw['nic_model']} NIC, ATI VGA, KVM CPUID hidden"
    )
    estate: dict[str, Any] = {
        "version": ESTATE_VERSION,
        "estate_id": _uuid(rng),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "org": org,
        "org_slug": slug,
        "domain": domain,
        "netbios_domain": netbios,
        "os": os_profile,
        "network": network,
        "hosts": hosts,
        "short_hosts": short_hosts,
        "http": {
            "title": f"{org} Intranet",
            "portal_title": f"{org} Employee Portal",
            "vhosts": [http_primary, http_secondary],
            "primary_vhost": http_primary,
            "secondary_vhost": http_secondary,
            "server_banner": os_profile["apache"],
            "php_version": os_profile["php"],
            "document_root": "/var/www/html",
            "site_owner": f"{org} IT Operations",
        },
        "ftp": {
            "banner": f"220 (vsFTPd {os_profile['vsftpd']})",
            "server_version": os_profile["vsftpd"],
            **docs["ftp"],
        },
        "smb": {
            "server_name": hosts["smb"],
            "share_name": share_name,
            "share_comment": rng.choice(("Finance", "Corporate data", "Shared files", "Department share")),
            **docs["smb"],
        },
        "mysql": mysql,
        "redis": redis,
        "smtp": {
            "banner": f"220 {hosts['smtp']} ESMTP Postfix (Ubuntu)",
            "hostname": hosts["smtp"],
            "software": "Postfix",
            "queue_id_prefix": _hex(rng, 4).upper(),
            "message_size_limit": "10240000",
        },
        "ssh": {
            "banner": f"SSH-2.0-{os_profile['ssh']}",
            "welcome": (
                f"Welcome to {os_profile['baseline']} "
                f"(GNU/Linux {os_profile['kernel']} x86_64)"
            ),
            "hostname": hosts["ssh"],
        },
        "telnet": {
            "banner": f"{os_profile['baseline']}",
            "hostname": hosts["telnet"],
            "motd": (
                f"{org} legacy server - authorized use only.\n"
                f"Maintenance window: {rng.choice(('Sunday 01:00', 'Saturday 23:00', 'Wednesday 02:00'))} UTC\n"
            ),
        },
        "shell": shell,
        "vm": {**vm, "hardware_summary": hardware_summary},
    }
    harden_estate(estate)
    # Fingerprint of the seed is kept out of the public estate; the UUID/values
    # above are enough to identify the instance without exposing entropy.
    return estate
