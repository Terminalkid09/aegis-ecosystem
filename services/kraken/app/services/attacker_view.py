"""Explain what an attacker sees and does, from Kraken's own telemetry.

The view is built from already-captured events (redacted commands and
credential metadata) plus a static description of the decoy estate.  It does
not execute anything, does not add new network reachability and does not
claim that a container sensor is a real host.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from honeypot import identity

_TEMPLATE_VIEWS: list[dict[str, Any]] = [
    {
        "sensor": "ssh",
        "hostname": identity.HOSTNAMES["ssh"],
        "role": "Linux application server (OpenSSH)",
        "exposure": "TCP/22",
        "why_attacker_targets": (
            "Port 22 is the first remote-access service scanners probe. A valid OpenSSH "
            "banner plus a plausible hostname suggests a server where credentials can be "
            "reused or brute-forced."
        ),
        "what_attacker_sees": [
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10 banner",
            "Ubuntu 22.04.3 LTS welcome and a shell prompt after any credentials",
            "Plausible /etc/passwd, /etc/hostname, process list and backup files",
        ],
        "signals_left": [
            "Command output is emulated and does not change host state",
            "No real file transfer or arbitrary binary execution",
        ],
    },
    {
        "sensor": "http",
        "hostname": identity.HOSTNAMES["http"],
        "role": "Apache intranet portal and OWA/RDWeb vhosts",
        "exposure": "TCP/80",
        "why_attacker_targets": (
            "Port 80 exposes web paths, virtual hosts, login forms and backup/config "
            "files. Finding a corporate intranet gives an attacker credential-stuffing "
            "targets and a path to internal web applications."
        ),
        "what_attacker_sees": [
            "Apache/2.4.52 (Ubuntu) headers with a vhost-specific intranet login page",
            "robots.txt pointing at /admin/, /backup/ and /owa/",
            "Realistic 401/403/404 behavior, session cookies, and GitHub/WordPress probes",
        ],
        "signals_left": [
            "No backend database or session state changes",
            "Static responses for application paths",
        ],
    },
    {
        "sensor": "ftp",
        "hostname": identity.HOSTNAMES["ftp"],
        "role": "vsFTPd file transfer server",
        "exposure": "TCP/21 + passive data ports",
        "why_attacker_targets": (
            "FTP is a classic anonymous/weak-credential and file-collection target; "
            "readable finance and backup files are a plausible data-exfiltration lure."
        ),
        "what_attacker_sees": [
            "220 (vsFTPd 3.0.5) banner and a real passive data channel",
            "Login accepted with any credentials as a decoy account",
            "Small share tree with finance_q4.csv, README.txt and backup notes",
        ],
        "signals_left": [
            "Directory listing is bounded and fixed",
            "Uploads stay in the disposable decoy root and are hashed for evidence",
        ],
    },
    {
        "sensor": "telnet",
        "hostname": identity.HOSTNAMES["telnet"],
        "role": "Legacy Linux server with telnet enabled",
        "exposure": "TCP/23",
        "why_attacker_targets": (
            "Telnet on a modern estate is a high-value misconfiguration finding. "
            "Attackers try default or leaked credentials to obtain a shell."
        ),
        "what_attacker_sees": [
            "Ubuntu login banner for srv-legacy01.acme.local",
            "A shell prompt after any credentials",
            "Canned Linux discovery commands consistent with the SSH host",
        ],
        "signals_left": [
            "No telnet option negotiation depth beyond the login dialogue",
            "Shell is emulated and never executes on the host",
        ],
    },
    {
        "sensor": "smb",
        "hostname": identity.HOSTNAMES["smb"],
        "role": "Windows file server (SMB2) with Finance$ share",
        "exposure": "TCP/445",
        "why_attacker_targets": (
            "SMB exposes a Windows domain share. Attackers enumerate shares, capture "
            "NetNTLMv2 challenges for cracking and look for payroll or finance documents."
        ),
        "what_attacker_sees": [
            "SMB2 negotiation and NTLMSSP challenge with server name FILESERVER01",
            "ACME domain authentication and a Finance$ share",
            "finance_q4.csv, payroll_2024.xlsx and IT backup notes",
        ],
        "signals_left": [
            "Share content is a disposable decoy tree",
            "SMB dialect and server version strings are bounded",
        ],
    },
    {
        "sensor": "rdp",
        "hostname": identity.HOSTNAMES["rdp"],
        "role": "Windows/RDP endpoint (container banner only)",
        "exposure": "TCP/3389",
        "why_attacker_targets": (
            "RDP is a direct interactive desktop target for credential stuffing and "
            "ransomware access. A positive X.224 Connection Confirm invites a login attempt."
        ),
        "what_attacker_sees": [
            "Valid X.224 Connection Confirm banner on the container sensor",
            "In the optional KVM VM: a real Debian XFCE desktop over xrdp",
        ],
        "signals_left": [
            "Container RDP does not complete CredSSP or open a desktop",
            "High-interaction desktop requires the separately provisioned KVM VM",
        ],
    },
    {
        "sensor": "smtp",
        "hostname": identity.HOSTNAMES["smtp"],
        "role": "Postfix ESMTP mail server",
        "exposure": "TCP/2525 (test) or 25",
        "why_attacker_targets": (
            "Mail servers reveal user addresses, accept AUTH attempts and can be tested "
            "for open relay. Attackers harvest valid mailboxes and send phishing or spam."
        ),
        "what_attacker_sees": [
            "220 mail.acme.local ESMTP Postfix (Ubuntu) banner",
            "EHLO capabilities with AUTH PLAIN LOGIN and SMTPUTF8",
            "AUTH success, MAIL/RCPT validation for acme.local, DATA queue response",
        ],
        "signals_left": [
            "No outbound mail relay; STARTTLS is refused (454)",
            "AUTH accepts any credential as a decoy",
        ],
    },
    {
        "sensor": "mysql",
        "hostname": identity.HOSTNAMES["mysql"],
        "role": "MySQL 8.0 database server",
        "exposure": "TCP/3306",
        "why_attacker_targets": (
            "A reachable database is a direct data theft target. Attackers try weak "
            "credentials and run information_schema and configuration queries."
        ),
        "what_attacker_sees": [
            "MySQL 4.1 protocol handshake advertising 8.0.36-0ubuntu0.22.04.1",
            "Decoy databases including corpdb with users, invoices and sessions",
            "Query answers for version, hostname, databases, tables and processlist",
        ],
        "signals_left": [
            "Queries are answered from a bounded decoy table and never execute",
            "AUTH accepts decoy credentials instead of validating a real account",
        ],
    },
    {
        "sensor": "redis",
        "hostname": identity.HOSTNAMES["redis"],
        "role": "Redis cache with an AUTH gate",
        "exposure": "TCP/6379",
        "why_attacker_targets": (
            "Exposed Redis commonly means misconfiguration or weak authentication; "
            "attackers check for unauthenticated access, keys and replication abuse."
        ),
        "what_attacker_sees": [
            "NOAUTH until AUTH succeeds, then PING/PONG and a small decoy keyspace",
            "INFO sections with Redis 7.0.15, Linux kernel and matching tcp_port",
            "CONFIG GET and simulated replication commands",
        ],
        "signals_left": [
            "Writes stay in a bounded in-memory decoy keyspace",
            "Dangerous commands return an error instead of executing",
        ],
    },
]


def apply_estate_replacements(value: Any, replacements: dict[str, str]) -> Any:
    if isinstance(value, str):
        for old, new in replacements.items():
            value = value.replace(old, new)
        return value
    if isinstance(value, list):
        return [apply_estate_replacements(item, replacements) for item in value]
    if isinstance(value, dict):
        return {
            key: apply_estate_replacements(item, replacements)
            for key, item in value.items()
        }
    return value


def estate_replacements() -> dict[str, str]:
    estate = identity.current()
    os_profile = estate["os"]
    smb = estate["smb"]
    ftp = estate["ftp"]
    payments = next(
        (path.split("/")[-1] for path in smb["files"] if path.startswith("HR/")),
        "payroll.csv",
    )
    return {
        "srv-legacy01.acme.local": str(estate["hosts"]["telnet"]),
        "mail.acme.local": str(estate["hosts"]["smtp"]),
        "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10": str(os_profile["ssh"]),
        "Ubuntu 22.04.3 LTS": str(os_profile["baseline"]),
        "Apache/2.4.52 (Ubuntu)": str(estate["http"]["server_banner"]),
        "vsFTPd 3.0.5": f"vsFTPd {ftp['server_version']}",
        "FILESERVER01": str(smb["server_name"]),
        "Finance$": str(smb["share_name"]),
        "ACME": str(estate["netbios_domain"]),
        "Acme": str(estate["domain"]),
        "acme.local": str(estate["domain"]),
        "finance_q4.csv": str(ftp["finance_file"]),
        "payroll_2024.xlsx": payments,
        "8.0.36-0ubuntu0.22.04.1": str(estate["mysql"]["version"]),
        "corpdb": str(estate["mysql"]["placeholder_db"]),
        "Redis 7.0.15": f"Redis {estate['redis']['version']}",
        "2.4.1": str(estate["redis"]["config_version"]),
    }


def sensor_views() -> list[dict[str, Any]]:
    """Build the operator-facing sensor view from the active estate."""
    estate = identity.current()
    os_profile = estate["os"]
    http = estate["http"]
    ftp = estate["ftp"]
    smb = estate["smb"]
    smtp = estate["smtp"]
    mysql = estate["mysql"]
    redis = estate["redis"]
    hosts = estate["hosts"]
    payments = next(
        (path.split("/")[-1] for path in smb["files"] if path.startswith("HR/")),
        "payroll.csv",
    )
    views = apply_estate_replacements(_TEMPLATE_VIEWS, estate_replacements())
    for view in views:
        sensor = view.get("sensor")
        if sensor in identity.HOSTNAMES:
            view["hostname"] = identity.HOSTNAMES[sensor]
        if sensor == "ssh":
            view["what_attacker_sees"] = [
                f"SSH-2.0-{os_profile['ssh']} banner",
                f"{os_profile['baseline']} welcome and a shell prompt after any credentials",
                "Plausible /etc/passwd, /etc/hostname, process list and backup files",
            ]
        elif sensor == "http":
            view["what_attacker_sees"] = [
                f"{http['server_banner']} headers with a vhost-specific intranet login page",
                "robots.txt pointing at /admin/, /backup/ and /owa/",
                "Realistic 401/403/404 behavior, session cookies, and GitHub/WordPress probes",
            ]
        elif sensor == "ftp":
            view["what_attacker_sees"] = [
                f"{ftp['banner']} banner and a real passive data channel",
                "Login accepted with any credentials as a decoy account",
                f"Small share tree with {ftp['finance_file']}, README.txt and backup notes",
            ]
        elif sensor == "telnet":
            view["what_attacker_sees"] = [
                f"Ubuntu login banner for {hosts['telnet']}",
                "A shell prompt after any credentials",
                "Canned Linux discovery commands consistent with the SSH host",
            ]
        elif sensor == "smb":
            view["role"] = (
                f"Windows file server (SMB2) with {smb['share_name']} share"
            )
            view["what_attacker_sees"] = [
                f"SMB2 negotiation and NTLMSSP challenge with server name {smb['server_name']}",
                f"{estate['netbios_domain']} domain authentication and a {smb['share_name']} share",
                f"{smb['finance_file']}, {payments} and IT backup notes",
            ]
        elif sensor == "smtp":
            view["what_attacker_sees"] = [
                f"{smtp['banner']} banner",
                "EHLO capabilities with AUTH PLAIN LOGIN and SMTPUTF8",
                f"AUTH success, MAIL/RCPT validation for {estate['domain']}, DATA queue response",
            ]
        elif sensor == "mysql":
            view["role"] = f"MySQL {mysql['version'].split('-', 1)[0]} database server"
            view["what_attacker_sees"] = [
                f"MySQL 4.1 protocol handshake advertising {mysql['version']}",
                f"Decoy databases including {mysql['placeholder_db']} with users, invoices and sessions",
                "Query answers for version, hostname, databases, tables and processlist",
            ]
        elif sensor == "redis":
            view["what_attacker_sees"] = [
                "NOAUTH until AUTH succeeds, then PING/PONG and a small decoy keyspace",
                f"INFO sections with Redis {redis['version']}, Linux kernel and matching tcp_port",
                "CONFIG GET and simulated replication commands",
            ]
    return views


def __getattr__(name: str) -> Any:
    if name == "SENSOR_VIEWS":
        return sensor_views()
    raise AttributeError(name)


_ACTION_PATTERNS: list[tuple[re.Pattern[str], dict[str, str]]] = [
    (
        re.compile(r"\b(nmap|masscan|zmap|nessus|nikto|gobuster|dirb|ffuf|feroxbuster|whatweb)\b", re.I),
        {
            "id": "T1595",
            "name": "Active Scanning",
            "tactic": "Reconnaissance",
            "label": "Scansione attiva",
            "explanation": "L'attaccante cerca servizi e percorsi esposti con uno scanner.",
        },
    ),
    (
        re.compile(r"\b(whoami|id|uname|hostname|systeminfo|ver|hostnamectl)\b", re.I),
        {
            "id": "T1033",
            "name": "System Owner/User Discovery",
            "tactic": "Discovery",
            "label": "Scopre utente e host",
            "explanation": "Conferma con quali privilegi e su quale macchina sta operando.",
        },
    ),
    (
        re.compile(r"\b(ps|tasklist|netstat|ss|ifconfig|ip addr|ip a\b|arp|route|env|printenv)\b", re.I),
        {
            "id": "T1057",
            "name": "Process Discovery",
            "tactic": "Discovery",
            "label": "Enumera processi e rete",
            "explanation": "Cerca processi, sessioni e collegamenti per capire dove si trova.",
        },
    ),
    (
        re.compile(r"\b(ls|dir|find|locate|cat|type|head|tail|grep|strings|tree)\b", re.I),
        {
            "id": "T1083",
            "name": "File and Directory Discovery",
            "tactic": "Discovery",
            "label": "Cerca file e directory",
            "explanation": "Esplora il filesystem alla ricerca di credenziali, backup e documenti.",
        },
    ),
    (
        re.compile(r"\b(sudo|su\b|passwd|chmod|chown|runas|icacls|takeown|setuid)\b", re.I),
        {
            "id": "T1548",
            "name": "Abuse Elevation Control Mechanism",
            "tactic": "Privilege Escalation",
            "label": "Tenta privilegi superiori",
            "explanation": "Prova ad acquisire privilegi di root o amministratore.",
        },
    ),
    (
        re.compile(r"\b(ssh|scp|sftp|mstsc|psexec|winrs|smbclient|net use|crackmapexec|evil-winrm|xfreerdp)\b", re.I),
        {
            "id": "T1021",
            "name": "Remote Services",
            "tactic": "Lateral Movement",
            "label": "Tenta movimento laterale",
            "explanation": "Usa credenziali o servizi remoti per spostarsi su un altro host.",
        },
    ),
    (
        re.compile(r"\b(crontab|systemctl|service|schtasks|reg add|rc\.local|authorized_keys|at\b)\b", re.I),
        {
            "id": "T1053",
            "name": "Scheduled Task/Job",
            "tactic": "Persistence",
            "label": "Tenta persistenza",
            "explanation": "Crea o modifica esecuzioni automatiche per restare nell'host.",
        },
    ),
    (
        re.compile(r"\b(curl|wget|invoke-webrequest|download|ftp|tftp|certutil|bitsadmin)\b", re.I),
        {
            "id": "T1105",
            "name": "Ingress Tool Transfer",
            "tactic": "Command and Control",
            "label": "Scarica strumenti",
            "explanation": "Porta dentro all'host un payload o un tool aggiuntivo.",
        },
    ),
    (
        re.compile(r"\b(tar|zip|7z|rar|gzip|base64|exfil|scp\b)\b", re.I),
        {
            "id": "T1560",
            "name": "Archive Collected Data",
            "tactic": "Collection",
            "label": "Prepara i dati",
            "explanation": "Archivia o codifica dati prima di portarli fuori.",
        },
    ),
    (
        re.compile(r"\b(select|show databases|information_schema|mysql|redis-cli|config get|keys\s+\*|@@version)\b", re.I),
        {
            "id": "T1213",
            "name": "Data from Information Repositories",
            "tactic": "Collection",
            "label": "Interroga il database",
            "explanation": "Legge schema, utenti e dati dal database esposto.",
        },
    ),
    (
        re.compile(r"\b(ehlo|helo|mail from|rcpt to|vrfy|auth login|auth plain)\b", re.I),
        {
            "id": "T1087",
            "name": "Account Discovery",
            "tactic": "Discovery",
            "label": "Sonda la posta",
            "explanation": "Verifica account e capacita' di invio del server SMTP.",
        },
    ),
    (
        re.compile(r"\b(rm\s+-rf|shutdown|reboot|format|mkfs|drop\s+table|del\s+/f)\b", re.I),
        {
            "id": "T1485",
            "name": "Data Destruction",
            "tactic": "Impact",
            "label": "Tenta distruzione dati",
            "explanation": "Prova a cancellare dati o servizi; il decoy non esegue il comando.",
        },
    ),
]

_CREDENTIAL_ACTION = {
    "id": "T1110",
    "name": "Brute Force / Valid Accounts",
    "tactic": "Credential Access",
    "label": "Tenta credenziali",
    "explanation": (
        "Presenta una credenziale al servizio; il sensore la registra in forma protetta "
        "e, trattandosi di un'esca, non autentica un account reale."
    ),
}

_DEFAULT_ACTION = {
    "id": "T1595",
    "name": "Active Scanning",
    "tactic": "Reconnaissance",
    "label": "Interazione con il decoy",
    "explanation": "L'attaccante interagisce con il servizio esca; l'azione e' registrata come evidenza.",
}


def interpret_action(summary: str, sensor_type: str, kind: str) -> dict[str, str]:
    """Map one redacted action to a short explanation and MITRE technique."""
    if kind == "credential":
        return dict(_CREDENTIAL_ACTION)
    text = summary or ""
    for pattern, info in _ACTION_PATTERNS:
        if pattern.search(text):
            return dict(info)
    return dict(_DEFAULT_ACTION)


def build_attacker_view(actions: dict[str, Any], *, limit: int = 50) -> dict[str, Any]:
    """Enrich the recent-actions feed with attacker-facing explanations."""
    views = sensor_views()
    enriched: list[dict[str, Any]] = []
    by_tactic: dict[str, int] = {}
    by_technique: dict[str, int] = {}
    for item in (actions.get("items") or [])[:limit]:
        interpretation = interpret_action(
            str(item.get("summary") or ""),
            str(item.get("sensor_type") or "unknown"),
            str(item.get("kind") or "command"),
        )
        row = {
            "timestamp": item.get("timestamp"),
            "session_id": item.get("session_id"),
            "attacker_ip": item.get("attacker_ip"),
            "sensor_type": item.get("sensor_type"),
            "kind": item.get("kind"),
            "summary": item.get("summary"),
            "redacted": item.get("redacted", False),
            "interpretation": {
                "label": interpretation["label"],
                "explanation": interpretation["explanation"],
                "mitre": {
                    "id": interpretation["id"],
                    "name": interpretation["name"],
                    "tactic": interpretation["tactic"],
                },
            },
        }
        enriched.append(row)
        by_tactic[interpretation["tactic"]] = by_tactic.get(interpretation["tactic"], 0) + 1
        by_technique[interpretation["id"]] = by_technique.get(interpretation["id"], 0) + 1
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "note": (
            "Spiegazioni derivate dalle azioni registrate e dal profilo statico dei decoy. "
            "Le etichette MITRE sono un'interpretazione, non una verifica automatica del "
            "comportamento dell'attaccante. Nessun comando viene eseguito."
        ),
        "what_attacker_sees": {
            "recon_sequence": [
                "Scansione porte: SSH, HTTP, FTP, Telnet, SMB, RDP, SMTP, MySQL e Redis rispondono con banner plausibili.",
                f"Enumerazione: nomi host e dominio {identity.DOMAIN} coerenti tra i servizi; file e database esca invitano alla raccolta.",
                "Tentativo di accesso: i servizi accettano credenziali esca e registrano utente, hash/presenza password e comandi.",
                "Post-accesso: shell emulate o protocolli simulati rispondono in modo coerente; il desktop reale esiste solo nella VM KVM opzionale.",
            ],
            "estate": {
                "domain": identity.DOMAIN,
                "services": len(views),
                "hosts": {view["sensor"]: view["hostname"] for view in views},
            },
        },
        "sensors": views,
        "actions": enriched,
        "counts": {
            "actions": len(enriched),
            "by_sensor": (actions.get("counts") or {}).get("by_sensor", {}),
            "by_kind": (actions.get("counts") or {}).get("by_kind", {}),
            "by_tactic": by_tactic,
            "by_technique": by_technique,
        },
    }
