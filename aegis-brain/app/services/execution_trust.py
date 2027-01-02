"""Contesto di esecuzione: quando un interprete lanciato da un IDE e' rumore.

Il caso misurato: VS Code (``Code.exe``) esegue comandi tramite il terminale
integrato (``cmd.exe /c npm test``, ``powershell -Command ...``) e l'utente
vede alert su attivita' perfettamente legittima. La stessa forma, pero', e'
anche quella di un attacco: un IDE che lancia ``powershell -enc <payload>``
deve continuare ad allertare.

Quindi la regola non e' "nome del padre", e' **contesto**:

* il padre e' un host di sviluppo noto (IDE o terminale), e
* il figlio e' un binario di sistema (System32/SysWOW64 o /usr/bin) oppure ha
  una firma Authenticode valida: un eseguibile qualunque in Downloads non
  eredita il contesto solo perche' il padre si chiama Code.exe, e
* la command line non contiene marcatori di abuso (encoded, download,
  esecuzione in memoria, LOLBin a cascata).

Con tutte e tre le condizioni vere la detection resta registrata a livello
DEBUG ma non contribuisce a un alert. Basta un marcatore per tornare al peso
pieno: e' una riduzione di rumore, non una allowlist per nome.
"""
from __future__ import annotations

from typing import Any

# Host di sviluppo: IDE, editor e terminali moderni che aprono shell per conto
# dell'utente. Solo il basename, minuscolo, senza path.
DEV_HOST_PARENTS = frozenset({
    "code.exe", "code - insiders.exe", "cursor.exe", "windsurf.exe",
    "devenv.exe", "idea64.exe", "pycharm64.exe", "webstorm64.exe",
    "goland64.exe", "rider64.exe", "clion64.exe", "sublime_text.exe",
    "notepad++.exe", "atom.exe", "eclipse.exe", "android-studio.exe",
    "windowsterminal.exe", "wt.exe", "powershell_ise.exe",
})

# Regole che pesano il contesto: path, lineage, interprete, LOLBin, beacon.
# Restano fuori le regole che descrivono un FATTO (comando encoded, tool di
# attacco, manomissione dei controlli, cancellazione log): quelle non si
# declassano mai per il nome del padre.
CONTEXT_RULE_IDS = frozenset({
    "AEGIS-S002",  # parent-child
    "AEGIS-S004",  # path sospetto
    "AEGIS-S009",  # interprete
    "AEGIS-S012",  # LOLBin
    "AEGIS-S014",  # beacon di rete
})

# Marcatori di abuso: la loro presenza annulla il contesto "sviluppatore".
ABUSE_MARKERS = (
    "-enc", "-encodedcommand", "-e ", "frombase64", "iex", "invoke-expression",
    "downloadstring", "downloadfile", "downloaddata", "webclient",
    "-windowstyle hidden", "-w hidden", "-noprofile -w",
    "| bash", "| sh", "|bash", "|sh", "/dev/tcp", "mkfifo", "socat",
    "certutil", "bitsadmin", "mshta", "regsvr32", "rundll32",
    "urlcache", "http://", "https://", "ftp://",
    "base64", "chmod +x", "eval(", "exec(", "reverse shell", "bind shell",
)

# Tag comportamentali dell'endpoint che possono essere rumore da IDE.
CONTEXT_TAGS = frozenset({
    "SUSPICIOUS_POWERSHELL_ARGS",
    "HIDDEN_OR_BYPASS_EXECUTION",
    "SUSPICIOUS_LOLBIN_MEMORY",
})


def _basename(value: Any) -> str:
    return str(value or "").replace("\\", "/").rsplit("/", 1)[-1].strip().lower()


def _signature(value: Any) -> str:
    return str(value or "").strip().lower()


def _user(event: Any) -> str:
    if isinstance(event, dict):
        return str(event.get("user") or event.get("username") or "").strip().lower()
    return str(getattr(event, "user", None) or "").strip().lower()


def _cmdline(event: Any) -> str:
    if isinstance(event, dict):
        raw = event.get("command_line") or event.get("commandLine") or ""
    else:
        raw = getattr(event, "command_line", None) or ""
    return str(raw).lower()


def _parent(event: Any) -> str:
    if isinstance(event, dict):
        return _basename(event.get("parent_process_name") or event.get("parentProcessName"))
    return _basename(getattr(event, "parent_process_name", None))


def _child_name(event: Any) -> str:
    if isinstance(event, dict):
        return _basename(event.get("process_name"))
    return _basename(getattr(event, "process_name", None))


def has_abuse_marker(event: Any) -> bool:
    """True se la command line contiene un comportamento da non declassare."""
    cmd = _cmdline(event)
    return any(marker in cmd for marker in ABUSE_MARKERS)


def is_verified_signature(event: Any) -> bool:
    """Firma Authenticode valida letta dall'evento (stessa semantica del brain)."""
    if isinstance(event, dict):
        sig = event.get("signature")
    else:
        sig = getattr(event, "signature", None)
    return _signature(sig) == "authenticode-trusted"


_STANDARD_SYSTEM_PATHS = (
    "/windows/system32/", "/windows/syswow64/", "/windows/winxs/",
    "/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/local/bin/",
)


def is_standard_system_binary(event: Any) -> bool:
    """True se il figlio gira da una directory di sistema.

    Serve perche' la telemetria ETW spesso non porta `signature`: cmd.exe
    lanciato dal terminale di VS Code arriva senza firma, e chiedere la firma
    avrebbe lasciato in piedi proprio il falso positivo da correggere. Il path
    di sistema e' il segnale che c'e' davvero.
    """
    if isinstance(event, dict):
        raw = event.get("process_path")
    else:
        raw = getattr(event, "process_path", None)
    path = str(raw or "").replace("\\", "/").lower()
    return any(marker in path for marker in _STANDARD_SYSTEM_PATHS)


def is_dev_host_parent(event: Any) -> bool:
    parent = _parent(event)
    if parent not in DEV_HOST_PARENTS:
        return False
    # SYSTEM che lancia una shell non e' un IDE: il contesto non si applica.
    return _user(event) not in {"system", "nt authority\\system", "root"}


def should_skip_dev_host_activity(rule_id: str, event: Any) -> bool:
    """True => la regola ha matchato ma l'evento e' attivita' di sviluppo.

    Non e' una allowlist di processo: richiede padre noto, figlio con firma
    valida e assenza di marcatori di abuso. Con uno solo dei tre che manca,
    l'evento segue il percorso normale.
    """
    if rule_id not in CONTEXT_RULE_IDS:
        return False
    if not is_dev_host_parent(event):
        return False
    if not (is_verified_signature(event) or is_standard_system_binary(event)):
        return False
    return not has_abuse_marker(event)


# L'agente stesso lancia PowerShell su Windows per Authenticode
# (`platform.Authenticode` -> Get-AuthenticodeSignature). Il monitor vede
# quel figlio mentre l'helper e' ancora vivo, prima che path/cmdline siano
# leggibili, e AEGIS-S009 lo segnalava come interprete sospetto. Il filtro
# riguarda solo il figlio diretto dell'agente e solo senza marcatori di abuso.
AGENT_HOST_PARENTS = frozenset({"aegis-agent.exe", "aegis-agent"})
AGENT_HELPER_CHILDREN = frozenset({"powershell.exe", "powershell", "pwsh.exe", "pwsh"})


def is_agent_internal_helper(event: Any) -> bool:
    return _parent(event) in AGENT_HOST_PARENTS and _child_name(event) in AGENT_HELPER_CHILDREN


def should_skip_agent_helper(rule_id: str, event: Any) -> bool:
    """True => PowerShell figlio dell'agente per la firma, non un attacco."""
    if rule_id != "AEGIS-S009":
        return False
    if not is_agent_internal_helper(event):
        return False
    return not has_abuse_marker(event)


# Runtime di sviluppo legittimi che vivono in node_modules o sono lanciati
# dal toolchain Node. Il match richiede anche il path node_modules.
DEV_RUNTIME_CHILDREN = frozenset({
    "workerd.exe", "workerd", "esbuild.exe", "esbuild",
    "node.exe", "node", "deno.exe", "deno", "bun.exe", "bun",
})
DEV_RUNTIME_PARENTS = DEV_HOST_PARENTS | frozenset({
    "node.exe", "node", "npm.exe", "npm.cmd", "npx.cmd",
    "workerd.exe", "workerd", "esbuild.exe", "esbuild",
})
_DEV_RUNTIME_TEMP_MARKERS = (
    "/appdata/local/temp/", "/windows/temp/", "/temp/", "/tmp/",  # nosec B108
    "/var/tmp/", "/dev/shm/",  # nosec B108
)


def _event_path(event: Any) -> str:
    if isinstance(event, dict):
        raw = event.get("process_path") or event.get("processPath") or ""
    else:
        raw = getattr(event, "process_path", None) or ""
    return str(raw).replace("\\", "/").lower()


def is_dev_runtime_event(event: Any) -> bool:
    """True per un runtime Node/Workerd/Esbuild dentro un progetto locale."""
    if _child_name(event) not in DEV_RUNTIME_CHILDREN:
        return False
    path = _event_path(event)
    if "/node_modules/" not in path:
        return False
    if any(marker in path for marker in _DEV_RUNTIME_TEMP_MARKERS):
        return False
    if _user(event) in {"system", "nt authority\\system", "root"}:
        return False
    parent = _parent(event)
    if parent and parent not in DEV_RUNTIME_PARENTS:
        return False
    return True


def should_skip_dev_runtime(rule_id: str, event: Any) -> bool:
    """Context layer per runtime di sviluppo dentro ``node_modules``.

    Copre ``workerd.exe``/``esbuild.exe``/``node.exe`` lanciati da un progetto
    locale (path ``.../node_modules/...``). Non e' una allowlist per nome:
    richiede path node_modules, nessun path temporaneo, utente non di sistema,
    parent assente o coerente col toolchain e nessun marcatore di abuso.
    Un binario con lo stesso nome in Temp/Downloads NON viene esentato.
    """
    if rule_id not in CONTEXT_RULE_IDS:
        return False
    if not is_dev_runtime_event(event):
        return False
    return not has_abuse_marker(event)


def should_skip_behavioral_tag(tag: str, event: Any) -> bool:
    """Tag dell'endpoint emesso dall'IDE mentre esegue un comando normale."""
    if tag not in CONTEXT_TAGS:
        return False
    if not is_dev_host_parent(event):
        return False
    if not (is_verified_signature(event) or is_standard_system_binary(event)):
        return False
    return not has_abuse_marker(event)
