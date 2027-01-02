"""Recognise real OS processes and protect them from wrong actions and noise.

A process is protected only when **all** available facts agree:

* its basename is a known core OS process;
* its path is in the trusted OS directory (never Temp, AppData, Downloads or
  an arbitrary folder);
* the parent, user, signature and command line do not contradict the expected
  baseline (for example ``cmd.exe -> svchost.exe`` is not protected).

The rule is deliberately fail-open: when the path or context is missing or
suspicious, the process is **not** protected, so detections and containment
still work on malware that reuses a system name.

Consumers:

* ingestion suppresses alerts for a verified benign system process;
* playbook/remediation engines refuse to kill or quarantine it;
* resolve diagnoses it as benign system baseline and never proposes a kill.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional

from app.services.execution_trust import has_abuse_marker

WINDOWS_PREFIXES = (
    "c:/windows/system32/",
    "c:/windows/syswow64/",
    "c:/windows/winsxs/",
)
WINDOWS_EXACT = {"c:/windows/explorer.exe"}

# Core OS processes only. Application binaries (notepad, cmd, powershell, etc.)
# are intentionally absent: they can be abused and must stay detectable.
WINDOWS_PROTECTED = frozenset({
    "system", "system idle process", "idle", "registry", "memory compression",
    "secure system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "lsm.exe", "svchost.exe", "spoolsv.exe",
    "taskhostw.exe", "sihost.exe", "fontdrvhost.exe", "dwm.exe",
    "explorer.exe", "wmiprvse.exe",
})
WINDOWS_SYSTEM_ONLY = frozenset({
    "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "lsm.exe", "svchost.exe", "spoolsv.exe",
    "wmiprvse.exe",
})
# Parent expectations break common masquerading patterns. Only checked when a
# parent name is present.
WINDOWS_EXPECTED_PARENTS = {
    "svchost.exe": {"services.exe"},
    "services.exe": {"wininit.exe"},
    "lsass.exe": {"wininit.exe"},
    "wininit.exe": {"smss.exe"},
    "winlogon.exe": {"smss.exe"},
    "csrss.exe": {"smss.exe", "system"},
    "explorer.exe": {"winlogon.exe", "userinit.exe"},
}

LINUX_PREFIXES = (
    "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
    "/lib/systemd/", "/usr/lib/systemd/",
)
LINUX_PROTECTED = frozenset({
    "systemd", "init", "kthreadd", "dbus-daemon", "systemd-journald",
    "systemd-logind", "systemd-udevd", "cron", "crond", "rsyslogd",
    "sshd", "login", "agetty", "polkitd",
})
LINUX_ROOT_ONLY = frozenset({"systemd", "init", "kthreadd"})

_SUSPICIOUS_PATH_PARTS = (
    "/temp/", "/tmp/", "/appdata/", "/downloads/", "/public/",  # nosec B108
    "/programdata/", "/users/", "/home/", "/var/tmp/", "/dev/shm/",  # nosec B108
)
_SUSPICIOUS_COMMAND_MARKERS = (
    "mimikatz", "sekurlsa", "powershell", "pwsh", "cmd.exe", "cmd /c",
    "wscript", "mshta", "schtasks", "reg add", "sc create", "sc config",
    "net user", "vssadmin", "bcdedit", "certutil", "bitsadmin", "curl ",
    "wget ", "invoke-", "downloadstring", "downloadfile", "frombase64",
    "currentversion\\run", "currentversion/run", "/tmp/", "\\temp\\",  # nosec B108
)
_TRUSTED_SIGNATURES = {"authenticode-trusted", "trusted", "valid", "signed"}
_SYSTEM_USERS = {
    "system", "nt authority\\system", "local system", "root",
    "local service", "nt authority\\local service",
    "network service", "nt authority\\network service",
}
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b")


def _text(value: Any) -> str:
    return str(value or "").strip()


def basename(value: Any) -> str:
    return _text(value).replace("\\", "/").rsplit("/", 1)[-1].strip().lower()


def _normal_path(value: Any) -> str:
    path = _text(value).replace("\\", "/").lower()
    while "//" in path:
        path = path.replace("//", "/")
    return path


def _unsafe_path(path: str) -> bool:
    if not path or ".." in path or "%" in path:
        return True
    if any(part in path for part in _SUSPICIOUS_PATH_PARTS):
        return True
    # Reject a second drive/stream component or a path pasted after arguments.
    if path.count(":") > 1:
        return True
    if " " in path or "\x00" in path:
        return True
    return False


def _command_is_suspicious(command_line: Optional[str]) -> bool:
    cmd = _text(command_line).lower()
    if not cmd:
        return False
    if has_abuse_marker({"command_line": cmd}):
        return True
    return any(marker in cmd for marker in _SUSPICIOUS_COMMAND_MARKERS)


def _signature_contradicts(signature: Optional[str]) -> bool:
    if signature is None or not _text(signature):
        return False
    return _text(signature).lower() not in _TRUSTED_SIGNATURES


def _identity(
    process_name: Any,
    process_path: Any,
    parent_process_name: Any,
    command_line: Any,
    signature: Any,
    user: Any,
    os_type: Any = None,
) -> Dict[str, Any]:
    return {
        "name": basename(process_name),
        "raw_name": _text(process_name),
        "path": _normal_path(process_path),
        "raw_path": _text(process_path),
        "parent": basename(parent_process_name),
        "command_line": _text(command_line),
        "signature": _text(signature),
        "user": _text(user).lower(),
        "os": _text(os_type).lower(),
    }


def classify_system_process(
    process_name: Any = None,
    process_path: Any = None,
    *,
    parent_process_name: Any = None,
    command_line: Any = None,
    signature: Any = None,
    user: Any = None,
    os_type: Any = None,
) -> Dict[str, Any]:
    """Return ``protected`` plus a stable, explainable reason."""
    ident = _identity(
        process_name, process_path, parent_process_name,
        command_line, signature, user, os_type,
    )
    name = ident["name"]
    path = ident["path"]
    base = {
        "protected": False,
        "name": name,
        "platform": None,
        "reason": "not_a_core_os_process",
    }
    if not name:
        base["reason"] = "missing_process_name"
        return base

    is_windows = name in WINDOWS_PROTECTED
    is_linux = name in LINUX_PROTECTED
    if not is_windows and not is_linux:
        return base
    base["platform"] = "windows" if is_windows else "linux"

    if not path:
        base["reason"] = "missing_process_path"
        return base
    if _unsafe_path(path):
        base["reason"] = "untrusted_process_path"
        return base
    if is_windows:
        trusted_path = (
            path in WINDOWS_EXACT
            or any(path.startswith(prefix) for prefix in WINDOWS_PREFIXES)
        )
    else:
        trusted_path = any(path.startswith(prefix) for prefix in LINUX_PREFIXES)
    if not trusted_path:
        base["reason"] = "untrusted_process_path"
        return base

    expected_name = basename(path)
    if ident["raw_name"] and expected_name and expected_name != name:
        base["reason"] = "path_name_mismatch"
        return base
    if _signature_contradicts(ident["signature"]):
        base["reason"] = "untrusted_signature"
        return base
    if _command_is_suspicious(ident["command_line"]):
        base["reason"] = "suspicious_command_line"
        return base

    if is_windows:
        if name in WINDOWS_SYSTEM_ONLY and ident["user"]:
            if ident["user"] not in _SYSTEM_USERS:
                base["reason"] = "unexpected_user"
                return base
        expected_parents = WINDOWS_EXPECTED_PARENTS.get(name)
        if expected_parents and ident["parent"] and ident["parent"] not in expected_parents:
            base["reason"] = "unexpected_parent"
            return base
    else:
        if name in LINUX_ROOT_ONLY and ident["user"]:
            if ident["user"] not in {"root", "system"}:
                base["reason"] = "unexpected_user"
                return base

    base.update({"protected": True, "reason": "trusted_system_baseline"})
    return base


def _value_from(alert_or_event: Any, *keys: str) -> Any:
    if isinstance(alert_or_event, dict):
        for key in keys:
            if alert_or_event.get(key) not in (None, ""):
                return alert_or_event.get(key)
        return None
    for key in keys:
        value = getattr(alert_or_event, key, None)
        if value not in (None, ""):
            return value
    return None


def _evidence_dict(alert_or_event: Any) -> Dict[str, Any]:
    if isinstance(alert_or_event, dict):
        value = alert_or_event.get("evidence")
        return value if isinstance(value, dict) else {}
    value = getattr(alert_or_event, "evidence", None)
    return value if isinstance(value, dict) else {}


def alert_process_identity(alert: Any) -> Dict[str, Any]:
    ev = _evidence_dict(alert)
    return {
        "process_name": _value_from(alert, "process_name", "processName", "name"),
        "process_path": _value_from(alert, "process_path", "processPath")
        or _value_from(ev, "process_path", "processPath"),
        "parent_process_name": _value_from(alert, "parent_process_name", "parentProcessName")
        or _value_from(ev, "parent_process_name", "parentProcessName"),
        "command_line": _value_from(ev, "command_line", "commandLine", "cmdline")
        or _value_from(alert, "command_line", "commandLine"),
        "signature": _value_from(ev, "signature")
        or _value_from(alert, "signature"),
        "user": _value_from(alert, "user", "username")
        or _value_from(ev, "user", "username"),
        "os_type": _value_from(alert, "os", "os_type")
        or _value_from(ev, "os", "os_type"),
    }


def classify_alert_process(alert: Any) -> Dict[str, Any]:
    ident = alert_process_identity(alert)
    return classify_system_process(
        ident["process_name"], ident["process_path"],
        parent_process_name=ident["parent_process_name"],
        command_line=ident["command_line"],
        signature=ident["signature"],
        user=ident["user"],
        os_type=ident["os_type"],
    )


def is_protected_alert_process(alert: Any) -> bool:
    return bool(classify_alert_process(alert).get("protected"))


def is_protected_event(event: Any) -> bool:
    """True for a verified benign system-process event (not a masquerade)."""
    ident = alert_process_identity(event)
    name = basename(ident["process_name"])
    if not name:
        return False
    return bool(classify_system_process(
        ident["process_name"], ident["process_path"],
        parent_process_name=ident["parent_process_name"],
        command_line=ident["command_line"],
        signature=ident["signature"],
        user=ident["user"],
        os_type=ident["os_type"],
    ).get("protected"))


def _evidence_has_threat(evidence: Dict[str, Any]) -> bool:
    verdict = evidence.get("verdict") if isinstance(evidence.get("verdict"), dict) else {}
    if _text(verdict.get("label")).lower() in {"malicious", "suspicious"}:
        return True
    if evidence.get("yara_matches") or evidence.get("yara"):
        return True
    tags = evidence.get("behavioral_tags") or evidence.get("tags") or []
    if isinstance(tags, list):
        joined = " ".join(str(tag) for tag in tags).lower()
        if any(marker in joined for marker in (
            "suspicious", "hidden", "bypass", "credential", "miner",
            "lolbin", "office_spawned", "encrypted", "download",
        )):
            return True
    modules = evidence.get("loaded_modules")
    if isinstance(modules, list):
        for module in modules:
            normalized = _normal_path(module)
            if normalized and any(
                part in normalized for part in ("/temp/", "/tmp/", "/appdata/", "/downloads/")  # nosec B108
            ):
                return True
    blob = json.dumps(evidence, default=str, ensure_ascii=False).lower()
    rule_texts: list[str] = []
    rules = evidence.get("rules")
    if isinstance(rules, list):
        for rule in rules:
            if isinstance(rule, dict):
                rule_texts.extend(
                    str(rule.get(key) or "") for key in
                    ("rule_id", "id", "description", "name", "confidence")
                )
            elif isinstance(rule, str):
                rule_texts.append(rule)
    rule_blob = " ".join(rule_texts).lower()
    if any(marker in blob for marker in (
        "known attack tool", "mimikatz", "malware", "ransomware", "trojan",
        "backdoor", "credential dump", "reverse shell", "webshell", "yara",
    )):
        return True
    command_text = str(
        evidence.get("command_line") or evidence.get("commandLine") or ""
    ).lower()
    if any(marker in rule_blob or marker in command_text for marker in (
        "persistence", "run key", "currentversion\\run", "schtasks",
        "reg add", "sc create", "-enc", "encodedcommand", "frombase64",
    )):
        return True
    if _IPV4_RE.search(blob) and any(marker in blob for marker in ("malicious", "suspicious")):
        return True
    return False


def should_suppress_alert(alert: Any) -> bool:
    """True when an alert only describes a verified benign OS process."""
    event_type = _text(_value_from(alert, "event_type", "eventType")).lower()
    if event_type in {"yara_match", "fim", "file_modified"}:
        return False
    classification = classify_alert_process(alert)
    if not classification.get("protected"):
        return False
    evidence = _evidence_dict(alert)
    if _evidence_has_threat(evidence):
        return False
    return True


def protected_action_block(alert: Any, action: str) -> Optional[str]:
    """Return a refusal reason for destructive process actions, else ``None``."""
    normalized = _text(action).lower()
    guarded = {
        "kill_process", "kill_process_tree", "quarantine_binary",
        "remove_persistence", "eradicate", "kill_process",
    }
    if normalized not in guarded:
        return None
    classification = classify_alert_process(alert)
    if not classification.get("protected"):
        return None
    return (
        "protected_system_process: "
        f"{classification.get('name') or 'unknown'} is a verified OS process "
        f"({classification.get('reason')}); {normalized} refused"
    )


def system_negative_baselines() -> list[Dict[str, str]]:
    """Small built-in benign controls used to validate proposed rules."""
    return [
        {
            "event_type": "PROCESS_CREATED", "process_name": "svchost.exe",
            "process_path": r"C:\Windows\System32\svchost.exe",
            "parent_process_name": "services.exe", "user": "SYSTEM",
            "command_line": "svchost.exe -k netsvcs -p",
        },
        {
            "event_type": "PROCESS_CREATED", "process_name": "explorer.exe",
            "process_path": r"C:\Windows\explorer.exe",
            "parent_process_name": "winlogon.exe", "user": "jdoe",
            "command_line": "explorer.exe",
        },
        {
            "event_type": "PROCESS_CREATED", "process_name": "lsass.exe",
            "process_path": r"C:\Windows\System32\lsass.exe",
            "parent_process_name": "wininit.exe", "user": "SYSTEM",
            "command_line": "lsass.exe",
        },
        {
            "event_type": "PROCESS_CREATED", "process_name": "services.exe",
            "process_path": r"C:\Windows\System32\services.exe",
            "parent_process_name": "wininit.exe", "user": "SYSTEM",
            "command_line": "services.exe",
        },
        {
            "event_type": "PROCESS_CREATED", "process_name": "systemd",
            "process_path": "/lib/systemd/systemd",
            "parent_process_name": "", "user": "root",
            "command_line": "/sbin/init",
        },
        {
            "event_type": "PROCESS_CREATED", "process_name": "notepad.exe",
            "process_path": r"C:\Windows\System32\notepad.exe",
            "parent_process_name": "explorer.exe", "user": "jdoe",
            "command_line": "notepad.exe",
        },
        {
            "event_type": "PROCESS_CREATED", "process_name": "chrome.exe",
            "process_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "parent_process_name": "explorer.exe", "user": "jdoe",
            "command_line": "chrome.exe",
        },
    ]
