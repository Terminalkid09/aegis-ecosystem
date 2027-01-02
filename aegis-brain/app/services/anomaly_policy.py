"""Politica anomalie capacity-only e arricchimento identità processo.

Un'anomalia statistica sotto la soglia assoluta (``meets_absolute_threshold``
False) e' un'osservazione di capacita', non una detection: resta in telemetria
ma non genera alert nella coda principale, a meno che lo stesso host non abbia
indicatori sospetti nella stessa finestra. In quel caso l'alert e' al massimo
MEDIUM (mai HIGH da solo rumore di CPU/RAM).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.core.severity import SEVERITY_RANK, normalize as normalize_severity

PSEUDO_PROCESS_NAMES = frozenset({
    "system idle process", "idle", "memcompression", "registry", "secure system",
})
HIGH_SIGNAL_TOOLS = frozenset({
    "certutil", "certutil.exe", "bitsadmin", "bitsadmin.exe", "mshta", "mshta.exe",
    "rundll32", "rundll32.exe", "regsvr32", "regsvr32.exe", "wmic", "wmic.exe",
    "vssadmin", "vssadmin.exe", "mimikatz", "mimikatz.exe", "procdump",
    "procdump.exe", "psexec", "psexec.exe", "nltest", "nltest.exe", "wevtutil",
    "wevtutil.exe", "bcdedit", "bcdedit.exe", "wscript", "wscript.exe",
    "cscript", "cscript.exe", "htran", "nc", "nc.exe", "ncat", "ncat.exe",
})
SHELL_PROCESS_NAMES = frozenset({
    "powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe",
    "bash", "bash.exe", "sh", "sh.exe", "python", "python.exe", "python3",
    "node", "node.exe",
})
SUSPICIOUS_COMMAND_MARKERS = (
    "-encodedcommand", " -enc ", "-enc ", "encodedcommand",
    "downloadstring", "downloadfile", "invoke-expression", "iex(",
    "frombase64string", "certutil -urlcache", "certutil -decode",
    "bitsadmin /transfer", "mshta http", "mshta https", "reg add ",
    "schtasks /create", "vssadmin delete", " -w hidden", "-windowstyle hidden",
    "wmic process call create", "net user /add", "net localgroup administrators",
    "comsvcs.dll", "lsass.exe minidump", "/dev/tcp/", "curl http", "wget http",
)
TEMP_PATH_MARKERS = (
    "/temp/", "\\temp\\", "/tmp/", "\\tmp\\", "/appdata/local/temp/",  # nosec B108
    "\\appdata\\local\\temp\\", "/windows/temp/", "\\windows\\temp\\",
)
DEV_RUNTIME_NAMES = frozenset({"workerd", "workerd.exe", "esbuild", "esbuild.exe"})
DEFAULT_CORROBORATION_WINDOW_MINUTES = 15


def is_capacity_only(anomaly: Any) -> bool:
    if not isinstance(anomaly, dict):
        return False
    return anomaly.get("meets_absolute_threshold") is False


def cap_capacity_severity(severity: Any) -> str:
    sev = normalize_severity(severity)
    if SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get("MEDIUM", 2):
        return "MEDIUM"
    return sev


def _lower_name(value: Any) -> str:
    text = str(value or "").strip().lower().replace("\\", "/").rsplit("/", 1)[-1]
    return text


def _proc_get(proc: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = proc.get(key)
        if value not in (None, ""):
            return value
    return None


def _normalize_processes(processes: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(processes, list):
        return out
    for entry in processes:
        if isinstance(entry, dict):
            out.append(entry)
        elif isinstance(entry, str) and "(" in entry:
            name = entry.split("(", 1)[0].strip()
            try:
                pid = int(entry.split("(", 1)[1].rstrip(")"))
            except (TypeError, ValueError):
                pid = 0
            out.append({"name": name, "pid": pid})
    return out


def _normalized_name(proc: Dict[str, Any]) -> str:
    raw = _proc_get(proc, "name", "process_name", "processName", "comm")
    if isinstance(raw, dict):
        raw = raw.get("name") or raw.get("process_name")
    return _lower_name(raw)


def normalize_processes(processes: Any) -> List[Dict[str, Any]]:
    return _normalize_processes(processes)


def suspicious_event_signals(data: Any) -> List[str]:
    """Indicatori sospetti già presenti nell'evento corrente."""
    if not isinstance(data, dict):
        return []
    signals: List[str] = []
    tags = data.get("behavioral_tags") or data.get("behavioralTags") or []
    if isinstance(tags, list):
        try:
            from app.services.execution_trust import should_skip_behavioral_tag
        except Exception:
            should_skip_behavioral_tag = None
        for tag in tags:
            if not isinstance(tag, str) or not tag.strip():
                continue
            if should_skip_behavioral_tag is not None:
                try:
                    if should_skip_behavioral_tag(tag, data):
                        continue
                except Exception:
                    pass
            signals.append(f"behavioral-tag:{tag[:80]}")
    if data.get("anomalies") or data.get("agent_anomalies"):
        signals.append("host-sensor-anomaly")
    for proc in _normalize_processes(data.get("processes")):
        name = _normalized_name(proc)
        path = str(_proc_get(proc, "path", "process_path", "processPath", "exe") or "")
        path_lower = path.lower().replace("\\", "/")
        cmd = str(_proc_get(proc, "command_line", "commandLine", "cmdline") or "")
        cmd_lower = " " + cmd.lower() + " "
        in_dev_node_modules = "/node_modules/" in path_lower or "\\node_modules\\" in path.lower()
        if name in HIGH_SIGNAL_TOOLS:
            signals.append(f"suspicious-process:{name}")
        elif name in SHELL_PROCESS_NAMES:
            if any(marker in cmd_lower for marker in SUSPICIOUS_COMMAND_MARKERS):
                signals.append(f"suspicious-command-line:{name}")
        if any(marker in path_lower or marker in path for marker in TEMP_PATH_MARKERS):
            if not (in_dev_node_modules and name in DEV_RUNTIME_NAMES):
                signals.append(f"temporary-process-path:{name or 'unknown'}")
        if any(marker in cmd_lower for marker in SUSPICIOUS_COMMAND_MARKERS):
            sig = f"suspicious-command-line:{name or 'unknown'}"
            if sig not in signals:
                signals.append(sig)
    return signals


async def recent_corroborating_alerts(
    db: Any, agent_id: Any, when: Optional[datetime] = None,
    window_minutes: int = DEFAULT_CORROBORATION_WINDOW_MINUTES,
) -> List[str]:
    """Alert non-statistici MEDIUM+ recenti sullo stesso host."""
    if db is None:
        return []
    now = when or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    cutoff = now - timedelta(minutes=max(1, int(window_minutes)))
    try:
        from sqlalchemy import select
        from app.database.models import Alert
        result = await db.execute(
            select(Alert).where(
                Alert.agent_id == agent_id,
                Alert.timestamp >= cutoff,
                Alert.timestamp <= now + timedelta(minutes=1),
                Alert.event_type != "statistical_anomaly",
                Alert.is_resolved.is_(False),
                Alert.severity.in_(("MEDIUM", "HIGH", "CRITICAL")),
            ).order_by(Alert.timestamp.desc()).limit(5)
        )
        rows = result.scalars().all()
    except Exception:
        return []
    signals = []
    for row in rows:
        signal = f"recent-alert:{getattr(row, 'id', '?')}:{getattr(row, 'event_type', '')}"
        signals.append(signal)
    return signals


def process_identity(
    proc: Optional[Dict[str, Any]], all_processes: Any,
) -> Dict[str, Any]:
    if not isinstance(proc, dict):
        return {}
    name = _normalized_name(proc) or "unknown"
    ppid = _proc_get(proc, "parent_pid", "parentPid", "ppid")
    parent_name = _proc_get(proc, "parent_process_name", "parentProcessName", "parent")
    if not parent_name and ppid is not None:
        try:
            ppid_int = int(ppid)
            for other in _normalize_processes(all_processes):
                try:
                    if int(_proc_get(other, "pid", "Id") or -1) == ppid_int:
                        parent_name = _proc_get(
                            other, "name", "process_name", "processName", "comm"
                        )
                        break
                except (TypeError, ValueError):
                    continue
        except (TypeError, ValueError):
            pass
    identity = {
        "name": name,
        "pid": _proc_get(proc, "pid", "PID", "Id"),
        "parent_pid": ppid,
        "parent_process_name": _lower_name(parent_name) if parent_name else None,
        "process_path": _proc_get(
            proc, "path", "process_path", "processPath", "exe", "executable"
        ),
        "command_line": _proc_get(proc, "command_line", "commandLine", "cmdline"),
        "user": _proc_get(proc, "user", "username", "owner"),
        "file_hash": _proc_get(proc, "file_hash", "hash", "sha256", "md5"),
    }
    return {k: v for k, v in identity.items() if v not in (None, "")}


def top_process_for_anomaly(
    anomaly: Dict[str, Any], processes: Any,
) -> Tuple[str, Dict[str, Any], Dict[str, Any], bool]:
    """Restituisce ``(top_name, proc_raw, identity, corroborated)``."""
    normalized = _normalize_processes(processes)
    if not normalized:
        return "unknown", {}, {}, False
    filtered = []
    for proc in normalized:
        name = _normalized_name(proc)
        try:
            pid = int(_proc_get(proc, "pid", "PID", "Id") or 0)
        except (TypeError, ValueError):
            pid = 0
        if name in PSEUDO_PROCESS_NAMES or pid == 0:
            continue
        filtered.append(proc)
    if not filtered:
        return "unknown", {}, {}, False
    metric = str(anomaly.get("metric") or "").lower()
    keys = (
        ["cpu_percent", "cpu_usage", "cpu", "percent"]
        if "cpu" in metric
        else ["memory_percent", "ram_usage", "mem_usage", "ram", "memory"]
    )

    def score(proc: Dict[str, Any]) -> float:
        for key in keys:
            value = proc.get(key)
            if value is not None:
                try:
                    return float(value)
                except (TypeError, ValueError):
                    continue
        return 0.0

    loaded = [proc for proc in filtered if score(proc) > 0]
    if loaded:
        top = max(loaded, key=score)
        name = _normalized_name(top) or "unknown"
        return name, top, process_identity(top, normalized), True
    top = filtered[0]
    name = _normalized_name(top) or "unknown"
    return name, top, process_identity(top, normalized), False


def enriched_anomaly_view(
    anomaly: Dict[str, Any], processes: Any,
) -> Dict[str, Any]:
    top_name, raw, identity, corroborated = top_process_for_anomaly(anomaly, processes)
    return {
        "top_proc": top_name,
        "process_raw": raw,
        "process_identity": identity,
        "process_corroborated": corroborated,
    }
