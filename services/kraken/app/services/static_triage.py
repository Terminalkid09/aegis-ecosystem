"""Bounded static triage for Kraken file analysis (K5).

Pure, local and bounded: this module never compiles, executes, renders, extracts
to disk or makes network calls.  It separates two different facts that must
not be merged in the UI/API:

- analysis status: ``complete`` | ``partial`` | ``unsupported`` | ``error``
  (what the engine managed to do);
- technical judgment: ``indicators_observed`` |
  ``no_indicators_in_declared_checks`` | ``inconclusive`` (what the declared
  checks can and cannot say; it is never an antivirus verdict).

Supported paths are content-first: PE32/PE32+ headers, sections and imports;
ELF32/ELF64 headers, sections, segments, interpreter and DT_NEEDED; bounded
ZIP/TAR/GZIP/BZIP2/XZ container inspection with archive-safety and nested
archive checks; C/C++ lexical scan; specific bounded lexical parsers for
Python, JavaScript/TypeScript, shell, PowerShell and HTML; and a generic
bounded IOC-only parser for other declared text/config types.  Format-specific
parsing is bounded by byte, line, count, time and recursion limits.

A numeric risk score is experimental and is returned only when at least one
observed indicator exists, using the explicit methodology in
``_risk_block``.  No indicators means ``risk.status='not_assessed'`` with
``risk.score=None``: absence of indicators is not evidence of safety.

Unexpected engine failures are returned as a structured ``error`` report with
judgment ``inconclusive``; they are never reported as
``no_indicators_in_declared_checks``.
"""
from __future__ import annotations

import bz2
import hashlib
import io
import json
import lzma
import math
import re
import struct
import tarfile
import time
import zipfile
import zlib
from bisect import bisect_right
from typing import Any, Dict, List, Optional

from app.services import static_formats_extra

TOOL_NAME = "kraken-static"
ENGINE_VERSION = "k5.0-bounded"
SOURCE_MAX_BYTES = 2 * 1024 * 1024
SOURCE_MAX_LINES = 20000
SOURCE_MAX_SECONDS = 2.0
MAX_FINDINGS = 100
MAX_STRUCTURE_ITEMS = 50
MAX_CHECKS = 24
EVIDENCE_MAX_CHARS = 240
MAX_LITERALS = 500
MAX_LITERALS_SCANNED = 2000
MAX_NETWORK_REFERENCES = 150
ARCHIVE_MAX_ENTRIES = 200
ARCHIVE_MAX_DEPTH = 2
ARCHIVE_MAX_NESTED = 20
ARCHIVE_MAX_MEMBER_BYTES = 8 * 1024 * 1024
ARCHIVE_MAX_EXPANDED_BYTES = 32 * 1024 * 1024
ARCHIVE_MAX_RATIO = 100.0
ARCHIVE_RATIO_MIN_BYTES = 16 * 1024
ARCHIVE_MAX_SECONDS = 2.0
BINARY_STRINGS_SCAN_BYTES = 8 * 1024 * 1024
BINARY_MAX_SECONDS = 2.0
BINARY_MAX_STRINGS = 20000
BINARY_STRING_MAX_LEN = 4096
BINARY_MAX_SECTIONS = 96
BINARY_MAX_SEGMENTS = 64
BINARY_MAX_IMPORTS = 300
BINARY_MAX_DIRECTORIES = 16
RISK_METHODOLOGY_ID = "kraken-static-evidence-v2"
RISK_METHODOLOGY_VERSION = "2.0"
RISK_SEVERITY_WEIGHTS = {"critical": 40, "high": 25, "medium": 10, "low": 4}
RISK_CATEGORY_SPREAD_WEIGHT = 5
RISK_CATEGORY_SPREAD_CAP = 15
RISK_NETWORK_WEIGHT = 2
RISK_NETWORK_CAP = 10
RISK_BANDS = (
    {"id": "critical", "min": 75, "max": 100},
    {"id": "high", "min": 50, "max": 74},
    {"id": "moderate", "min": 25, "max": 49},
    {"id": "low", "min": 1, "max": 24},
)
ARCHIVE_MEMBER_DEEP_MAX_BYTES = 256 * 1024
ARCHIVE_MEMBER_DEEP_MAX_FILES = 8
ARCHIVE_MAX_FOLDER_NODES = 150
EICAR_MARKER = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
STRUCTURED_MAX_NODES = 10000
STRUCTURED_MAX_DEPTH = 64
STRUCTURED_MAX_ALIASES = 50
PDF_MAX_BYTES = 8 * 1024 * 1024
PDF_MAX_PAGES = 200
OLE_MAX_BYTES = 16 * 1024 * 1024
OLE_MAX_STREAMS = 200
RAR_MAX_ENTRIES = 200
MACHO_MAX_COMMANDS = 256
MACHO_MAX_LIBRARIES = 200
MACHO_MAX_SEGMENTS = 64

SOURCE_EXTENSIONS = {
    ".c": "source_c",
    ".h": "source_c_header",
    ".cpp": "source_cpp",
    ".cc": "source_cpp",
    ".cxx": "source_cpp",
    ".hpp": "source_cpp_header",
    ".hh": "source_cpp_header",
    ".py": "source_python",
    ".pyw": "source_python",
    ".js": "source_javascript",
    ".mjs": "source_javascript",
    ".cjs": "source_javascript",
    ".jsx": "source_javascript",
    ".ts": "source_typescript",
    ".tsx": "source_typescript",
    ".sh": "source_shell",
    ".bash": "source_shell",
    ".zsh": "source_shell",
    ".ps1": "source_powershell",
    ".psm1": "source_powershell",
    ".psd1": "source_powershell",
    ".html": "source_html",
    ".htm": "source_html",
    ".css": "source_css",
    ".sql": "source_sql",
    ".bat": "source_batch",
    ".cmd": "source_batch",
    ".json": "source_json",
    ".yml": "source_yaml",
    ".yaml": "source_yaml",
    ".xml": "source_xml",
    ".ini": "source_config",
    ".conf": "source_config",
    ".cfg": "source_config",
}
SOURCE_TYPES = frozenset(SOURCE_EXTENSIONS.values())
SOURCE_LANGUAGE_BY_TYPE = {
    "source_c": "c",
    "source_c_header": "c",
    "source_cpp": "cpp",
    "source_cpp_header": "cpp",
    "source_python": "python",
    "source_javascript": "javascript",
    "source_typescript": "typescript",
    "source_shell": "shell",
    "source_powershell": "powershell",
    "source_html": "html",
    "source_css": "css",
    "source_sql": "sql",
    "source_batch": "batch",
    "source_json": "json",
    "source_yaml": "yaml",
    "source_xml": "xml",
    "source_config": "config",
}
LANGUAGE_SOURCE_TYPE = {
    "c": "source_c",
    "cpp": "source_cpp",
    "python": "source_python",
    "javascript": "source_javascript",
    "typescript": "source_typescript",
    "shell": "source_shell",
    "powershell": "source_powershell",
    "html": "source_html",
    "json": "source_json",
    "xml": "source_xml",
    "yaml": "source_yaml",
    "css": "source_css",
    "sql": "source_sql",
    "batch": "source_batch",
    "config": "source_config",
}
STRUCTURED_SOURCE_LANGUAGES = frozenset(
    {"json", "yaml", "xml", "css", "sql", "batch", "config"}
)
SPECIFIC_SOURCE_LANGUAGES = frozenset(
    {"c", "cpp", "python", "javascript", "typescript", "shell", "powershell", "html"}
) | STRUCTURED_SOURCE_LANGUAGES
GENERIC_SOURCE_TYPES = frozenset(
    source_type for source_type, lang in SOURCE_LANGUAGE_BY_TYPE.items()
    if lang not in SPECIFIC_SOURCE_LANGUAGES
)

TEXT_EXTENSIONS = frozenset({".txt", ".md", ".log", ".csv", ".rst"})
ARCHIVE_EXT_TYPES = {
    ".zip": "zip",
    ".tar": "tar",
    ".tgz": "gzip",
    ".gz": "gzip",
    ".gzip": "gzip",
    ".bz2": "bzip2",
    ".bzip": "bzip2",
    ".xz": "xz",
    ".7z": "7z",
    ".rar": "rar",
}
ARCHIVE_CONTAINER_TYPES = frozenset({"zip", "tar", "gzip", "bzip2", "xz", "7z", "rar"})

_C_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "sizeof", "decltype",
    "alignof", "static_assert", "defined", "do", "else", "case", "new",
    "delete", "throw", "try", "operator",
})

_C_LEX = re.compile(r'//|/\*|["\']')
_FUNCTION_DEF = re.compile(r"\b([A-Za-z_]\w*)\s*\([^;{}()]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{")
_CLASS_DEF = re.compile(r"\b(?:class|struct)\s+([A-Za-z_]\w*)")
_INCLUDE_LINE = re.compile(r"^\s*#\s*include\s*[<\"]([^>\"]{1,200})[>\"]")
_URL = re.compile(r"https?://[^\s\"'<>]{4,512}", re.I)
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# (rule, category, severity, description, regex over masked source)
_RISK_RULES: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    ("command_exec", "execution", "high", "Process or command execution API",
     re.compile(r"\b(?:system|popen|execl|execlp|execle|execv|execvp|execve|execvpe|posix_spawn|posix_spawnp|ShellExecuteA|ShellExecuteW|WinExec|CreateProcessA|CreateProcessW|CreateProcessAsUserA|CreateProcessAsUserW)\s*\(")),
    ("process_injection", "defense_evasion", "high", "Cross-process memory or thread API",
     re.compile(r"\b(?:VirtualAllocEx|WriteProcessMemory|ReadProcessMemory|CreateRemoteThread|CreateRemoteThreadEx|NtCreateThreadEx|QueueUserAPC|SetThreadContext|NtUnmapViewOfSection)\s*\(")),
    ("dynamic_loading", "loading", "medium", "Library load or symbol resolution API",
     re.compile(r"\b(?:dlopen|dlsym|LoadLibraryA|LoadLibraryW|LoadLibraryExA|LoadLibraryExW|GetProcAddress)\s*\(")),
    ("memory_protection_change", "defense_evasion", "medium", "Executable memory protection change",
     re.compile(r"\b(?:VirtualProtect|VirtualProtectEx|mprotect)\s*\(")),
    ("network_api", "network", "medium", "Network socket, connection or download API",
     re.compile(r"\b(?:socket|connect|bind|listen|accept|sendto|recvfrom|WSAStartup|InternetOpenA|InternetOpenW|InternetOpenUrlA|InternetOpenUrlW|URLDownloadToFileA|URLDownloadToFileW|WinHttpOpen|WinHttpConnect|curl_easy_init|curl_easy_setopt)\s*\(")),
    ("persistence_api", "persistence", "medium", "Registry, service or autostart API or path",
     re.compile(r"\b(?:RegSetValueExA|RegSetValueExW|RegCreateKeyExA|RegCreateKeyExW|CreateServiceA|CreateServiceW|SCHTASKS|/etc/cron|/etc/rc\.local|systemctl\s+enable)\b")),
    ("unsafe_string_api", "memory_safety", "low", "Unbounded C string copy or format API",
     re.compile(r"\b(?:strcpy|strcat|sprintf|vsprintf|gets|scanf|sscanf|lstrcpyA|lstrcpyW|wcscpy|wcscat)\s*\(")),
    ("file_api", "file_system", "low", "File open or write API",
     re.compile(r"\b(?:fopen|CreateFileA|CreateFileW|ofstream)\s*\(")),
    ("debugger_or_vm_check", "discovery", "low", "Debugger, VM or sandbox check API",
     re.compile(r"\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|ptrace|OutputDebugStringA|OutputDebugStringW)\s*\(")),
    ("crypto_api", "obfuscation", "medium", "Encryption or encoding API",
     re.compile(r"\b(?:CryptEncrypt|CryptDecrypt|BCryptEncrypt|CryptGenKey|EVP_EncryptInit|EVP_DecryptInit|b64_decode|base64_decode)\s*\(")),
    ("privilege_api", "defense_evasion", "medium", "Token, privilege or global hook API",
     re.compile(r"\b(?:AdjustTokenPrivileges|OpenProcessToken|LookupPrivilegeValueA|LookupPrivilegeValueW|SetWindowsHookExA|SetWindowsHookExW|GetAsyncKeyState)\s*\(")),
    ("process_enumeration", "discovery", "low", "Process, window or module enumeration API",
     re.compile(r"\b(?:CreateToolhelp32Snapshot|Process32First|Process32Next|EnumProcesses|EnumWindows)\s*\(")),
    ("credential_access", "credential_access", "high", "Credential or protected-secret access API",
     re.compile(r"\b(?:CryptUnprotectData|LsaOpenPolicy|SamQueryInformationUser|CredEnumerateA|CredEnumerateW)\s*\(")),
]
_SUSPICIOUS_LITERAL = re.compile(
    r"(?i)(?:\b(?:xmrig|minerd|cryptonight|stratum\+tcp|meterpreter|mimikatz|"
    r"cobalt\s*strike|powershell(?:\.exe)?\s+-(?:enc|encodedcommand)|"
    r"cmd(?:\.exe)?\s+/c|/bin/(?:ba)?sh\s+-c|invoke-expression|downloadstring|"
    r"frombase64string|bash\s+-i|nc\s+-e|child_process|wscript\.shell|activexobject)\b|"
    r"/dev/tcp/)"
)
_LITERAL_FILE_EXTENSIONS = (
    ".exe", ".dll", ".bin", ".txt", ".csv", ".zip", ".cpp", ".hpp", ".c", ".h",
    ".py", ".js", ".ts", ".sh", ".ps1", ".html", ".json", ".xml", ".yml",
    ".yaml", ".tar", ".gz", ".bz2", ".xz", ".so", ".dylib", ".ko", ".sys",
    ".ocx", ".cpl", ".scr", ".elf", ".pdf", ".doc", ".xls", ".ppt", ".jar",
    ".class", ".apk", ".deb", ".rpm", ".pdb",
)

_RULE_EXPLANATIONS: Dict[str, str] = {
    "command_exec": "Starts external commands or processes; review the invocation and its arguments.",
    "process_injection": "Can allocate, write or execute code in another process; a common malware technique.",
    "dynamic_loading": "Loads libraries or resolves symbols at runtime, which can hide imported behaviour.",
    "memory_protection_change": "Changes memory protection (for example to executable); check whether the code needs it.",
    "network_api": "Can open network connections or download content; check destinations and data sent.",
    "persistence_api": "Writes autostart, registry, service or scheduled-task entries that survive reboot.",
    "unsafe_string_api": "Uses unbounded C string/format functions; a memory-safety risk, not malware evidence by itself.",
    "file_api": "Opens or writes files; review paths and data.",
    "debugger_or_vm_check": "Queries debugger, timing or VM state; common in anti-analysis code but also in runtimes. In PE imports, low-specificity debugger/timing rules are reported only when corroborated by other import indicators or repeated imports.",
    "crypto_api": "Uses encryption or encoding APIs; may hide or protect payloads.",
    "dynamic_code_exec": "Compiles or executes code built at runtime (eval/exec/Function); obfuscated payloads can hide here.",
    "obfuscation": "Decodes or deserializes data at runtime; review decoded content and source.",
    "download": "Downloads content from a network location; review the URL and what happens to the file.",
    "encoded_command": "Uses an encoded command-line switch that hides the real command text.",
    "privilege_api": "Touches tokens, privileges or global hooks; review the requested privilege and target. In PE imports, token/privilege APIs are reported only when corroborated by other import indicators or repeated imports.",
    "privilege_change": "Raises privileges or changes capabilities; review whether the task requires it.",
    "process_enumeration": "Enumerates processes, windows or the file system; common in discovery and anti-analysis logic. In PE imports, this rule is reported only when corroborated by other import indicators or repeated imports.",
    "process_discovery": "Lists processes or system objects; common in discovery and anti-analysis logic.",
    "credential_access": "Reads or decrypts credentials or protected secrets; high-impact if unexpected in the sample.",
    "input_capture": "Captures keyboard, mouse or clipboard input; privacy-sensitive collection capability.",
    "screenshot_capture": "Captures screen content; privacy-sensitive collection capability.",
    "clipboard_access": "Reads or writes the clipboard; privacy-sensitive collection capability.",
    "registry_persistence": "Writes Windows registry keys; check whether it targets autostart locations.",
    "destructive_file_operation": "Deletes files or directories; review target paths and safeguards.",
    "destructive_command": "Uses destructive system commands (wipe, format, overwrite); review intent and scope.",
    "defense_evasion": "Attempts to disable protections, clear logs or hide activity; review context.",
    "html_injection": "Writes untrusted markup or script into the page/DOM; can enable script injection.",
    "cookie_or_storage_access": "Reads or writes browser cookies or storage; privacy-sensitive data access.",
    "activex_or_wscript": "Uses Windows script/ActiveX objects that can execute local commands.",
    "html_meta_refresh": "Redirects the browser automatically; review the target URL.",
    "html_obfuscated_code": "Builds or decodes script text at runtime; review the resulting content.",
    "archive_path_traversal": "Archive member path can escape the extraction directory (path traversal).",
    "archive_symlink": "Archive contains a symbolic/hard link that can point outside the extraction directory.",
    "archive_special_file": "Archive contains a device, FIFO or other special file.",
    "archive_compression_ratio": "Compression ratio exceeds the bounded limit (possible archive bomb).",
    "ooxml_macro_present": "Office document contains a VBA macro project; macros can run code when the document opens.",
    "ole_vba_project": "OLE document contains a VBA macro project storage/stream.",
    "ole_embedded_object": "OLE document embeds an object that may contain files or scripts.",
    "ole_suspicious_stream_name": "OLE stream is named like an executable or script.",
    "pdf_javascript": "PDF contains JavaScript actions; they can run when a viewer opens or interacts with the document.",
    "pdf_openaction": "PDF defines an action triggered automatically when the document opens.",
    "pdf_launch_action": "PDF can launch an external program or file.",
    "pdf_embedded_file": "PDF embeds another file that can be extracted.",
    "pdf_xfa_form": "PDF uses XFA forms, which can contain scripts.",
    "suspicious_literal": "String literal matches a known suspicious tool, command or payload marker.",
    "eicar_test_string": "Standard EICAR antivirus test string (not malware); confirms that content scanning works.",
    "high_entropy_section": "Section entropy is high, often from packing or encryption; verify with trusted tools.",
    "elf_wx_segment": "ELF segment is writable and executable at the same time (W^X violation).",
    "ld_preload_reference": "Binary references ld.so.preload, used for library injection on Linux.",
    "macho_wx_segment": "Mach-O segment is writable and executable at the same time (W^X violation).",
    "structured_command_value": "Serialized value contains a command or script interpreter invocation.",
    "structured_execution_key": "Serialized key is associated with command/script execution.",
    "yaml_python_tag": "YAML uses a language-specific tag that can construct arbitrary objects.",
    "xml_xinclude": "XML uses XInclude to pull in external content.",
    "css_expression": "Legacy CSS expression() can execute script.",
    "css_javascript_url": "CSS url() references a javascript: URL.",
    "css_import": "CSS imports a remote stylesheet; review the source.",
    "css_behavior_binding": "Legacy CSS script binding (behavior/-moz-binding).",
    "sql_xp_cmdshell": "SQL Server xp_cmdshell can run operating-system commands.",
    "sql_os_command": "Database command can execute OS commands or files.",
    "sql_file_access": "Database statement reads or writes files.",
    "batch_powershell_encoded": "Batch script invokes PowerShell with an encoded command.",
    "batch_download_execute": "Batch script downloads or decodes content with a built-in utility.",
    "batch_lolbin": "Batch script references a living-off-the-land Windows utility.",
    "batch_persistence": "Batch script creates scheduled tasks, Run keys or services.",
    "batch_defense_evasion": "Batch script tampers with shadow copies, boot settings or event logs.",
    "batch_account_change": "Batch script creates a local account.",
    "batch_echo_pipe_shell": "Batch script pipes text into a script interpreter.",
    "config_command_value": "Configuration value contains a command or script interpreter invocation.",
    "config_execution_key": "Configuration key controls command/script startup.",
}

_CATEGORY_EXPLANATIONS: Dict[str, str] = {
    "execution": "Execution-related indicator: the sample can start or run code or processes.",
    "defense_evasion": "Defense-evasion indicator: the sample can inject, hide or alter protections.",
    "persistence": "Persistence indicator: the sample can survive reboot or restart.",
    "network": "Network indicator: the sample can communicate with or download from a remote host.",
    "loading": "Loading indicator: the sample can load code or libraries dynamically.",
    "obfuscation": "Obfuscation indicator: the sample can hide or decode content at runtime.",
    "file_system": "File-system indicator: the sample can read, write or delete files.",
    "memory_safety": "Memory-safety indicator: the code uses risky string or memory functions.",
    "discovery": "Discovery indicator: the sample can inspect the host, processes or environment.",
    "archive": "Archive indicator: the file can contain hidden, linked or escaping content.",
    "collection": "Collection indicator: the sample can gather sensitive local data.",
    "credential_access": "Credential indicator: the sample can read or decrypt secrets.",
    "impact": "Impact indicator: the sample can destroy or alter data or system state.",
    "test_artifact": "Known test artifact, not malware; used to verify that scanning works.",
    "indicator": "Indicator observed by a declared static check.",
}


def _engine() -> Dict[str, str]:
    return {"name": TOOL_NAME, "version": ENGINE_VERSION}


def _limits() -> Dict[str, Any]:
    return {
        "max_source_bytes": SOURCE_MAX_BYTES,
        "max_source_lines": SOURCE_MAX_LINES,
        "max_source_seconds": SOURCE_MAX_SECONDS,
        "max_findings": MAX_FINDINGS,
        "max_string_literals": MAX_LITERALS,
        "max_string_literals_scanned": MAX_LITERALS_SCANNED,
        "max_structure_items": MAX_STRUCTURE_ITEMS,
        "max_network_references": MAX_NETWORK_REFERENCES,
    }


def _line_starts(text: str) -> list[int]:
    starts = [0]
    for match in re.finditer("\n", text):
        starts.append(match.end())
    return starts


def _line_at(starts: list[int], pos: int) -> int:
    return bisect_right(starts, pos)


def _position(starts: list[int], pos: int) -> tuple[int, int]:
    line_no = _line_at(starts, pos)
    column = pos - starts[line_no - 1] + 1
    return line_no, column


def _blank(segment: str) -> str:
    """Replace every character except newlines with a space, keeping offsets."""
    return "".join("\n" if char == "\n" else " " for char in segment)


def _is_ident_char(char: str) -> bool:
    return char.isalnum() or char == "_"


def _literal_prefix_before_quote(text: str, quote: int) -> tuple[str, bool]:
    for prefix in ("u8R", "uR", "UR", "LR", "R"):
        start = quote - len(prefix)
        if start >= 0 and text[start:quote] == prefix and (
            start == 0 or not _is_ident_char(text[start - 1])
        ):
            return prefix, True
    for prefix in ("u8", "u", "U", "L"):
        start = quote - len(prefix)
        if start >= 0 and text[start:quote] == prefix and (
            start == 0 or not _is_ident_char(text[start - 1])
        ):
            return prefix, False
    return "", False


def _scan_c(text: str, deadline: float) -> Dict[str, Any]:
    """Linear lexical pass over C/C++ source, bounded by input and time.

    Returns masked code (comments/literals blanked, newlines and offsets
    preserved), the collected string literals with source offsets and lexical
    error labels for unterminated constructs.  Raw string literals and line
    continuations are handled so comments/strings cannot unbalance the code or
    inject false API matches.
    """
    n = len(text)
    parts: list[str] = []
    literals: list[Dict[str, Any]] = []
    errors: list[str] = []
    timed_out = False
    literal_scan_truncated = False
    pos = 0
    index = 0

    def flush_code(end: int) -> None:
        nonlocal pos
        if end > pos:
            parts.append(text[pos:end])
        pos = end

    while index < n:
        if (index & 0x3FFF) == 0 and time.monotonic() > deadline:
            timed_out = True
            break
        match = _C_LEX.search(text, index)
        if match is None:
            break
        start = match.start()
        token = match.group(0)

        if token == "//":
            flush_code(start)
            newline = text.find("\n", start)
            end = n if newline < 0 else newline
            parts.append(_blank(text[start:end]))
            pos = end
            index = end
            continue

        if token == "/*":
            flush_code(start)
            close = text.find("*/", start + 2)
            if close < 0:
                errors.append("unterminated block comment")
                parts.append(_blank(text[start:]))
                pos = n
                index = n
                break
            end = close + 2
            parts.append(_blank(text[start:end]))
            pos = end
            index = end
            continue

        if token == '"':
            prefix, is_raw = _literal_prefix_before_quote(text, start)
            token_start = start - len(prefix)
            flush_code(token_start)
            if is_raw:
                delimiter_chars: list[str] = []
                cursor = start + 1
                valid = True
                found_paren = False
                while cursor < n and len(delimiter_chars) <= 16:
                    char = text[cursor]
                    if char == "(":
                        found_paren = True
                        break
                    if char in " )\\\t\r\n\v\f\"":
                        valid = False
                        break
                    delimiter_chars.append(char)
                    cursor += 1
                if not valid or not found_paren or len(delimiter_chars) > 16:
                    errors.append("malformed raw string literal delimiter")
                    newline = text.find("\n", start)
                    end = n if newline < 0 else newline
                    parts.append(_blank(text[token_start:end]))
                    pos = end
                    index = end
                    continue
                delimiter = "".join(delimiter_chars)
                content_start = cursor + 1
                end_marker = ")" + delimiter + '"'
                close = text.find(end_marker, content_start)
                if close < 0:
                    errors.append("unterminated raw string literal")
                    parts.append(_blank(text[token_start:]))
                    pos = n
                    index = n
                    break
                end = close + len(end_marker)
                if len(literals) < MAX_LITERALS_SCANNED:
                    literals.append({
                        "value": text[content_start:close],
                        "offset": token_start,
                        "content_offset": content_start,
                        "raw": True,
                    })
                else:
                    literal_scan_truncated = True
                parts.append(_blank(text[token_start:end]))
                pos = end
                index = end
                continue

            value_start = start + 1
            cursor = value_start
            closed = False
            while cursor < n:
                char = text[cursor]
                if char == "\\":
                    if cursor + 2 < n and text[cursor + 1] == "\r" and text[cursor + 2] == "\n":
                        cursor += 3
                    elif cursor + 1 < n:
                        cursor += 2
                    else:
                        cursor += 1
                    continue
                if char == '"':
                    closed = True
                    break
                if char in "\r\n":
                    break
                cursor += 1
            if not closed:
                errors.append("unterminated string literal")
                end = cursor if cursor > value_start else start + 1
                parts.append(_blank(text[token_start:end]))
                pos = end
                index = end
                continue
            end = cursor + 1
            if len(literals) < MAX_LITERALS_SCANNED:
                literals.append({
                    "value": text[value_start:cursor],
                    "offset": token_start,
                    "content_offset": value_start,
                    "raw": False,
                })
            else:
                literal_scan_truncated = True
            parts.append(_blank(text[token_start:end]))
            pos = end
            index = end
            continue

        # Single quote: skip C++14 digit separators (e.g. 1'000) so they do not
        # start a character literal that would swallow real code.
        previous = text[start - 1] if start > 0 else ""
        if previous and _is_ident_char(previous):
            index = start + 1
            continue
        flush_code(start)
        cursor = start + 1
        closed = False
        while cursor < n:
            char = text[cursor]
            if char == "\\":
                if cursor + 1 < n:
                    cursor += 2
                else:
                    cursor += 1
                continue
            if char == "'":
                closed = True
                break
            if char in "\r\n":
                break
            cursor += 1
        if not closed:
            errors.append("unterminated character literal")
            end = cursor if cursor > start + 1 else start + 1
            parts.append(_blank(text[start:end]))
            pos = end
            index = end
            continue
        end = cursor + 1
        parts.append(_blank(text[start:end]))
        pos = end
        index = end

    if timed_out:
        parts.append(_blank(text[pos:]))
    elif pos < n:
        parts.append(text[pos:])
    masked = "".join(parts)
    if len(masked) != n:
        # Defensive recovery for a malformed lexical edge: keep offsets aligned.
        masked = masked[:n].ljust(n, " ")
        if "lexical masking offset mismatch" not in errors:
            errors.append("lexical masking offset mismatch")
    return {
        "masked": masked,
        "literals": literals,
        "errors": errors,
        "timed_out": timed_out,
        "literal_scan_truncated": literal_scan_truncated,
    }


def _mask_c(text: str) -> str:
    """Compatibility helper: blank comments/literals, preserving offsets."""
    deadline = time.monotonic() + max(0.0, float(SOURCE_MAX_SECONDS))
    return _scan_c(text, deadline)["masked"]


def _source_checks(*, truncated: bool, malformed: List[str], timed_out: bool = False) -> list[dict[str, str]]:
    limited = truncated or timed_out
    structure_status = "limit" if limited else "ran"
    checks = [
        {"name": "format_detection", "status": "ran", "detail": "extension plus magic/content check"},
        {"name": "c_structure_scan", "status": structure_status,
         "detail": "bounded lexical scan of includes, functions and classes"},
        {"name": "risky_api_scan", "status": structure_status,
         "detail": "fixed API pattern list over code with comments/literals masked"},
        {"name": "string_literal_scan", "status": structure_status,
         "detail": "suspicious literal tokens and network references with offsets"},
        {"name": "preprocessor_expansion", "status": "skipped",
         "detail": "macros and #include targets are not resolved"},
        {"name": "compilation", "status": "skipped",
         "detail": "source is never compiled or linked"},
        {"name": "execution", "status": "skipped",
         "detail": "sample is never executed or rendered"},
    ]
    if malformed:
        checks.append({"name": "syntax_consistency", "status": "limit",
                       "detail": "; ".join(malformed[:4])[:240]})
    if timed_out:
        checks.append({"name": "time_budget", "status": "limit",
                       "detail": f"source scan stopped at {SOURCE_MAX_SECONDS} s budget"})
    return checks


def _provenance_block(*, method: str) -> Dict[str, Any]:
    return {
        "engine": _engine(),
        "method": method,
        "observed": [
            "file type from extension/magic/content check",
            "lexical structure and fixed API matches over masked code",
            "string literal tokens and network references with source offsets",
        ],
        "inferred": [
            "verdict from observed indicators and declared checks",
            "confidence and next_step",
        ],
        "not_run": [
            "preprocessor expansion",
            "compilation and linking",
            "execution, rendering and network access",
            "format-specific parser and disassembly",
        ],
        "offset_unit": "character index in decoded source (UTF-8 errors replaced); line and column are 1-based",
    }


def _summary_block(
    *,
    checks: list[dict[str, str]],
    verdict_reason: str,
    findings_count: int,
    network_count: int,
    limits: Dict[str, Any],
) -> Dict[str, Any]:
    ran = [check["name"] for check in checks if check["status"] == "ran"]
    limited = [check["name"] for check in checks if check["status"] == "limit"]
    skipped = [check["name"] for check in checks if check["status"] == "skipped"]
    limit_text = ", ".join(f"{key}={value}" for key, value in sorted(limits.items()))
    statement = (
        f"{verdict_reason}. Declared checks run: {', '.join(ran) or 'none'}; "
        f"limited: {', '.join(limited) or 'none'}; not run: {', '.join(skipped) or 'none'}. "
        f"Limits: {limit_text}. Not an antivirus verdict."
    )
    return {
        "checks_run": ran,
        "checks_limited": limited,
        "checks_skipped": skipped,
        "findings_count": findings_count,
        "network_literals_count": network_count,
        "statement": statement[:1000],
        "not_an_antivirus_verdict": True,
    }


def _finding(
    rule: str,
    category: str,
    severity: str,
    description: str,
    *,
    line: Optional[int] = None,
    column: Optional[int] = None,
    offset: Optional[int] = None,
    end_offset: Optional[int] = None,
    evidence: str = "",
    source: str = "code",
    method: str = "static_check",
    provenance: Optional[Dict[str, Any]] = None,
    archive_path: str = "",
    member: Optional[str] = None,
) -> Dict[str, Any]:
    explanation = (
        _RULE_EXPLANATIONS.get(rule)
        or _CATEGORY_EXPLANATIONS.get(category)
        or "Indicator observed by a declared static check; review the evidence and its source."
    )
    item: Dict[str, Any] = {
        "rule": rule,
        "category": category,
        "severity": severity,
        "description": description,
        "explanation": explanation,
        "evidence": str(evidence or "")[:EVIDENCE_MAX_CHARS],
        "source": source,
        "provenance": provenance or {
            "kind": "observed",
            "method": method,
            "rule": rule,
        },
    }
    if line is not None:
        item["line"] = int(line)
        item["provenance"]["line"] = int(line)
    if column is not None:
        item["column"] = int(column)
        item["provenance"]["column"] = int(column)
    if offset is not None:
        item["offset"] = int(offset)
        item["provenance"]["offset"] = int(offset)
    if end_offset is not None:
        item["end_offset"] = int(end_offset)
    if archive_path:
        item["archive_path"] = archive_path
        item["provenance"]["archive_path"] = archive_path
    if member is not None:
        item["member"] = member
        item["provenance"]["member"] = member
    return item


def _risk_band(score: int) -> str:
    for band in RISK_BANDS:
        if int(band["min"]) <= int(score) <= int(band["max"]):
            return str(band["id"])
    return "critical" if int(score) >= 100 else "low"


def _risk_block(
    *,
    findings: List[Dict[str, Any]],
    status: str,
    verdict: str,
    checks: List[Dict[str, str]],
    reasons: List[str],
    ioc_count: int = 0,
    network_count: int = 0,
) -> Dict[str, Any]:
    formula = (
        "min(100, sum(weight_of_unique_finding_rule_by_highest_severity) "
        "+ min(category_spread_cap, max(0, distinct_categories - 1) * category_spread_weight) "
        "+ min(network_literal_cap, max(ioc_count, network_count) * network_literal_weight))"
    )
    methodology = {
        "id": RISK_METHODOLOGY_ID,
        "version": RISK_METHODOLOGY_VERSION,
        "experimental": True,
        "labeled_corpus": False,
        "severity_weights": dict(RISK_SEVERITY_WEIGHTS),
        "category_spread_weight": RISK_CATEGORY_SPREAD_WEIGHT,
        "category_spread_cap": RISK_CATEGORY_SPREAD_CAP,
        "network_literal_weight": RISK_NETWORK_WEIGHT,
        "network_literal_cap": RISK_NETWORK_CAP,
        "bands": [dict(item) for item in RISK_BANDS],
        "formula": formula,
        "description": (
            "Weighted sum of unique observed finding rules by highest severity, plus a "
            "bounded multi-signal bonus for distinct finding categories, plus a bounded "
            "weight for network/IOC literal references, capped at 100. Each rule contributes "
            "once regardless of match count; a rule uses the highest severity observed for "
            "that rule. Terms are listed in contributors with rule, severity, count and "
            "weight, and the score maps to an experimental band (low/moderate/high/critical). "
            "Computed only when at least one observed indicator exists; absence of "
            "indicators yields score=null (not_assessed). Experimental/lab-only: no labeled "
            "corpus calibration; not an antivirus verdict."
        ),
    }
    base = {
        "status": "not_assessed",
        "score": None,
        "raw_score": None,
        "capped": False,
        "band": None,
        "formula": formula,
        "scale": "0-100; higher means more observed risky indicators, not a probability",
        "methodology": methodology,
        "contributors": [],
        "reason": "",
        "explanation": [],
        "experimental": True,
        "labeled_corpus": False,
        "not_antivirus_verdict": True,
    }
    if status in ("unsupported", "error"):
        base["reason"] = (
            f"no risk score computed: analysis status is {status}; "
            "no evidence-based indicator score can be produced"
        )
        base["explanation"] = [
            f"No score: analysis status is {status}, so no evidence-based score exists.",
            "This is not zero and not a safety verdict.",
        ]
        return base
    by_rule: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        rule = str(finding.get("rule") or "unknown")
        severity = str(finding.get("severity") or "low").lower()
        weight = RISK_SEVERITY_WEIGHTS.get(severity, RISK_SEVERITY_WEIGHTS["low"])
        existing = by_rule.get(rule)
        if existing is None:
            by_rule[rule] = {
                "rule": rule,
                "category": finding.get("category") or "indicator",
                "severity": severity,
                "count": 1,
                "weight": weight,
            }
        else:
            existing["count"] = int(existing["count"]) + 1
    categories = sorted({str(item.get("category") or "indicator") for item in by_rule.values()})
    spread_weight = min(
        RISK_CATEGORY_SPREAD_CAP,
        max(0, len(categories) - 1) * RISK_CATEGORY_SPREAD_WEIGHT,
    )
    literal_count = max(int(ioc_count or 0), int(network_count or 0))
    literal_term: Optional[Dict[str, Any]] = None
    literal_weight = 0
    if literal_count > 0:
        literal_weight = min(RISK_NETWORK_CAP, literal_count * RISK_NETWORK_WEIGHT)
        literal_term = {
            "rule": "network_or_ioc_literals",
            "category": "indicator",
            "severity": "low",
            "count": literal_count,
            "weight": literal_weight,
            "note": "bounded network or IOC literal references",
        }
    contributors = sorted(
        by_rule.values(), key=lambda item: (-int(item["weight"]), str(item["rule"]))
    )[:20]
    if spread_weight > 0:
        contributors.append({
            "rule": "category_spread_bonus",
            "category": "indicator",
            "severity": "low",
            "count": len(categories),
            "weight": spread_weight,
            "note": f"multi-signal bonus for {len(categories)} distinct finding categories",
        })
    if literal_term is not None:
        contributors.append(literal_term)
    raw_score = sum(int(item["weight"]) for item in by_rule.values()) + spread_weight + literal_weight
    if raw_score <= 0 or verdict == "no_indicators_in_declared_checks" and not findings and literal_count == 0:
        ran = [check["name"] for check in checks if check.get("status") == "ran"]
        if status == "partial" or verdict == "inconclusive":
            base["reason"] = (
                "no risk score computed: analysis is partial/inconclusive and no "
                "indicator was observed in the checks that ran; score is null, not zero"
            )
        else:
            base["reason"] = (
                "no risk score computed: zero indicators observed in declared checks "
                f"({', '.join(ran) or 'none'}); absence of indicators is not evidence of safety"
            )
        base["explanation"] = [base["reason"], "No indicator was observed in the checks that ran; this is not a safety verdict."]
        return base
    score = min(100, raw_score)
    band = _risk_band(score)
    reason = (
        f"experimental score {score} = min(100, {raw_score}) from {len(findings)} finding(s) and "
        f"{literal_count} network/IOC literal(s); {len(by_rule)} unique finding rule(s), "
        f"{len(categories)} categor{'y' if len(categories) == 1 else 'ies'}, band {band}; "
        "no labeled corpus calibration; not an antivirus verdict"
    )
    if raw_score > 100:
        reason += f"; raw sum {raw_score} capped at 100"
    if status != "complete":
        reason += f"; analysis status {status} lowers confidence"
    explanation = [
        f"Score {score}/100 (band {band}) is an experimental weighted sum of observed indicators, "
        "not a probability and not an antivirus verdict.",
        f"Unique finding rules: {len(by_rule)} across {len(categories)} categor{'y' if len(categories) == 1 else 'ies'}; "
        f"severity weights {dict(RISK_SEVERITY_WEIGHTS)}.",
    ]
    if spread_weight:
        explanation.append(
            f"Multi-signal bonus +{spread_weight} for {len(categories)} distinct categories "
            f"(cap {RISK_CATEGORY_SPREAD_CAP})."
        )
    if literal_weight:
        explanation.append(
            f"Network/IOC literal term +{literal_weight} ({literal_count} reference(s), cap {RISK_NETWORK_CAP})."
        )
    top_terms = contributors[:5]
    if top_terms:
        explanation.append(
            "Largest terms: " + ", ".join(
                f"{item['rule']} (+{item['weight']})" for item in top_terms
            ) + "."
        )
    if raw_score > 100:
        explanation.append(f"Raw sum {raw_score} capped at 100.")
    if status != "complete":
        explanation.append(f"Analysis status '{status}' reduces confidence but does not erase observed evidence.")
    explanation.append("Score bands are experimental bands, not severity verdicts or probabilities.")
    base.update({
        "status": "scored",
        "score": int(score),
        "raw_score": int(raw_score),
        "capped": bool(raw_score > 100),
        "band": band,
        "contributors": contributors,
        "reason": reason,
        "explanation": explanation[:8],
    })
    return base


def _parser_info(language: str, *, specific: bool, name: str, note: str) -> Dict[str, Any]:
    return {
        "kind": "specific" if specific else "generic",
        "language": language,
        "name": name,
        "version": ENGINE_VERSION,
        "note": note,
    }


def _build_result(
    *,
    file_type: str,
    language: str,
    parser: Dict[str, Any],
    status: str,
    verdict: str,
    verdict_reason: str,
    confidence: str,
    confidence_reason: str,
    checks: List[Dict[str, str]],
    limits: Dict[str, Any],
    findings: List[Dict[str, Any]],
    unknowns: List[str],
    next_step: str,
    provenance_method: str,
    reasons: Optional[List[str]] = None,
    network_literals: Optional[Dict[str, List[str]]] = None,
    network_references: Optional[List[Dict[str, Any]]] = None,
    structure: Optional[Dict[str, Any]] = None,
    iocs: Optional[Dict[str, List[str]]] = None,
    archive: Optional[Dict[str, Any]] = None,
    extra_provenance: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    checks = checks[:MAX_CHECKS]
    findings = findings[:MAX_FINDINGS]
    literals = network_literals or {"urls": [], "domains": [], "ips": []}
    references = (network_references or [])[:MAX_NETWORK_REFERENCES]
    network_count = sum(len(values) for values in literals.values())
    ioc_count = sum(len(values) for values in (iocs or {}).values()) if isinstance(iocs, dict) else 0
    reason_list = reasons or []
    if findings and verdict == "indicators_observed" and "top findings:" not in verdict_reason:
        ranked = sorted(
            findings,
            key=lambda item: (
                -RISK_SEVERITY_WEIGHTS.get(str(item.get("severity") or "low").lower(), RISK_SEVERITY_WEIGHTS["low"]),
                str(item.get("rule") or ""),
            ),
        )
        seen_top: set[str] = set()
        top_parts: List[str] = []
        for item in ranked:
            rule_name = str(item.get("rule") or "finding")
            if rule_name in seen_top:
                continue
            seen_top.add(rule_name)
            description = str(item.get("description") or rule_name)[:160]
            location = f" [line {item['line']}]" if item.get("line") else ""
            top_parts.append(f"{rule_name} ({item.get('severity') or 'low'}): {description}{location}")
            if len(top_parts) >= 3:
                break
        if top_parts:
            verdict_reason = (verdict_reason.rstrip(".") + "; top findings: " + "; ".join(top_parts))[:600]
    risk = _risk_block(
        findings=findings,
        status=status,
        verdict=verdict,
        checks=checks,
        reasons=reason_list,
        ioc_count=ioc_count,
        network_count=network_count,
    )
    summary = _summary_block(
        checks=checks,
        verdict_reason=verdict_reason,
        findings_count=len(findings),
        network_count=max(network_count, ioc_count),
        limits=limits,
    )
    provenance = _provenance_block(method=provenance_method)
    if extra_provenance:
        for key, value in extra_provenance.items():
            provenance[key] = value
    ioc_counts = {
        str(key): len(value)
        for key, value in (iocs or {}).items()
        if isinstance(value, (list, tuple, set))
    } if isinstance(iocs, dict) else {}
    rule_names = sorted({
        str(item.get("rule")) for item in findings
        if isinstance(item, dict) and item.get("rule")
    })
    result: Dict[str, Any] = {
        "tool": {"name": TOOL_NAME, "version": "K4"},
        "engine": _engine(),
        "file_type": file_type,
        "language": language,
        "parser": parser,
        "status": status,
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "confidence": confidence,
        "confidence_reason": confidence_reason,
        "risk": risk,
        "risk_score": risk["score"],
        "risk_status": risk["status"],
        "risk_band": risk.get("band"),
        "status_reason": "; ".join(str(item) for item in reason_list[:6])[:EVIDENCE_MAX_CHARS],
        "coverage": {
            "formats": [file_type],
            "parser": parser,
            "checks": checks,
            "limits": limits,
            "status_is_separate_from_verdict": True,
        },
        "limits": limits,
        "indicators": {
            "findings_count": len(findings),
            "rules": rule_names,
            "network_literals_count": max(network_count, ioc_count),
            "iocs_counts": ioc_counts,
        },
        "findings": findings,
        "network_literals": literals,
        "network_literal_references": references,
        "structure": structure or {},
        "summary": summary,
        "provenance": provenance,
        "unknowns": unknowns,
        "next_step": next_step,
        "error": None,
    }
    if iocs is not None:
        result["iocs"] = iocs
    if archive is not None:
        result["archive"] = archive
    return result


def _extension(filename: str) -> str:
    name = (filename or "").lower().replace("\\", "/").rsplit("/", 1)[-1]
    return "." + name.rsplit(".", 1)[1] if "." in name and not name.startswith(".") else ""


def _sanitize_member_name(name: str) -> str:
    cleaned = "".join(ch if ch >= " " and ch != "\x7f" else "?" for ch in str(name or ""))
    return cleaned[:512]


def _is_unsafe_member_path(name: str) -> bool:
    raw = str(name or "").replace("\\", "/")
    if not raw:
        return False
    if raw.startswith("/") or raw.startswith("//"):
        return True
    if re.match(r"^[A-Za-z]:", raw):
        return True
    parts = [part for part in raw.split("/") if part not in ("", ".")]
    return any(part == ".." for part in parts)


_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w.-]+\.[a-z]{2,24}\b", re.I)
_SHA256_RE = re.compile(r"\b[a-f0-9]{64}\b", re.I)
_IOC_FILE_SUFFIXES = (
    ".exe", ".dll", ".bin", ".txt", ".csv", ".zip", ".cpp", ".hpp", ".c", ".h",
    ".py", ".js", ".ts", ".sh", ".ps1", ".html", ".json", ".xml", ".yml",
    ".yaml", ".tar", ".gz", ".bz2", ".xz", ".so", ".dylib", ".ko", ".sys",
    ".ocx", ".cpl", ".scr", ".elf", ".pdf", ".doc", ".xls", ".ppt", ".jar",
    ".class", ".apk", ".deb", ".rpm", ".pdb",
)


def is_likely_file_domain(value: str) -> bool:
    """Reject library/file-like tokens such as ``deep.txtPK`` or ``libc.so``."""
    lower = str(value or "").strip().lower()
    if not lower:
        return True
    if lower.endswith(_IOC_FILE_SUFFIXES):
        return True
    original = str(value).strip()
    last_label = original.rsplit(".", 1)[-1] if "." in original else ""
    # CamelCase suffixes (e.g. PE manifest names such as
    # ``Microsoft.Windows.Filesystem.WhoAmI``) are not real TLDs.
    if any(ch.isupper() for ch in last_label[1:]):
        return True
    for suffix in _IOC_FILE_SUFFIXES:
        token = suffix
        idx = lower.rfind(token)
        if idx < 0:
            continue
        tail = lower[idx + len(token):]
        # Only reject mixed-case binary-adjacent artifacts such as
        # ``deep.txtPK``; real lowercase TLDs like ``example.com`` stay valid.
        original_tail = str(value).strip()[idx + len(token):] if idx + len(token) <= len(str(value).strip()) else ""
        if tail and tail.isalnum() and any(ch.isupper() for ch in original_tail):
            return True
    return False


def _is_plausible_ip_literal(value: str) -> bool:
    """Reject version-like quads (``5.1.0.0``) and non-host network addresses."""
    parts = str(value or "").split(".")
    if len(parts) != 4 or not all(part.isdigit() for part in parts):
        return False
    if int(parts[0]) == 0:
        return False
    return not (parts[2] == "0" and parts[3] == "0")


def _add_ioc_value(store: Dict[str, set[str]], kind: str, value: str) -> bool:
    cleaned = str(value or "").strip()[:512]
    if not cleaned or cleaned in store[kind] or len(store[kind]) >= 200:
        return False
    store[kind].add(cleaned)
    return True


def _scan_printable_strings(
    raw: bytes,
    *,
    deadline: Optional[float] = None,
    max_bytes: int = BINARY_STRINGS_SCAN_BYTES,
    source_label: str = "binary_strings",
    archive_path: str = "",
    member: Optional[str] = None,
) -> Dict[str, Any]:
    """Bounded printable ASCII string scan shared by PE/ELF and archive members."""
    scan = raw[:max_bytes]
    truncated = len(raw) > max_bytes
    findings: List[Dict[str, Any]] = []
    network_literals: Dict[str, List[str]] = {"urls": [], "domains": [], "ips": []}
    network_references: List[Dict[str, Any]] = []
    seen_network: Dict[str, set[str]] = {"urls": set(), "domains": set(), "ips": set()}
    iocs: Dict[str, set[str]] = {key: set() for key in ("ips", "domains", "urls", "sha256", "emails")}
    timed_out = False
    count = 0
    refs_truncated = False
    if deadline is not None and time.monotonic() > deadline:
        timed_out = True
    if not timed_out:
        for match in re.finditer(rb"[ -~]{4,}", scan):
            count += 1
            if (count & 0xFF) == 0 and deadline is not None and time.monotonic() > deadline:
                timed_out = True
                break
            if count > BINARY_MAX_STRINGS:
                truncated = True
                break
            value_bytes = match.group(0)
            text = value_bytes[:BINARY_STRING_MAX_LEN].decode("ascii", errors="replace")
            base = int(match.start())
            suspicious = _SUSPICIOUS_LITERAL.search(text)
            if suspicious and len(findings) < MAX_FINDINGS:
                offset = base + int(suspicious.start())
                findings.append(_finding(
                    "suspicious_literal", "indicator", "high",
                    f"Suspicious token in printable string: {suspicious.group(0)[:60]}",
                    offset=offset,
                    end_offset=base + int(suspicious.end()),
                    evidence=text,
                    source=source_label,
                    method="printable_string_regex",
                    provenance={
                        "kind": "observed", "method": "printable_string_regex",
                        "rule": "suspicious_literal", "offset": offset,
                        "encoding": "printable_ascii",
                    },
                    archive_path=archive_path,
                    member=member,
                ))
            for url_match in _URL.finditer(text):
                url = url_match.group(0)[:512]
                if url not in seen_network["urls"] and len(network_literals["urls"]) < 50:
                    seen_network["urls"].add(url)
                    network_literals["urls"].append(url)
                    _add_ioc_value(iocs, "urls", url)
                    offset = base + int(url_match.start())
                    if len(network_references) < MAX_NETWORK_REFERENCES:
                        ref = {"type": "url", "value": url, "offset": offset,
                               "end_offset": base + int(url_match.end()),
                               "provenance": "printable_string"}
                        if archive_path:
                            ref["archive_path"] = archive_path
                        if member is not None:
                            ref["member"] = member
                        network_references.append(ref)
                    else:
                        refs_truncated = True
            for domain_match in _DOMAIN.finditer(text):
                domain = domain_match.group(0)
                if is_likely_file_domain(domain):
                    continue
                if domain not in seen_network["domains"] and len(network_literals["domains"]) < 50:
                    seen_network["domains"].add(domain)
                    network_literals["domains"].append(domain[:255])
                    _add_ioc_value(iocs, "domains", domain[:255])
                    offset = base + int(domain_match.start())
                    if len(network_references) < MAX_NETWORK_REFERENCES:
                        ref = {"type": "domain", "value": domain[:255], "offset": offset,
                               "end_offset": base + int(domain_match.end()),
                               "provenance": "printable_string"}
                        if archive_path:
                            ref["archive_path"] = archive_path
                        if member is not None:
                            ref["member"] = member
                        network_references.append(ref)
                    else:
                        refs_truncated = True
            for ip_match in _IP.finditer(text):
                ip = ip_match.group(0)
                if not _is_plausible_ip_literal(ip):
                    continue
                if ip not in seen_network["ips"] and len(network_literals["ips"]) < 50:
                    seen_network["ips"].add(ip)
                    network_literals["ips"].append(ip)
                    _add_ioc_value(iocs, "ips", ip)
                    offset = base + int(ip_match.start())
                    if len(network_references) < MAX_NETWORK_REFERENCES:
                        ref = {"type": "ip", "value": ip, "offset": offset,
                               "end_offset": base + int(ip_match.end()),
                               "provenance": "printable_string"}
                        if archive_path:
                            ref["archive_path"] = archive_path
                        if member is not None:
                            ref["member"] = member
                        network_references.append(ref)
                    else:
                        refs_truncated = True
            for hash_match in _SHA256_RE.finditer(text):
                _add_ioc_value(iocs, "sha256", hash_match.group(0).lower())
            for email_match in _EMAIL_RE.finditer(text):
                _add_ioc_value(iocs, "emails", email_match.group(0))
    return {
        "findings": findings,
        "network_literals": network_literals,
        "network_references": network_references[:MAX_NETWORK_REFERENCES],
        "iocs": iocs,
        "string_count": count,
        "scanned_bytes": len(scan),
        "truncated": truncated,
        "timed_out": timed_out,
        "refs_truncated": refs_truncated,
    }


def _detect_source_language_from_content(raw: bytes, text: str) -> Optional[str]:
    head = text[:16384]
    if not head.strip():
        return None
    shebang = re.match(r"^#!\s*(?:/usr/bin/env\s+(?:-S\s+)?)?([^\n\r]+)", head, re.I)
    if shebang:
        command = shebang.group(1).lower()
        if "python" in command:
            return "python"
        if "pwsh" in command or "powershell" in command:
            return "powershell"
        if re.search(r"\b(?:node|nodejs|deno|bun)\b", command):
            return "javascript"
        if re.search(r"\b(?:bash|sh|zsh|dash|ksh|ash)\b", command):
            return "shell"
    stripped = head.strip()
    if stripped.startswith("<?xml"):
        return "xml"
    if re.search(r"(?i)^\s*<!doctype\s+html\b|<html[\s>]|<head[\s>]|<body[\s>]", head):
        return "html"
    html_tags = len(re.findall(r"(?i)<(?:div|p|script|style|a|table|form|h[1-6])\b[^>]*>", head))
    if html_tags >= 2 and re.search(r"(?i)</(?:div|p|script|style|a|table|form|h[1-6])>", head):
        return "html"
    if stripped.startswith("<") and re.match(
        r"^<[A-Za-z_][\w:.-]*(?:\s[^>]*)?>[\s\S]*</[A-Za-z_][\w:.-]*>\s*$", stripped[:8192]
    ):
        return "xml"
    if stripped.startswith(("{", "[")) and len(text) <= 65536:
        try:
            json.loads(text)
        except (TypeError, ValueError):
            pass
        else:
            return "json"
    if re.search(r"(?im)^\s*@echo\s+(?:off|on)\b", head):
        return "batch"
    if re.search(
        r"(?i)^\s*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|"
        r"CREATE\s+(?:TABLE|INDEX|VIEW)|DROP\s+(?:TABLE|INDEX|VIEW)|ALTER\s+TABLE)\b",
        head,
    ):
        return "sql"
    if re.search(r"(?i)\b(?:color|background|margin|padding|font|display|border|width|height)\s*:", head) and re.search(
        r"(?is)^\s*[A-Za-z#.][^{};]{0,200}\{[^{}]{0,2000}:[^{}]{1,200};", head
    ):
        return "css"
    nonempty = [
        line for line in head.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if re.search(r"(?m)^\s*\[[A-Za-z0-9_.-]+\]\s*$", head) and re.search(
        r"(?m)^\s*[A-Za-z_][\w.-]*\s*=\s*\S", head
    ) and not re.search(r"[{};]", head):
        return "config"
    yaml_like = sum(
        1 for line in nonempty
        if re.match(r"^\s*(?:-\s+)?[A-Za-z_][\w.-]*\s*:\s*(?:\S.*)?$", line)
    )
    if (
        len(nonempty) >= 2
        and yaml_like >= max(2, len(nonempty) - 1)
        and not re.search(r"[{};]", head)
    ):
        return "yaml"
    scores = {"c": 0, "cpp": 0, "python": 0, "javascript": 0, "typescript": 0, "shell": 0, "powershell": 0}
    if re.search(r"(?m)^\s*#\s*include\s*[<\"][\w./+\-]+[>\"]", head):
        scores["c"] += 3
        scores["cpp"] += 2
    if re.search(r"\bstd::|\busing\s+namespace\s+std\b|\btemplate\s*<|\bclass\s+\w+\s*[;{]|\bnamespace\s+\w+", head):
        scores["cpp"] += 2
    if re.search(r"\b(?:int|void|char|double|float)\s+main\s*\(", head):
        scores["c"] += 2
        scores["cpp"] += 2
    py = 0
    py += len(re.findall(r"(?m)^\s*(?:async\s+)?def\s+\w+\s*\([^)]*\)\s*(?:->[^:\n]+)?\s*:", head)) * 2
    py += len(re.findall(r"(?m)^\s*class\s+\w+(?:\([^)]*\))?\s*:", head)) * 2
    py += len(re.findall(r"(?m)^\s*(?:from\s+[\w.]+\s+import\s+[\w*, ]+|import\s+[\w.]+(?:\s+as\s+\w+)?\s*$)", head))
    if re.search(r"(?m)^if\s+__name__\s*==\s*['\"]__main__['\"]\s*:", head):
        py += 3
    if re.search(r"(?m)^\s*print\s*\(", head):
        py += 1
    scores["python"] += py
    js = 0
    js += len(re.findall(r"(?m)^\s*(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=", head)) * 2
    js += len(re.findall(r"\b(?:function\s+[A-Za-z_$][\w$]*\s*\(|=>)\b", head)) * 2
    js += len(re.findall(r"\b(?:console\.log|module\.exports|require\s*\(|document\.|window\.)", head))
    js += len(re.findall(r"(?m)^\s*(?:import\s+.*\s+from\s+['\"]|export\s+(?:default|const|function|class))", head)) * 2
    scores["javascript"] += js
    ts = 0
    ts += len(re.findall(r"\binterface\s+\w+", head)) * 2
    ts += len(re.findall(r"\btype\s+\w+\s*=", head)) * 2
    ts += len(re.findall(r"\b(?:const|let|var)\s+\w+\s*:\s*(?:string|number|boolean|any|void|unknown|Record<)", head)) * 2
    ts += len(re.findall(r"\)\s*:\s*(?:string|number|boolean|void|Promise<)", head))
    if ts >= 3:
        scores["typescript"] += ts
        scores["javascript"] += max(0, js - 1)
    else:
        scores["javascript"] += js
    shell = 0
    shell += len(re.findall(r"(?m)^\s*(?:export\s+[A-Za-z_]\w*=|set\s+-[eux]+|if\s+\[\[?\s|fi\s*$|for\s+\w+\s+in\s|done\s*$|case\s+.*\s+in\s*$|esac\s*$)", head))
    shell += len(re.findall(r"\$\(|\$\{", head))
    shell += len(re.findall(r"(?m)^\s*(?:echo|printf|readonly|local|curl|wget|grep|awk|sed)\s+", head))
    scores["shell"] += shell
    ps = 0
    ps += len(re.findall(r"(?i)\b(?:param\s*\(|Write-(?:Output|Host)|Get-\w+|Set-\w+|New-\w+|Invoke-\w+|Start-Process)\b", head))
    ps += len(re.findall(r"(?i)\$env:|\$\w+\s*=\s*@?['\"]|\[Console\]::|-eq\b|-ne\b", head))
    ps += len(re.findall(r"(?im)^\s*function\s+[\w-]+", head)) * 2
    scores["powershell"] += ps
    # Resolve C vs C++ before choosing the best language.
    if scores["cpp"] >= 2 and scores["cpp"] >= scores["c"] and re.search(
        r"\bstd::|\busing\s+namespace\s+std\b|\btemplate\s*<|\bclass\s+\w+\s*[;{]|\bnamespace\s+\w+", head
    ):
        scores["cpp"] += 2
    elif scores["c"] >= 2:
        scores["c"] += 1
    best_lang = max(scores, key=lambda key: scores[key])
    best = scores[best_lang]
    if best < 3:
        return None
    return best_lang


def _mask_script_source(text: str, language: str, deadline: float) -> Dict[str, Any]:
    n = len(text)
    parts: List[str] = []
    literals: List[Dict[str, Any]] = []
    errors: List[str] = []
    timed_out = False
    literal_scan_truncated = False
    pos = 0
    index = 0

    def flush_code(end: int) -> None:
        nonlocal pos
        if end > pos:
            parts.append(text[pos:end])
        pos = end

    def add_literal(value: str, token_start: int, content_start: int, *, raw: bool = False) -> None:
        nonlocal literal_scan_truncated
        if len(literals) < MAX_LITERALS_SCANNED:
            literals.append({
                "value": value,
                "offset": token_start,
                "content_offset": content_start,
                "raw": raw,
            })
        else:
            literal_scan_truncated = True

    def finish_blank(end: int) -> None:
        nonlocal pos, index
        flush_code(pos)
        parts.append(_blank(text[pos:end]))
        pos = end
        index = end

    while index < n:
        if (index & 0x1FFF) == 0 and time.monotonic() > deadline:
            timed_out = True
            break
        char = text[index]
        nxt = text[index + 1] if index + 1 < n else ""

        if language == "python":
            if char == "#":
                flush_code(index)
                newline = text.find("\n", index)
                end = n if newline < 0 else newline
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            if text.startswith('\"\"\"', index) or text.startswith("'''", index):
                quote = text[index:index + 3]
                flush_code(index)
                close = text.find(quote, index + 3)
                if close < 0:
                    errors.append("unterminated triple-quoted string literal")
                    parts.append(_blank(text[index:]))
                    pos = n
                    index = n
                    break
                end = close + 3
                add_literal(text[index + 3:close], index, index + 3, raw=True)
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            if char in ("'", '"'):
                quote = char
                flush_code(index)
                cursor = index + 1
                closed = False
                while cursor < n:
                    current = text[cursor]
                    if current == "\\":
                        cursor += 2 if cursor + 1 < n else 1
                        continue
                    if current == quote:
                        closed = True
                        break
                    if current in "\r\n":
                        break
                    cursor += 1
                if not closed:
                    errors.append("unterminated string literal")
                    end = cursor if cursor > index + 1 else index + 1
                else:
                    end = cursor + 1
                    add_literal(text[index + 1:cursor], index, index + 1, raw=False)
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            index += 1
            continue

        if language in ("javascript", "typescript"):
            if char == "/" and nxt == "/":
                flush_code(index)
                newline = text.find("\n", index)
                end = n if newline < 0 else newline
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            if char == "/" and nxt == "*":
                flush_code(index)
                close = text.find("*/", index + 2)
                if close < 0:
                    errors.append("unterminated block comment")
                    parts.append(_blank(text[index:]))
                    pos = n
                    index = n
                    break
                end = close + 2
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            if char in ("'", '"', "`"):
                quote = char
                flush_code(index)
                cursor = index + 1
                closed = False
                while cursor < n:
                    current = text[cursor]
                    if current == "\\":
                        cursor += 2 if cursor + 1 < n else 1
                        continue
                    if current == quote:
                        closed = True
                        break
                    if quote != "`" and current in "\r\n":
                        break
                    cursor += 1
                if not closed:
                    errors.append("unterminated template literal" if quote == "`" else "unterminated string literal")
                    parts.append(_blank(text[index:]))
                    pos = n
                    index = n
                    break
                end = cursor + 1
                add_literal(text[index + 1:cursor], index, index + 1, raw=(quote == "`"))
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            index += 1
            continue

        if language == "shell":
            if char == "#" and (index == 0 or text[index - 1] in " \t\r\n;|&("):
                flush_code(index)
                newline = text.find("\n", index)
                end = n if newline < 0 else newline
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            if char == "'":
                flush_code(index)
                close = text.find("'", index + 1)
                if close < 0:
                    errors.append("unterminated single-quoted string literal")
                    parts.append(_blank(text[index:]))
                    pos = n
                    index = n
                    break
                end = close + 1
                add_literal(text[index + 1:close], index, index + 1, raw=True)
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            if char == '"':
                flush_code(index)
                cursor = index + 1
                closed = False
                while cursor < n:
                    current = text[cursor]
                    if current == "\\":
                        cursor += 2 if cursor + 1 < n else 1
                        continue
                    if current == '"':
                        closed = True
                        break
                    cursor += 1
                if not closed:
                    errors.append("unterminated double-quoted string literal")
                    parts.append(_blank(text[index:]))
                    pos = n
                    index = n
                    break
                end = cursor + 1
                add_literal(text[index + 1:cursor], index, index + 1, raw=False)
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            if char == "\\" and index + 1 < n:
                flush_code(index)
                parts.append(_blank(text[index:index + 2]))
                pos = index + 2
                index += 2
                continue
            index += 1
            continue

        if language == "powershell":
            if char == "<" and nxt == "#":
                flush_code(index)
                close = text.find("#>", index + 2)
                if close < 0:
                    errors.append("unterminated block comment")
                    parts.append(_blank(text[index:]))
                    pos = n
                    index = n
                    break
                end = close + 2
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            if char == "#":
                flush_code(index)
                newline = text.find("\n", index)
                end = n if newline < 0 else newline
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            if char == "@" and nxt in ("'", '"'):
                quote = nxt
                if text.startswith("\r\n", index + 2) or (index + 2 < n and text[index + 2] == "\n"):
                    flush_code(index)
                    content_start = index + 4 if text.startswith("\r\n", index + 2) else index + 3
                    terminator = "\n" + quote + "@"
                    close = text.find(terminator, content_start)
                    if close < 0:
                        errors.append("unterminated here-string literal")
                        parts.append(_blank(text[index:]))
                        pos = n
                        index = n
                        break
                    end = close + len(terminator)
                    add_literal(text[content_start:close], index, content_start, raw=True)
                    parts.append(_blank(text[index:end]))
                    pos = end
                    index = end
                    continue
            if char in ("'", '"'):
                quote = char
                flush_code(index)
                cursor = index + 1
                closed = False
                while cursor < n:
                    current = text[cursor]
                    if quote == "'" and current == "'" and cursor + 1 < n and text[cursor + 1] == "'":
                        cursor += 2
                        continue
                    if quote == '"' and current == "`" and cursor + 1 < n:
                        cursor += 2
                        continue
                    if current == quote:
                        closed = True
                        break
                    cursor += 1
                if not closed:
                    errors.append("unterminated string literal")
                    parts.append(_blank(text[index:]))
                    pos = n
                    index = n
                    break
                end = cursor + 1
                add_literal(text[index + 1:cursor], index, index + 1, raw=(quote == "'"))
                parts.append(_blank(text[index:end]))
                pos = end
                index = end
                continue
            if char == "`" and index + 1 < n:
                flush_code(index)
                parts.append(_blank(text[index:index + 2]))
                pos = index + 2
                index += 2
                continue
            index += 1
            continue

        index += 1

    if timed_out:
        parts.append(_blank(text[pos:]))
    elif pos < n:
        parts.append(text[pos:])
    masked = "".join(parts)
    if len(masked) != n:
        masked = masked[:n].ljust(n, " ")
        if "lexical masking offset mismatch" not in errors:
            errors.append("lexical masking offset mismatch")
    return {
        "masked": masked,
        "literals": literals,
        "errors": errors,
        "timed_out": timed_out,
        "literal_scan_truncated": literal_scan_truncated,
    }


def _scan_markup_source(text: str, deadline: float) -> Dict[str, Any]:
    n = len(text)
    masked_parts: List[str] = []
    literals: List[Dict[str, Any]] = []
    errors: List[str] = []
    pos = 0
    index = 0
    timed_out = False
    while index < n:
        if (index & 0x3FFF) == 0 and time.monotonic() > deadline:
            timed_out = True
            break
        start = text.find("<!--", index)
        if start < 0:
            break
        masked_parts.append(text[pos:start])
        close = text.find("-->", start + 4)
        if close < 0:
            errors.append("unterminated HTML comment")
            masked_parts.append(_blank(text[start:]))
            pos = n
            index = n
            break
        end = close + 3
        masked_parts.append(_blank(text[start:end]))
        pos = end
        index = end
    if timed_out:
        masked_parts.append(_blank(text[pos:]))
    elif pos < n:
        masked_parts.append(text[pos:])
    masked = "".join(masked_parts).ljust(n, " ")
    for match in re.finditer(r'"([^"\n]{1,2000})"|\'([^\'\n]{1,2000})\'', masked):
        if time.monotonic() > deadline:
            timed_out = True
            break
        value = match.group(1) if match.group(1) is not None else match.group(2)
        content_start = match.start() + 1
        if len(literals) < MAX_LITERALS_SCANNED:
            literals.append({
                "value": value,
                "offset": match.start(),
                "content_offset": content_start,
                "raw": False,
            })
        else:
            break
    return {
        "masked": masked,
        "literals": literals,
        "errors": errors,
        "timed_out": timed_out,
        "literal_scan_truncated": len(literals) >= MAX_LITERALS_SCANNED,
    }


_SCRIPT_RISK_RULES: Dict[str, List[tuple[str, str, str, str, re.Pattern[str]]]] = {
    "python": [
        ("command_exec", "execution", "high", "Process or command execution API",
         re.compile(r"\b(?:os\.system|os\.popen|os\.spawn\w*|os\.exec\w*|subprocess\.(?:Popen|run|call|check_call|check_output)|pty\.spawn|commands\.getoutput)\s*\(")),
        ("dynamic_code_exec", "execution", "high", "Dynamic code compilation or execution",
         re.compile(r"\b(?:eval|exec|compile|__import__)\s*\(")),
        ("network_api", "network", "medium", "Network socket, connection or HTTP client API",
         re.compile(r"\b(?:socket\.(?:socket|create_connection)|requests\.(?:get|post|put|patch|delete|request)|urllib\.request\.urlopen|http\.client\.\w+|httpx\.(?:get|post|request))\s*\(")),
        ("dynamic_loading", "loading", "medium", "Native library or dynamic import API",
         re.compile(r"\b(?:ctypes\.(?:CDLL|WinDLL|cdll\.LoadLibrary|windll\.LoadLibrary)|importlib\.import_module)\s*\(")),
        ("obfuscation", "obfuscation", "medium", "Decoding or unsafe deserialization API",
         re.compile(r"\b(?:base64\.(?:b64decode|decodebytes)|codecs\.decode|zlib\.decompress|pickle\.loads|marshal\.loads)\s*\(")),
        ("persistence_api", "persistence", "medium", "Autostart or scheduled-task command",
         re.compile(r"\b(?:crontab|systemctl\s+enable|schtasks)\b")),
        ("process_discovery", "discovery", "low", "Process listing or system discovery API",
         re.compile(r"\bpsutil\.(?:process_iter|pids|Process)\s*\(")),
        ("input_capture", "collection", "medium", "Keyboard, mouse or clipboard capture API",
         re.compile(r"\b(?:pynput|keyboard\.(?:Listener|on_press)|pyautogui|win32clipboard|pyperclip)\b")),
        ("screenshot_capture", "collection", "medium", "Screen capture API",
         re.compile(r"\b(?:ImageGrab|mss\.mss|pyautogui\.screenshot)\b")),
        ("registry_persistence", "persistence", "medium", "Windows registry write API",
         re.compile(r"\b(?:winreg\.(?:SetValueEx|CreateKeyEx|CreateKey|OpenKey)|_winreg\.(?:SetValueEx|CreateKey))\s*\(")),
        ("credential_access", "credential_access", "high", "Credential or secret-store access library",
         re.compile(r"\b(?:impacket|pypykatz|mimikatz|lsassy|keyring\.get_password)\b")),
        ("destructive_file_operation", "impact", "low", "Recursive delete or file removal API",
         re.compile(r"\b(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir)\s*\(")),
    ],
    "javascript": [
        ("command_exec", "execution", "high", "Child-process execution API",
         re.compile(r"\b(?:child_process\.)?(?:exec|execSync|spawn|spawnSync|execFile|fork)\s*\(")),
        ("dynamic_code_exec", "execution", "high", "Dynamic code execution",
         re.compile(r"\b(?:eval|new\s+Function)\s*\(")),
        ("network_api", "network", "medium", "Browser or Node network API",
         re.compile(r"\b(?:fetch|XMLHttpRequest|WebSocket)\s*\(|\baxios\.(?:get|post|put|delete|request)\s*\(|\bhttps?\.(?:get|request)\s*\(")),
        ("memory_protection_change", "execution", "medium", "Dynamic buffer or process API",
         re.compile(r"\b(?:Buffer\.from|process\.binding)\s*\(")),
        ("crypto_api", "obfuscation", "medium", "Decoding or crypto API",
         re.compile(r"\b(?:atob|btoa|crypto\.subtle)\s*\(")),
        ("html_injection", "execution", "medium", "Dynamic DOM or HTML write API",
         re.compile(r"(?:\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\()")),
        ("cookie_or_storage_access", "credential_access", "medium", "Browser cookie or storage API",
         re.compile(r"\b(?:document\.cookie|localStorage\.(?:getItem|setItem|removeItem)|sessionStorage\.(?:getItem|setItem))\b")),
        ("activex_or_wscript", "execution", "high", "Windows ActiveX or script object execution",
         re.compile(r"\b(?:ActiveXObject|WScript\.Shell)\b")),
    ],
    "typescript": [
        ("command_exec", "execution", "high", "Child-process execution API",
         re.compile(r"\b(?:child_process\.)?(?:exec|execSync|spawn|spawnSync|execFile|fork)\s*\(")),
        ("dynamic_code_exec", "execution", "high", "Dynamic code execution",
         re.compile(r"\b(?:eval|new\s+Function)\s*\(")),
        ("network_api", "network", "medium", "Browser or Node network API",
         re.compile(r"\b(?:fetch|XMLHttpRequest|WebSocket)\s*\(|\baxios\.(?:get|post|put|delete|request)\s*\(|\bhttps?\.(?:get|request)\s*\(")),
        ("crypto_api", "obfuscation", "medium", "Decoding or crypto API",
         re.compile(r"\b(?:atob|btoa|crypto\.subtle)\s*\(")),
        ("html_injection", "execution", "medium", "Dynamic DOM or HTML write API",
         re.compile(r"(?:\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\()")),
        ("cookie_or_storage_access", "credential_access", "medium", "Browser cookie or storage API",
         re.compile(r"\b(?:document\.cookie|localStorage\.(?:getItem|setItem|removeItem)|sessionStorage\.(?:getItem|setItem))\b")),
        ("activex_or_wscript", "execution", "high", "Windows ActiveX or script object execution",
         re.compile(r"\b(?:ActiveXObject|WScript\.Shell)\b")),
    ],
    "shell": [
        ("command_exec", "execution", "high", "Download-pipe-execute or shell execution pattern",
         re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh)\b|\b(?:chmod\s+\+x|nc\s+-e|bash\s+-i|sh\s+-i)\b|\beval\b")),
        ("download", "network", "medium", "Download utility invocation",
         re.compile(r"(?i)\b(?:curl|wget)\s+")),
        ("network_api", "network", "medium", "Raw network or remote shell utility",
         re.compile(r"(?i)\b(?:nc|ncat|netcat|socat|ssh|scp)\s+")),
        ("persistence_api", "persistence", "medium", "Cron, init or shell-profile persistence",
         re.compile(r"(?i)\b(?:crontab|systemctl\s+enable|update-rc\.d)\b|/etc/rc\.local|(?:>>?|tee)\s+[^\n]*\.(?:bashrc|profile)\b")),
        ("obfuscation", "obfuscation", "medium", "Base64 or hex decoding command",
         re.compile(r"(?i)\b(?:base64\s+(?:-d|--decode)|xxd\s+-r)\b")),
        ("destructive_command", "impact", "medium", "Destructive file-system command",
         re.compile(r"(?i)\b(?:rm\s+-[a-z]*r[a-z]*f|dd\s+if=|mkfs(?:\.[a-z0-9]+)?|shred\s+)\b")),
        ("defense_evasion", "defense_evasion", "medium", "Shell history or logging suppression",
         re.compile(r"(?i)\b(?:history\s+-c|unset\s+HISTFILE|export\s+HISTFILE=/dev/null)\b")),
        ("privilege_change", "defense_evasion", "medium", "Privilege escalation or capability change command",
         re.compile(r"(?i)\b(?:sudo\s+|su\s+-|setcap\b|chmod\s+[0-7]*s[0-7]*\b)")),
    ],
    "powershell": [
        ("command_exec", "execution", "high", "PowerShell invocation or expression execution",
         re.compile(r"(?i)\b(?:Invoke-Expression|iex|Start-Process|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|DownloadString|DownloadFile|FromBase64String)\b")),
        ("encoded_command", "execution", "high", "PowerShell encoded command option",
         re.compile(r"(?i)\s-(?:enc|encodedcommand)\b")),
        ("network_api", "network", "medium", "PowerShell network client",
         re.compile(r"(?i)\b(?:Net\.WebClient|System\.Net\.Http|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile)\b")),
        ("persistence_api", "persistence", "medium", "Run key, service or scheduled task persistence",
         re.compile(r"(?i)\b(?:New-ItemProperty|Set-ItemProperty)\b[^\n]*(?:Run|RunOnce)|\b(?:Register-ScheduledTask|schtasks|New-Service)\b")),
        ("dynamic_loading", "loading", "medium", "Dynamic .NET loading",
         re.compile(r"(?i)\b(?:Add-Type|Assembly\.Load|Assembly\.LoadFrom)\b")),
        ("obfuscation", "obfuscation", "medium", "Base64 decoding",
         re.compile(r"(?i)\bFromBase64String\b|\bConvert\]::FromBase64String")),
        ("defense_evasion", "defense_evasion", "high", "Defender, execution-policy or log tampering command",
         re.compile(r"(?i)\b(?:Set-MpPreference|Add-MpPreference)\b[^\n]{0,160}(?:Disable|Exclusion)|\bSet-ExecutionPolicy\b[^\n]{0,80}\b(?:Bypass|Unrestricted)\b|\s-WindowStyle\s+Hidden\b|\b(?:wevtutil\s+cl|Clear-EventLog|Remove-EventLog)\b")),
        ("credential_access", "credential_access", "medium", "Credential or secret extraction command",
         re.compile(r"(?i)\b(?:Get-Credential|ConvertTo-SecureString\s+-AsPlainText|mimikatz|Invoke-Mimikatz|reg\s+save\b[^\n]{0,80}\b(?:SAM|SYSTEM))\b")),
    ],
}

_HTML_RISK_RULES: List[tuple[str, str, str, str, re.Pattern[str]]] = [
    ("dynamic_code_exec", "execution", "high", "Inline dynamic code execution pattern",
     re.compile(r"(?i)\b(?:eval|atob|fromCharCode)\s*\(")),
    ("html_event_handler", "execution", "medium", "Inline HTML event handler attribute",
     re.compile(r"(?i)\bon(?:click|error|load|mouseover|focus|submit|change|input|animationstart)\s*=")),
    ("html_javascript_url", "execution", "high", "javascript: URL in markup",
     re.compile(r"(?i)javascript\s*:")),
    ("network_api", "network", "medium", "Browser network or storage API in markup",
     re.compile(r"(?i)\b(?:fetch|XMLHttpRequest|WebSocket|document\.cookie|window\.location)\s*\(?|\.innerHTML\s*=")),
    ("html_embedded_frame", "network", "medium", "Embedded frame or external object",
     re.compile(r"(?i)<(?:iframe|object|embed|applet)\b")),
    ("html_meta_refresh", "network", "low", "Meta refresh redirect in markup",
     re.compile(r"(?i)<meta[^>]+http-equiv\s*=\s*[\"']?refresh\b")),
    ("html_obfuscated_code", "obfuscation", "medium", "Script decoding or deobfuscation helper in markup",
     re.compile(r"(?i)\b(?:String\.fromCharCode|unescape|decodeURIComponent)\s*\(")),
]


def _script_structure(
    text: str,
    masked: str,
    language: str,
    starts: List[int],
    deadline: float,
) -> tuple[Dict[str, Any], bool]:
    functions: List[Dict[str, Any]] = []
    classes: List[Dict[str, Any]] = []
    includes: List[str] = []
    references: List[Dict[str, Any]] = []
    seen_names: set[str] = set()
    truncated = False
    timed_out = False
    if language == "python":
        patterns = [
            ("class", re.compile(r"(?m)^\s*class\s+([A-Za-z_]\w*)")),
            ("def", re.compile(r"(?m)^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")),
        ]
        for kind, pattern in patterns:
            for match in pattern.finditer(masked):
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                name = match.group(1)
                if name in seen_names:
                    continue
                seen_names.add(name)
                line_no, column = _position(starts, match.start())
                entry = {"name": name, "line": line_no, "column": column, "offset": int(match.start())}
                target = classes if kind == "class" else functions
                target.append(entry)
                if len(target) >= MAX_STRUCTURE_ITEMS:
                    truncated = True
                    break
            if timed_out or truncated:
                break
        for match in re.finditer(r"(?m)^\s*(?:from\s+([\w.]+)\s+import\b|import\s+([\w., ]+))", masked):
            if time.monotonic() > deadline:
                timed_out = True
                break
            if len(includes) >= MAX_STRUCTURE_ITEMS:
                truncated = True
                break
            raw_import = match.group(1) or match.group(2) or ""
            line_no, column = _position(starts, match.start())
            for name in [part.strip().split(" as ")[0].strip() for part in raw_import.split(",")]:
                if not name or name in includes:
                    continue
                includes.append(name)
                references.append({
                    "name": name, "line": line_no, "column": column,
                    "offset": int(match.start()),
                })
                if len(includes) >= MAX_STRUCTURE_ITEMS:
                    truncated = True
                    break
    elif language in ("javascript", "typescript"):
        for pattern in [
            re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)"),
        ]:
            for match in pattern.finditer(masked):
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                name = match.group(1)
                if name in seen_names:
                    continue
                seen_names.add(name)
                line_no, column = _position(starts, match.start())
                classes.append({"name": name, "line": line_no, "column": column, "offset": int(match.start())})
                if len(classes) >= MAX_STRUCTURE_ITEMS:
                    truncated = True
                    break
            if timed_out or truncated:
                break
        for match in re.finditer(r"(?m)\bfunction\s+([A-Za-z_$][\w$]*)\s*\(|^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>", masked):
            if time.monotonic() > deadline:
                timed_out = True
                break
            name = match.group(1) or match.group(2)
            if not name or name in seen_names:
                continue
            seen_names.add(name)
            line_no, column = _position(starts, match.start())
            functions.append({"name": name, "line": line_no, "column": column, "offset": int(match.start())})
            if len(functions) >= MAX_STRUCTURE_ITEMS:
                truncated = True
                break
        for match in re.finditer(r"(?:\bfrom\s+|\brequire(?:\.resolve)?\s*\()\s*['\"]([^'\"\n]{1,200})['\"]", text):
            if time.monotonic() > deadline:
                timed_out = True
                break
            if len(includes) >= MAX_STRUCTURE_ITEMS:
                truncated = True
                break
            name = match.group(1)
            if name in includes:
                continue
            includes.append(name)
            line_no, column = _position(starts, match.start())
            references.append({"name": name, "line": line_no, "column": column, "offset": int(match.start())})
    elif language == "shell":
        for match in re.finditer(r"(?m)^\s*(?:function\s+)?([A-Za-z_]\w*)\s*\(\s*\)\s*\{?", masked):
            if time.monotonic() > deadline:
                timed_out = True
                break
            name = match.group(1)
            if name in _C_KEYWORDS or name in seen_names:
                continue
            seen_names.add(name)
            line_no, column = _position(starts, match.start())
            functions.append({"name": name, "line": line_no, "column": column, "offset": int(match.start())})
            if len(functions) >= MAX_STRUCTURE_ITEMS:
                truncated = True
                break
    elif language == "powershell":
        for match in re.finditer(r"(?im)^\s*function\s+([\w-]+)|^\s*class\s+([\w-]+)", masked):
            if time.monotonic() > deadline:
                timed_out = True
                break
            name = match.group(1) or match.group(2)
            if not name or name in seen_names:
                continue
            seen_names.add(name)
            line_no, column = _position(starts, match.start())
            target = classes if match.group(2) else functions
            target.append({"name": name, "line": line_no, "column": column, "offset": int(match.start())})
            if len(target) >= MAX_STRUCTURE_ITEMS:
                truncated = True
                break
        for match in re.finditer(r"(?im)^\s*Import-Module\s+['\"]?([\w.\-]+)", masked):
            if len(includes) >= MAX_STRUCTURE_ITEMS:
                truncated = True
                break
            name = match.group(1)
            if name in includes:
                continue
            includes.append(name)
            line_no, column = _position(starts, match.start())
            references.append({"name": name, "line": line_no, "column": column, "offset": int(match.start())})
    structure: Dict[str, Any] = {
        "format": SOURCE_LANGUAGE_BY_TYPE.get(f"source_{language}", language),
        "language": language,
        "includes": includes[:MAX_STRUCTURE_ITEMS],
        "include_references": references[:MAX_STRUCTURE_ITEMS],
        "imports": references[:MAX_STRUCTURE_ITEMS],
        "functions": functions[:MAX_STRUCTURE_ITEMS],
        "classes": classes[:MAX_STRUCTURE_ITEMS],
    }
    return structure, truncated or timed_out


def _triage_language_source(raw: bytes, filename: str, file_type: str) -> Dict[str, Any]:
    language = SOURCE_LANGUAGE_BY_TYPE.get(file_type, "python")
    started = time.monotonic()
    deadline = started + max(0.0, float(SOURCE_MAX_SECONDS))
    truncated_bytes = len(raw) > SOURCE_MAX_BYTES
    sample = raw[:SOURCE_MAX_BYTES]
    text = sample.decode("utf-8", errors="replace")
    all_lines = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
    truncated_lines = all_lines > SOURCE_MAX_LINES
    if truncated_lines:
        text = "\n".join(text.splitlines()[:SOURCE_MAX_LINES])
    lines = text.splitlines()
    starts = _line_starts(text)
    malformed: List[str] = []
    if language == "html":
        scan = _scan_markup_source(text, deadline)
    else:
        scan = _mask_script_source(text, language, deadline)
    masked = scan["masked"]
    literals = scan["literals"]
    timed_out = bool(scan["timed_out"])
    findings_truncated = False
    for error in scan["errors"]:
        if error not in malformed:
            malformed.append(error)
    if "\x00" in text:
        malformed.append("null bytes present in decoded source")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        malformed.append("UTF-16 byte order mark detected; only UTF-8/ASCII sources are in declared checks")
    replacement = text.count("\ufffd")
    if replacement:
        malformed.append(f"{replacement} invalid UTF-8 byte(s) replaced during decode")
    if not text.strip():
        malformed.append("source has no non-whitespace content")
    if language != "html":
        open_braces, close_braces = masked.count("{"), masked.count("}")
        if open_braces != close_braces:
            malformed.append(f"unbalanced braces: {open_braces} open / {close_braces} close")
        open_parens, close_parens = masked.count("("), masked.count(")")
        if open_parens != close_parens:
            malformed.append(f"unbalanced parentheses: {open_parens} open / {close_parens} close")
        if language == "python":
            open_brackets, close_brackets = masked.count("["), masked.count("]")
            if open_brackets != close_brackets:
                malformed.append(f"unbalanced brackets: {open_brackets} open / {close_brackets} close")

    findings: List[Dict[str, Any]] = []
    seen_rules: set[tuple[str, int]] = set()
    rules = _HTML_RISK_RULES if language == "html" else _SCRIPT_RISK_RULES.get(language, [])
    for rule, category, severity, description, pattern in rules:
        if timed_out or len(findings) >= MAX_FINDINGS:
            break
        for match in pattern.finditer(masked):
            if time.monotonic() > deadline:
                timed_out = True
                break
            line_no, column = _position(starts, match.start())
            key = (rule, line_no)
            if key in seen_rules:
                continue
            seen_rules.add(key)
            source_line = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""
            findings.append(_finding(
                rule, category, severity, description,
                line=line_no, column=column, offset=int(match.start()), end_offset=int(match.end()),
                evidence=source_line or match.group(0),
                source="code" if language != "html" else "markup",
                method="lexical_regex",
                provenance={
                    "kind": "observed", "method": "lexical_regex", "rule": rule,
                    "line": line_no, "column": column, "offset": int(match.start()),
                },
            ))
            if len(findings) >= MAX_FINDINGS:
                findings_truncated = True
                break
        if timed_out or findings_truncated:
            break

    network_literals: Dict[str, List[str]] = {"urls": [], "domains": [], "ips": []}
    network_references: List[Dict[str, Any]] = []
    seen_network: Dict[str, set[str]] = {"urls": set(), "domains": set(), "ips": set()}
    network_truncated = False
    literal_count = 0
    for literal in literals:
        if literal_count >= MAX_LITERALS or timed_out:
            break
        literal_count += 1
        value = literal["value"]
        base = int(literal["content_offset"])
        suspicious = _SUSPICIOUS_LITERAL.search(value)
        if suspicious and len(findings) < MAX_FINDINGS:
            global_offset = base + int(suspicious.start())
            line_no, column = _position(starts, global_offset)
            key = ("suspicious_literal", line_no)
            if key not in seen_rules:
                seen_rules.add(key)
                source_line = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""
                findings.append(_finding(
                    "suspicious_literal", "indicator", "high",
                    f"Suspicious token in string literal: {suspicious.group(0)[:60]}",
                    line=line_no, column=column, offset=global_offset,
                    end_offset=base + int(suspicious.end()),
                    evidence=source_line or value,
                    source="string_literal", method="literal_token_regex",
                    provenance={
                        "kind": "observed", "method": "literal_token_regex",
                        "rule": "suspicious_literal", "line": line_no,
                        "column": column, "offset": global_offset,
                    },
                ))
        for url_match in _URL.finditer(value):
            url = url_match.group(0)[:512]
            if url not in seen_network["urls"] and len(network_literals["urls"]) < 50:
                seen_network["urls"].add(url)
                network_literals["urls"].append(url)
                global_offset = base + int(url_match.start())
                line_no, column = _position(starts, global_offset)
                if len(network_references) < MAX_NETWORK_REFERENCES:
                    network_references.append({
                        "type": "url", "value": url, "line": line_no, "column": column,
                        "offset": global_offset, "end_offset": base + int(url_match.end()),
                        "provenance": "string_literal",
                    })
                else:
                    network_truncated = True
        for domain_match in _DOMAIN.finditer(value):
            domain = domain_match.group(0)
            if is_likely_file_domain(domain):
                continue
            if domain not in seen_network["domains"] and len(network_literals["domains"]) < 50:
                seen_network["domains"].add(domain)
                network_literals["domains"].append(domain[:255])
                global_offset = base + int(domain_match.start())
                line_no, column = _position(starts, global_offset)
                if len(network_references) < MAX_NETWORK_REFERENCES:
                    network_references.append({
                        "type": "domain", "value": domain[:255], "line": line_no, "column": column,
                        "offset": global_offset, "end_offset": base + int(domain_match.end()),
                        "provenance": "string_literal",
                    })
                else:
                    network_truncated = True
        for ip_match in _IP.finditer(value):
            ip = ip_match.group(0)
            if not _is_plausible_ip_literal(ip):
                continue
            if ip not in seen_network["ips"] and len(network_literals["ips"]) < 50:
                seen_network["ips"].add(ip)
                network_literals["ips"].append(ip)
                global_offset = base + int(ip_match.start())
                line_no, column = _position(starts, global_offset)
                if len(network_references) < MAX_NETWORK_REFERENCES:
                    network_references.append({
                        "type": "ip", "value": ip, "line": line_no, "column": column,
                        "offset": global_offset, "end_offset": base + int(ip_match.end()),
                        "provenance": "string_literal",
                    })
                else:
                    network_truncated = True

    if language == "html":
        structure: Dict[str, Any] = {
            "format": file_type,
            "language": "html",
            "includes": [],
            "include_references": [],
            "functions": [],
            "classes": [],
            "scripts": [],
            "event_handlers": [],
            "links": [],
        }
        for match in re.finditer(r"(?i)<script\b([^>]*)>", masked):
            if len(structure["scripts"]) >= MAX_STRUCTURE_ITEMS:
                break
            attrs = match.group(1)
            src_match = re.search(r"(?i)src\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", attrs)
            src = (src_match.group(1) or src_match.group(2) or src_match.group(3)) if src_match else ""
            line_no, column = _position(starts, match.start())
            structure["scripts"].append({
                "src": src[:512], "inline": not bool(src), "line": line_no,
                "column": column, "offset": int(match.start()),
            })
        for match in re.finditer(r"(?i)\b(on[a-z]{3,20})\s*=", masked):
            if len(structure["event_handlers"]) >= MAX_STRUCTURE_ITEMS:
                break
            line_no, column = _position(starts, match.start())
            structure["event_handlers"].append({
                "name": match.group(1).lower(), "line": line_no, "column": column,
                "offset": int(match.start()),
            })
        for match in re.finditer(r"(?i)href\s*=\s*['\"]([^'\"]{1,512})['\"]", masked):
            if len(structure["links"]) >= MAX_STRUCTURE_ITEMS:
                break
            line_no, column = _position(starts, match.start(1))
            structure["links"].append({
                "href": match.group(1), "line": line_no, "column": column,
                "offset": int(match.start(1)),
            })
        structure["line_count"] = all_lines
        structure["truncated"] = truncated_bytes or truncated_lines
        structure["malformed"] = malformed[:8]
        structure_truncated = False
    else:
        structure, structure_truncated = _script_structure(text, masked, language, starts, deadline)
        structure["line_count"] = all_lines
        structure["truncated"] = truncated_bytes or truncated_lines
        structure["malformed"] = malformed[:8]

    reasons: List[str] = []
    if truncated_bytes:
        reasons.append(f"source truncated at {SOURCE_MAX_BYTES} bytes")
    if truncated_lines:
        reasons.append(f"source truncated at {SOURCE_MAX_LINES} lines")
    if timed_out:
        reasons.append(f"source scan exceeded {SOURCE_MAX_SECONDS} s time budget")
    if findings_truncated:
        reasons.append(f"finding output capped at {MAX_FINDINGS}")
    if scan.get("literal_scan_truncated") or len(literals) > MAX_LITERALS:
        reasons.append(f"string literal scan capped at {MAX_LITERALS_SCANNED} literals / {MAX_LITERALS} suspicious checks")
    if network_truncated:
        reasons.append("network literal output capped")
    if structure_truncated:
        reasons.append(f"structure output capped at {MAX_STRUCTURE_ITEMS} items")
    for reason in malformed:
        if reason not in reasons:
            reasons.append(reason)
    status = "partial" if reasons else "complete"
    indicator_count = len(findings) + sum(len(v) for v in network_literals.values())
    if indicator_count:
        verdict = "indicators_observed"
        verdict_reason = f"{indicator_count} indicator(s) found in declared {language} checks"
    elif status == "complete":
        verdict = "no_indicators_in_declared_checks"
        verdict_reason = (
            f"declared bounded {language} static checks found no suspicious API, literal "
            "or network indicator; this is not a benign verdict"
        )
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])
    if verdict == "indicators_observed":
        confidence, confidence_reason = (
            ("medium" if status == "complete" else "low"),
            "observed indicators are static facts; behaviour is not executed",
        )
    elif status == "complete":
        confidence, confidence_reason = (
            "medium",
            f"bounded {language} lexical checks completed; no dynamic behaviour observed",
        )
    else:
        confidence, confidence_reason = (
            "low", "analysis incomplete; result cannot cover the whole source",
        )
    if status == "partial" and verdict != "indicators_observed":
        next_step = "review the truncated/malformed source manually or re-upload a complete text source; do not treat as benign"
    elif verdict == "indicators_observed":
        next_step = "review findings with line references; use Aegis deep static or an isolated detonator to confirm behaviour"
    else:
        next_step = (
            "no indicators in the declared static checks only; do not treat as benign; "
            "dynamic confirmation requires Aegis deep static or an isolated detonator"
        )
    format_status = "limit" if truncated_bytes or truncated_lines or timed_out else "ran"
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran", "detail": "content markers, shebang/signature and extension fallback"},
        {"name": "language_detection", "status": "ran", "detail": f"declared language: {language}; parser kind: specific"},
        {"name": "language_structure_scan", "status": format_status,
         "detail": "bounded lexical structure scan over comments/strings-masked source"},
        {"name": "risky_api_scan", "status": format_status if not findings_truncated else "limit",
         "detail": "fixed language API/markup patterns over masked code"},
        {"name": "string_literal_scan", "status": format_status,
         "detail": "suspicious literal tokens and network references with offsets"},
        {"name": "compilation", "status": "skipped", "detail": "source is never compiled or executed"},
        {"name": "execution", "status": "skipped", "detail": "sample is never executed or rendered"},
    ]
    if language == "html":
        checks.append({"name": "rendering", "status": "skipped", "detail": "HTML is never rendered in a browser"})
    if malformed:
        checks.append({"name": "syntax_consistency", "status": "limit", "detail": "; ".join(malformed[:4])[:240]})
    if timed_out:
        checks.append({"name": "time_budget", "status": "limit", "detail": f"source scan stopped at {SOURCE_MAX_SECONDS} s budget"})
    unknowns = [
        "source is never compiled, rendered or executed",
        "comments/literals are bounded lexical approximations; no full language AST or type resolution",
        "obfuscation and dynamically generated code may hide API calls",
    ]
    if language in ("javascript", "typescript"):
        unknowns.append("regular-expression literals and JSX/TSX type semantics are not fully parsed")
    if language == "html":
        unknowns.append("inline script semantics and browser rendering are not executed")
    parser = _parser_info(
        language, specific=True, name=f"kraken-{language}-lexical",
        note=f"bounded {language} lexical scan; source is not compiled, rendered or executed",
    )
    limits = _limits()
    return _build_result(
        file_type=file_type, language=language, parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=findings, unknowns=unknowns, next_step=next_step,
        provenance_method=f"bounded_{language}_lexical_scan", reasons=reasons,
        network_literals=network_literals, network_references=network_references,
        structure=structure,
    )


def _triage_generic_source(
    raw: bytes,
    filename: str,
    file_type: str,
    indicators: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    language = SOURCE_LANGUAGE_BY_TYPE.get(file_type, "config")
    started = time.monotonic()
    deadline = started + max(0.0, float(SOURCE_MAX_SECONDS))
    truncated_bytes = len(raw) > SOURCE_MAX_BYTES
    sample = raw[:SOURCE_MAX_BYTES]
    text = sample.decode("utf-8", errors="replace")
    all_lines = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
    truncated_lines = all_lines > SOURCE_MAX_LINES
    if truncated_lines:
        text = "\n".join(text.splitlines()[:SOURCE_MAX_LINES])
    malformed: List[str] = []
    timed_out = time.monotonic() > deadline
    if "\x00" in text:
        malformed.append("null bytes present in decoded source")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        malformed.append("UTF-16 byte order mark detected; only UTF-8/ASCII sources are in declared checks")
    replacement = text.count("\ufffd")
    if replacement:
        malformed.append(f"{replacement} invalid UTF-8 byte(s) replaced during decode")
    if not text.strip():
        malformed.append("source has no non-whitespace content")
    ioc_source = indicators if isinstance(indicators, dict) else {}
    has_iocs = _has_iocs(ioc_source)
    indicator_count = sum(len(values) for values in ioc_source.values() if isinstance(values, list))
    network_literals = {
        "urls": list(ioc_source.get("urls") or [])[:50],
        "domains": list(ioc_source.get("domains") or [])[:50],
        "ips": list(ioc_source.get("ips") or [])[:50],
    }
    reasons: List[str] = []
    if truncated_bytes:
        reasons.append(f"source truncated at {SOURCE_MAX_BYTES} bytes")
    if truncated_lines:
        reasons.append(f"source truncated at {SOURCE_MAX_LINES} lines")
    if timed_out:
        reasons.append(f"source scan exceeded {SOURCE_MAX_SECONDS} s time budget")
    for reason in malformed:
        if reason not in reasons:
            reasons.append(reason)
    generic_reason = (
        f"generic parser for {language}: only bounded IOC extraction ran; "
        "language-specific checks did not run"
    )
    reasons.append(generic_reason)
    status = "partial"
    if has_iocs:
        verdict = "indicators_observed"
        verdict_reason = (
            f"{indicator_count} IOC(s) extracted by generic bounded IOC checks for {language}; "
            "language-specific checks did not run"
        )
        confidence, confidence_reason = "low", "generic parser only; no language-specific checks ran"
        next_step = "review extracted indicators; generic parser did not run language-specific structure/API checks; confirm with a dedicated parser or isolated detonator"
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])
        confidence, confidence_reason = "low", "analysis incomplete; generic parser only"
        next_step = "generic parser only: only bounded IOC extraction ran; do not treat as benign; use a dedicated parser or isolated detonator for language-level evidence"
    format_status = "limit" if truncated_bytes or truncated_lines else "ran"
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran", "detail": "content markers, magic and extension fallback"},
        {"name": "language_detection", "status": "ran", "detail": f"declared language: {language}; parser kind: generic (IOC-only)"},
        {"name": "strings_ioc_extract", "status": format_status, "detail": "bounded printable-string IOC extraction only"},
        {"name": "language_specific_scan", "status": "skipped", "detail": "no specific parser for this declared language in Kraken static"},
        {"name": "execution", "status": "skipped", "detail": "sample is never executed or rendered"},
    ]
    if malformed:
        checks.append({"name": "syntax_consistency", "status": "limit", "detail": "; ".join(malformed[:4])[:240]})
    if timed_out:
        checks.append({"name": "time_budget", "status": "limit", "detail": f"source scan stopped at {SOURCE_MAX_SECONDS} s budget"})
    structure = {
        "format": file_type, "language": language,
        "includes": [], "include_references": [], "functions": [], "classes": [],
        "line_count": all_lines, "truncated": truncated_bytes or truncated_lines,
        "malformed": malformed[:8],
    }
    unknowns = [
        f"parser for {language} is generic: only bounded IOC extraction ran",
        "no language-specific AST, structure or API checks ran",
        "source is never compiled, rendered or executed",
    ]
    parser = _parser_info(
        language, specific=False, name="kraken-generic-text-ioc",
        note=f"generic IOC-only parser for {language}; no language-specific checks",
    )
    limits = _limits()
    return _build_result(
        file_type=file_type, language=language, parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=[], unknowns=unknowns, next_step=next_step,
        provenance_method="bounded_generic_ioc_scan", reasons=reasons,
        network_literals=network_literals, network_references=[],
        structure=structure, iocs=ioc_source,
    )


def _read_cstring(raw: bytes, offset: Optional[int], max_len: int = 256) -> str:
    if offset is None or offset < 0 or offset >= len(raw):
        return ""
    end = raw.find(b"\x00", offset, min(len(raw), offset + max_len))
    if end < 0:
        end = min(len(raw), offset + max_len)
    return "".join(chr(byte) if 32 <= byte < 127 else "?" for byte in raw[offset:end])[:max_len]


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    value = 0.0
    for count in counts:
        if count:
            probability = count / length
            value -= probability * math.log2(probability)
    return round(value, 4)


def _binary_limits() -> Dict[str, Any]:
    limits = _limits()
    limits.update({
        "max_binary_seconds": BINARY_MAX_SECONDS,
        "max_pe_sections": BINARY_MAX_SECTIONS,
        "max_elf_segments": BINARY_MAX_SEGMENTS,
        "max_imports": BINARY_MAX_IMPORTS,
        "max_strings": BINARY_MAX_STRINGS,
        "ioc_scan_bytes": BINARY_STRINGS_SCAN_BYTES,
    })
    return limits


_PE_MACHINE_NAMES = {
    0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x01C0: "arm",
    0x01C4: "armnt", 0x0200: "ia64", 0x01C2: "thumb",
}
_PE_DIRECTORY_NAMES = [
    "export", "import", "resource", "exception", "security", "basereloc",
    "debug", "architecture", "globalptr", "tls", "load_config",
    "bound_import", "iat", "delay_import", "clr_runtime", "reserved",
]
# Low-specificity import rules need corroboration in PE files: a single generic
# token/timing/enumeration API is common in legitimate Windows utilities.
_PE_IMPORT_CORROBORATED_RULES = frozenset({
    "privilege_api", "debugger_or_vm_check", "process_enumeration",
})
_PE_IMPORT_RISK = {
    "virtualallocex": ("process_injection", "defense_evasion", "high", "Cross-process memory allocation API"),
    "writeprocessmemory": ("process_injection", "defense_evasion", "high", "Cross-process memory write API"),
    "readprocessmemory": ("process_injection", "defense_evasion", "medium", "Cross-process memory read API"),
    "createremotethread": ("process_injection", "defense_evasion", "high", "Remote thread creation API"),
    "createremotethreadex": ("process_injection", "defense_evasion", "high", "Remote thread creation API"),
    "ntcreatethreadex": ("process_injection", "defense_evasion", "high", "Native remote thread creation API"),
    "queueuserapc": ("process_injection", "defense_evasion", "high", "APC injection API"),
    "setthreadcontext": ("process_injection", "defense_evasion", "high", "Thread context manipulation API"),
    "ntunmapviewofsection": ("process_injection", "defense_evasion", "high", "Process hollowing helper API"),
    "createprocessa": ("command_exec", "execution", "high", "Process creation API"),
    "createprocessw": ("command_exec", "execution", "high", "Process creation API"),
    "createprocessasusera": ("command_exec", "execution", "high", "Process creation API"),
    "createprocessasuserw": ("command_exec", "execution", "high", "Process creation API"),
    "winexec": ("command_exec", "execution", "high", "Command execution API"),
    "shellexecutea": ("command_exec", "execution", "high", "Shell command execution API"),
    "shellexecutew": ("command_exec", "execution", "high", "Shell command execution API"),
    "system": ("command_exec", "execution", "high", "Command execution API"),
    "loadlibrarya": ("dynamic_loading", "loading", "medium", "Dynamic library load API"),
    "loadlibraryw": ("dynamic_loading", "loading", "medium", "Dynamic library load API"),
    "loadlibraryexa": ("dynamic_loading", "loading", "medium", "Dynamic library load API"),
    "loadlibraryexw": ("dynamic_loading", "loading", "medium", "Dynamic library load API"),
    "getprocaddress": ("dynamic_loading", "loading", "medium", "Dynamic symbol resolution API"),
    "ldrloaddll": ("dynamic_loading", "loading", "medium", "Native library load API"),
    "ldrgetprocedureaddress": ("dynamic_loading", "loading", "medium", "Native symbol resolution API"),
    "urldownloadtofilea": ("network_api", "network", "high", "URL download to file API"),
    "urldownloadtofilew": ("network_api", "network", "high", "URL download to file API"),
    "internetopena": ("network_api", "network", "medium", "WinINet session API"),
    "internetopenw": ("network_api", "network", "medium", "WinINet session API"),
    "internetopenurla": ("network_api", "network", "medium", "WinINet URL API"),
    "internetopenurlw": ("network_api", "network", "medium", "WinINet URL API"),
    "winhttpopen": ("network_api", "network", "medium", "WinHTTP session API"),
    "winhttpconnect": ("network_api", "network", "medium", "WinHTTP connection API"),
    "wsastartup": ("network_api", "network", "medium", "Winsock initialization API"),
    "socket": ("network_api", "network", "medium", "Socket API"),
    "connect": ("network_api", "network", "medium", "Socket connect API"),
    "send": ("network_api", "network", "medium", "Socket send API"),
    "recv": ("network_api", "network", "medium", "Socket receive API"),
    "regsetvalueexa": ("persistence_api", "persistence", "medium", "Registry write API"),
    "regsetvalueexw": ("persistence_api", "persistence", "medium", "Registry write API"),
    "regcreatekeyexa": ("persistence_api", "persistence", "medium", "Registry key creation API"),
    "regcreatekeyexw": ("persistence_api", "persistence", "medium", "Registry key creation API"),
    "createservicea": ("persistence_api", "persistence", "medium", "Service creation API"),
    "createservicew": ("persistence_api", "persistence", "medium", "Service creation API"),
    "virtualprotect": ("memory_protection_change", "defense_evasion", "medium", "Memory protection change API"),
    "virtualprotectex": ("memory_protection_change", "defense_evasion", "medium", "Memory protection change API"),
    "isdebuggerpresent": ("debugger_or_vm_check", "discovery", "low", "Debugger presence check API"),
    "checkremotedebuggerpresent": ("debugger_or_vm_check", "discovery", "low", "Debugger presence check API"),
    "ntqueryinformationprocess": ("debugger_or_vm_check", "discovery", "low", "Process information/debug query API"),
    "cryptencrypt": ("crypto_api", "obfuscation", "medium", "Cryptographic encryption API"),
    "cryptdecrypt": ("crypto_api", "obfuscation", "medium", "Cryptographic decryption API"),
    "bcryptencrypt": ("crypto_api", "obfuscation", "medium", "Cryptographic encryption API"),
    "cryptgenkey": ("crypto_api", "obfuscation", "medium", "Cryptographic key generation API"),
    "shellexecuteexa": ("command_exec", "execution", "high", "Shell command execution API"),
    "shellexecuteexw": ("command_exec", "execution", "high", "Shell command execution API"),
    "ntsuspendthread": ("process_injection", "defense_evasion", "medium", "Thread suspension API"),
    "ntresumethread": ("process_injection", "defense_evasion", "medium", "Thread resume API"),
    "adjusttokenprivileges": ("privilege_api", "defense_evasion", "medium", "Token privilege adjustment API"),
    "opentoken": ("privilege_api", "defense_evasion", "low", "Process token access API"),
    "opentokenex": ("privilege_api", "defense_evasion", "low", "Process token access API"),
    "setwindowshookexa": ("input_capture", "collection", "medium", "Global hook API"),
    "setwindowshookexw": ("input_capture", "collection", "medium", "Global hook API"),
    "getasynckeystate": ("input_capture", "collection", "low", "Keystroke state API"),
    "createtoolhelp32snapshot": ("process_enumeration", "discovery", "low", "Process enumeration API"),
    "cryptunprotectdata": ("credential_access", "credential_access", "high", "Protected data decryption API"),
    "internetreadfile": ("network_api", "network", "medium", "WinINet download read API"),
}


def _pe_rva_to_offset(
    rva: int,
    sections: List[Dict[str, Any]],
    *,
    size_of_headers: int = 0,
    raw_size: int = 0,
) -> Optional[int]:
    if rva <= 0:
        return None
    for section in sections:
        va = int(section.get("virtual_address") or 0)
        vsize = int(section.get("virtual_size") or 0)
        sraw = int(section.get("raw_size") or 0)
        raw_ptr = int(section.get("raw_offset") or 0)
        span = max(vsize, sraw)
        if va <= rva < va + span:
            delta = rva - va
            if delta < sraw:
                candidate = raw_ptr + delta
                return candidate if raw_size <= 0 or candidate < raw_size else None
            return None
    if size_of_headers and rva < size_of_headers and (raw_size <= 0 or rva < raw_size):
        return rva
    return None


def _triage_pe(raw: bytes, filename: str) -> Dict[str, Any]:
    started = time.monotonic()
    deadline = started + max(0.0, float(BINARY_MAX_SECONDS))
    malformed: List[str] = []
    limit_reasons: List[str] = []
    findings: List[Dict[str, Any]] = []
    deferred_import_findings: List[Dict[str, Any]] = []
    seen_imports: set[tuple[str, str]] = set()
    metadata: Dict[str, Any] = {"format": "PE"}
    sections: List[Dict[str, Any]] = []
    directories: List[Dict[str, Any]] = []
    imports: List[Dict[str, Any]] = []
    imports_skipped = "no import directory declared"
    imports_limited = False
    pe_format = "PE"
    try:
        if len(raw) < 64:
            malformed.append("truncated DOS header (less than 64 bytes)")
        else:
            e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
            metadata["pe_offset"] = e_lfanew
            if e_lfanew < 0x40 or e_lfanew + 24 > len(raw):
                malformed.append("invalid or truncated PE header offset (e_lfanew)")
            elif raw[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
                malformed.append("missing PE signature")
            else:
                machine, nsections, timestamp, ptr_symbols, num_symbols, opt_size, characteristics = struct.unpack_from(
                    "<HHIIIHH", raw, e_lfanew + 4
                )
                metadata.update({
                    "machine": _PE_MACHINE_NAMES.get(machine, f"unknown(0x{machine:04x})"),
                    "machine_code": machine,
                    "section_count_declared": nsections,
                    "timestamp": timestamp,
                    "characteristics": characteristics,
                    "is_dll": bool(characteristics & 0x2000),
                    "is_executable": bool(characteristics & 0x0002),
                    "symbol_table_pointer": ptr_symbols,
                    "symbol_count": num_symbols,
                })
                opt_off = e_lfanew + 24
                if opt_size < 2 or opt_off + opt_size > len(raw):
                    malformed.append("truncated optional header")
                else:
                    magic = struct.unpack_from("<H", raw, opt_off)[0]
                    if magic == 0x10B:
                        pe_format = "PE32"
                        min_opt = 96
                    elif magic == 0x20B:
                        pe_format = "PE32+"
                        min_opt = 112
                    else:
                        malformed.append(f"unsupported optional header magic 0x{magic:04x}")
                        min_opt = 0
                    metadata["format"] = pe_format
                    if min_opt and opt_size >= min_opt:
                        entry_point = struct.unpack_from("<I", raw, opt_off + 16)[0]
                        if magic == 0x10B:
                            image_base = struct.unpack_from("<I", raw, opt_off + 28)[0]
                            num_dirs = struct.unpack_from("<I", raw, opt_off + 92)[0]
                            dirs_off = opt_off + 96
                        else:
                            image_base = struct.unpack_from("<Q", raw, opt_off + 24)[0]
                            num_dirs = struct.unpack_from("<I", raw, opt_off + 108)[0]
                            dirs_off = opt_off + 112
                        metadata.update({
                            "entry_point_rva": entry_point,
                            "image_base": image_base,
                            "section_alignment": struct.unpack_from("<I", raw, opt_off + 32)[0],
                            "file_alignment": struct.unpack_from("<I", raw, opt_off + 36)[0],
                            "size_of_image": struct.unpack_from("<I", raw, opt_off + 56)[0],
                            "size_of_headers": struct.unpack_from("<I", raw, opt_off + 60)[0],
                            "subsystem": struct.unpack_from("<H", raw, opt_off + 68)[0],
                            "dll_characteristics": struct.unpack_from("<H", raw, opt_off + 70)[0],
                            "data_directory_count_declared": num_dirs,
                        })
                        if num_dirs > BINARY_MAX_DIRECTORIES:
                            limit_reasons.append(f"PE data directories capped at {BINARY_MAX_DIRECTORIES}")
                        dirs_to_read = min(int(num_dirs), BINARY_MAX_DIRECTORIES)
                        if dirs_off + dirs_to_read * 8 > opt_off + opt_size or dirs_off + dirs_to_read * 8 > len(raw):
                            malformed.append("data directories exceed optional header/file bounds")
                            dirs_to_read = max(0, min(dirs_to_read, (len(raw) - dirs_off) // 8))
                        for idx in range(dirs_to_read):
                            rva, size = struct.unpack_from("<II", raw, dirs_off + idx * 8)
                            name = _PE_DIRECTORY_NAMES[idx] if idx < len(_PE_DIRECTORY_NAMES) else f"directory_{idx}"
                            directories.append({"name": name, "rva": rva, "size": size})
                    elif min_opt:
                        malformed.append("truncated optional header fields")
                table_off = opt_off + opt_size
                sections_to_parse = int(nsections)
                if sections_to_parse > BINARY_MAX_SECTIONS:
                    limit_reasons.append(f"PE section table capped at {BINARY_MAX_SECTIONS} of {nsections}")
                    sections_to_parse = BINARY_MAX_SECTIONS
                if table_off + sections_to_parse * 40 > len(raw):
                    malformed.append("truncated PE section table")
                    sections_to_parse = max(0, (len(raw) - table_off) // 40)
                for idx in range(sections_to_parse):
                    if time.monotonic() > deadline:
                        limit_reasons.append("binary scan exceeded 2.0 s time budget")
                        break
                    off = table_off + idx * 40
                    raw_name = raw[off:off + 8].split(b"\x00", 1)[0]
                    name = raw_name.decode("latin-1", errors="replace")
                    virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", raw, off + 8)
                    sec_characteristics = struct.unpack_from("<I", raw, off + 36)[0]
                    entropy: Optional[float] = None
                    if raw_size and raw_offset + raw_size <= len(raw):
                        entropy = _entropy(raw[raw_offset:raw_offset + min(raw_size, 2 * 1024 * 1024)])
                    elif raw_size and raw_offset + raw_size > len(raw):
                        malformed.append(f"section {name or idx} raw data beyond file bounds")
                    entry = {
                        "name": _sanitize_member_name(name or f"section_{idx}"),
                        "virtual_size": virtual_size,
                        "virtual_address": virtual_address,
                        "raw_size": raw_size,
                        "raw_offset": raw_offset,
                        "characteristics": sec_characteristics,
                        "entropy": entropy,
                    }
                    sections.append(entry)
                    if entropy is not None and entropy >= 7.2 and raw_size >= 4096:
                        findings.append(_finding(
                            "high_entropy_section", "obfuscation", "medium",
                            f"PE section {entry['name']} has high entropy ({entropy})",
                            offset=raw_offset, end_offset=raw_offset + min(raw_size, 256),
                            evidence=f"section={entry['name']} entropy={entropy} raw_size={raw_size}",
                            source="pe_section", method="pe_section_entropy",
                            provenance={
                                "kind": "observed", "method": "pe_section_entropy",
                                "section": entry["name"], "entropy": entropy,
                                "raw_offset": raw_offset, "raw_size": raw_size,
                            },
                        ))
                    if re.search(r"(?i)(?:upx|aspack|mpress|petite|themida|vmprotect|packed)", entry["name"]):
                        findings.append(_finding(
                            "packer_indicator", "obfuscation", "low",
                            f"PE section name looks like a packer: {entry['name']}",
                            offset=raw_offset,
                            evidence=entry["name"], source="pe_section",
                            method="pe_section_name_regex",
                            provenance={
                                "kind": "observed", "method": "pe_section_name_regex",
                                "section": entry["name"],
                            },
                        ))
                dir_map = {item["name"]: item for item in directories}
                import_dir = dir_map.get("import")
                if import_dir and import_dir.get("rva"):
                    sections_map = sections
                    size_headers = int(metadata.get("size_of_headers") or 0)
                    imports_skipped = "import scan did not complete"
                    import_off = _pe_rva_to_offset(
                        int(import_dir["rva"]), sections_map,
                        size_of_headers=size_headers, raw_size=len(raw),
                    )
                    if import_off is None:
                        malformed.append("import directory RVA is not mapped by the section table")
                    else:
                        imports_skipped = ""
                        desc_count = 0
                        cursor = import_off
                        while desc_count < 64 and cursor + 20 <= len(raw):
                            if time.monotonic() > deadline:
                                limit_reasons.append("binary scan exceeded 2.0 s time budget")
                                break
                            orig_first, _stamp, _forwarder, name_rva, first_thunk = struct.unpack_from("<IIIII", raw, cursor)
                            if orig_first == 0 and name_rva == 0 and first_thunk == 0:
                                break
                            desc_count += 1
                            dll_off = _pe_rva_to_offset(
                                name_rva, sections_map, size_of_headers=size_headers, raw_size=len(raw)
                            )
                            dll = _read_cstring(raw, dll_off, 128) if dll_off is not None else ""
                            thunk_rva = orig_first or first_thunk
                            thunk_off = _pe_rva_to_offset(
                                thunk_rva, sections_map, size_of_headers=size_headers, raw_size=len(raw)
                            )
                            if thunk_off is None:
                                cursor += 20
                                continue
                            thunk_size = 4 if pe_format == "PE32" else 8
                            thunk_fmt = "<I" if thunk_size == 4 else "<Q"
                            ordinal_mask = 0x80000000 if thunk_size == 4 else 0x8000000000000000
                            value_mask = ordinal_mask - 1
                            api_index = 0
                            while api_index < 128 and thunk_off + (api_index + 1) * thunk_size <= len(raw):
                                if len(imports) >= BINARY_MAX_IMPORTS:
                                    imports_limited = True
                                    limit_reasons.append(f"PE imports capped at {BINARY_MAX_IMPORTS}")
                                    break
                                value = struct.unpack_from(thunk_fmt, raw, thunk_off + api_index * thunk_size)[0]
                                if value == 0:
                                    break
                                api_index += 1
                                hint: Optional[int] = None
                                ordinal: Optional[int] = None
                                api_name = ""
                                if value & ordinal_mask:
                                    ordinal = int(value & 0xFFFF)
                                    api_name = f"ordinal_{ordinal}"
                                else:
                                    name_offset = _pe_rva_to_offset(
                                        int(value & value_mask), sections_map,
                                        size_of_headers=size_headers, raw_size=len(raw),
                                    )
                                    if name_offset is not None and name_offset + 2 <= len(raw):
                                        hint = struct.unpack_from("<H", raw, name_offset)[0]
                                        api_name = _read_cstring(raw, name_offset + 2, 128)
                                if not api_name:
                                    continue
                                imports.append({
                                    "dll": dll[:128],
                                    "name": api_name[:128],
                                    "ordinal": ordinal,
                                    "hint": hint,
                                    "thunk_offset": thunk_off + (api_index - 1) * thunk_size,
                                })
                                risk = _PE_IMPORT_RISK.get(api_name.lower())
                                key = (dll.lower(), api_name.lower())
                                if risk and key not in seen_imports:
                                    seen_imports.add(key)
                                    rule, category, severity, description = risk
                                    if len(findings) + len(deferred_import_findings) < MAX_FINDINGS:
                                        thunk_pos = thunk_off + (api_index - 1) * thunk_size
                                        finding_item = _finding(
                                            rule, category, severity, description,
                                            offset=thunk_pos, end_offset=thunk_pos + thunk_size,
                                            evidence=f"{dll}!{api_name}",
                                            source="pe_import", method="pe_import_table",
                                            provenance={
                                                "kind": "observed", "method": "pe_import_table",
                                                "dll": dll, "api": api_name,
                                                "thunk_offset": thunk_pos,
                                            },
                                        )
                                        if rule in _PE_IMPORT_CORROBORATED_RULES:
                                            deferred_import_findings.append(finding_item)
                                        else:
                                            findings.append(finding_item)
                            if imports_limited:
                                break
                            cursor += 20
                        if desc_count >= 64:
                            limit_reasons.append("PE import descriptors capped at 64")
    except (ValueError, struct.error) as exc:
        malformed.append(f"struct error: {type(exc).__name__}: {exc}")

    if deferred_import_findings:
        strong_import_rules = {
            str(item.get("rule") or "")
            for item in findings if item.get("source") == "pe_import"
        }
        deferred_counts: Dict[str, int] = {}
        for item in deferred_import_findings:
            rule_name = str(item.get("rule") or "")
            deferred_counts[rule_name] = deferred_counts.get(rule_name, 0) + 1
        for item in deferred_import_findings:
            rule_name = str(item.get("rule") or "")
            if deferred_counts.get(rule_name, 0) >= 2 or strong_import_rules:
                if len(findings) < MAX_FINDINGS:
                    findings.append(item)

    if not sections:
        checks_section_status = "skipped" if malformed else "ran"
    else:
        checks_section_status = "limit" if limit_reasons else "ran"
    scan = _scan_printable_strings(
        raw, deadline=deadline, source_label="pe_binary_string",
    )
    for item in scan["findings"]:
        if len(findings) < MAX_FINDINGS:
            findings.append(item)
    if scan["timed_out"]:
        limit_reasons.append("binary strings scan exceeded 2.0 s time budget")
    if scan["truncated"]:
        limit_reasons.append("printable-string/IOC scan bounded to the first bytes of the sample")
    iocs = {key: sorted(values) for key, values in scan["iocs"].items()}
    if any(item.get("name") == "import" and item.get("rva") for item in directories):
        import_status = "limit" if imports_limited or bool(imports_skipped) else "ran"
        import_detail = imports_skipped or "PE import descriptor and thunk table scan"
    else:
        import_status = "skipped"
        import_detail = imports_skipped
    reasons = list(malformed) + list(limit_reasons)
    status = "partial" if reasons else "complete"
    indicator_count = len(findings) + sum(len(values) for values in scan["network_literals"].values()) + sum(
        len(values) for key, values in iocs.items() if key in ("emails", "sha256")
    )
    if indicator_count:
        verdict = "indicators_observed"
        verdict_reason = f"{indicator_count} indicator(s) found in declared PE checks"
    elif status == "complete":
        verdict = "no_indicators_in_declared_checks"
        verdict_reason = (
            "declared bounded PE checks found no suspicious import, section, literal or "
            "network indicator; this is not a benign verdict"
        )
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])
    if verdict == "indicators_observed":
        confidence, confidence_reason = (
            ("medium" if status == "complete" else "low"),
            "observed indicators are static facts; binary is not executed",
        )
    elif status == "complete":
        confidence, confidence_reason = "medium", "bounded PE header/section/import checks completed; no dynamic behaviour observed"
    else:
        confidence, confidence_reason = "low", "analysis incomplete; PE structure or scan limits prevent full coverage"
    if status == "partial" and verdict != "indicators_observed":
        next_step = "review malformed/limited PE structure manually; do not treat as benign; use Aegis deep static or an isolated detonator"
    elif verdict == "indicators_observed":
        next_step = "review PE findings/imports/sections; use Aegis deep static or an isolated detonator to confirm behaviour"
    else:
        next_step = "no indicators in declared PE static checks only; do not treat as benign; dynamic confirmation requires an isolated detonator"
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran", "detail": "MZ/PE signature content check"},
        {"name": "pe_header_parse", "status": "limit" if malformed else "ran", "detail": "bounded PE32/PE32+ header and optional header parse"},
        {"name": "pe_section_scan", "status": checks_section_status, "detail": "section table metadata and bounded entropy"},
        {"name": "pe_import_scan", "status": import_status, "detail": import_detail[:240]},
        {"name": "strings_ioc_extract", "status": "limit" if scan["truncated"] or scan["timed_out"] else "ran",
         "detail": "bounded printable-string token/IOC extraction"},
        {"name": "disassembly", "status": "skipped", "detail": "no disassembler or behavioural emulator in Kraken static"},
        {"name": "execution", "status": "skipped", "detail": "PE is never executed"},
    ]
    if malformed:
        checks.append({"name": "syntax_consistency", "status": "limit", "detail": "; ".join(malformed[:4])[:240]})
    if any("time budget" in item for item in limit_reasons):
        checks.append({"name": "time_budget", "status": "limit", "detail": f"binary scan stopped at {BINARY_MAX_SECONDS} s budget"})
    parser = _parser_info("pe", specific=True, name="kraken-pe-parser", note="bounded PE header/section/import parser; no disassembly or execution")
    structure = {
        "format": "pe", "pe_format": pe_format, "metadata": metadata,
        "sections": sections, "imports": imports[:BINARY_MAX_IMPORTS],
        "directories": directories,
        "strings": {
            "scanned_bytes": scan["scanned_bytes"], "string_count": scan["string_count"],
            "truncated": scan["truncated"], "timed_out": scan["timed_out"],
        },
        "malformed": malformed[:8], "truncated": bool(limit_reasons),
    }
    unknowns = [
        "no disassembly, control-flow or behavioural emulation ran",
        "PE is never executed in the Kraken process",
        "imports are static metadata; resolved behaviour and packed payloads are not evaluated",
        "printable strings/IOC scan is bounded to the first bytes of the sample",
    ]
    limits = _binary_limits()
    return _build_result(
        file_type="pe", language="pe", parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=findings, unknowns=unknowns, next_step=next_step,
        provenance_method="bounded_pe_parser", reasons=reasons,
        network_literals=scan["network_literals"],
        network_references=scan["network_references"],
        structure=structure, iocs=iocs,
    )


_ELF_TYPES = {0: "none", 1: "relocatable", 2: "executable", 3: "shared_object", 4: "core"}
_ELF_MACHINES = {
    3: "x86", 62: "x86_64", 40: "arm", 183: "aarch64", 243: "riscv",
    8: "mips", 20: "ppc", 21: "ppc64", 22: "s390x", 2: "sparc",
}


def _elf_flags(value: int) -> str:
    return "".join(("R" if value & 4 else "-") + ("W" if value & 2 else "-") + ("X" if value & 1 else "-"))


def _elf_section_flags(value: int) -> str:
    """Render ELF section flags (SHF_WRITE=1, SHF_ALLOC=2, SHF_EXECINSTR=4)."""
    return "".join(("R" if value & 2 else "-") + ("W" if value & 1 else "-") + ("X" if value & 4 else "-"))


def _triage_elf(raw: bytes, filename: str) -> Dict[str, Any]:
    started = time.monotonic()
    deadline = started + max(0.0, float(BINARY_MAX_SECONDS))
    malformed: List[str] = []
    limit_reasons: List[str] = []
    findings: List[Dict[str, Any]] = []
    segments: List[Dict[str, Any]] = []
    sections: List[Dict[str, Any]] = []
    libraries: List[str] = []
    interpreter = ""
    metadata: Dict[str, Any] = {"format": "ELF"}
    dynamic_status = "skipped"
    dynamic_detail = "no .dynamic section or PT_DYNAMIC segment found"
    raw_sections: List[Dict[str, Any]] = []
    try:
        if len(raw) < 16:
            malformed.append("truncated ELF identification header")
        else:
            elf_class = raw[4]
            elf_data = raw[5]
            if elf_class not in (1, 2):
                malformed.append(f"unsupported ELF class value {elf_class}")
            if elf_data not in (1, 2):
                malformed.append(f"unsupported ELF data encoding value {elf_data}")
            if elf_class in (1, 2) and elf_data in (1, 2):
                endian = "<" if elf_data == 1 else ">"
                class_name = "ELF32" if elf_class == 1 else "ELF64"
                metadata.update({
                    "class": class_name,
                    "endianness": "little" if elf_data == 1 else "big",
                    "osabi": int(raw[7]),
                })
                header_size = 52 if elf_class == 1 else 64
                if len(raw) < header_size:
                    malformed.append(f"truncated {class_name} header")
                else:
                    if elf_class == 1:
                        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
                         e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
                         e_shstrndx) = struct.unpack_from(endian + "HHIIIIIHHHHHH", raw, 16)
                        expected_ph, expected_sh = 32, 40
                    else:
                        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
                         e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
                         e_shstrndx) = struct.unpack_from(endian + "HHIQQQIHHHHHH", raw, 16)
                        expected_ph, expected_sh = 56, 64
                    metadata.update({
                        "type": _ELF_TYPES.get(e_type, f"unknown({e_type})"),
                        "type_code": e_type,
                        "machine": _ELF_MACHINES.get(e_machine, f"unknown({e_machine})"),
                        "machine_code": e_machine,
                        "version": e_version,
                        "entry_point": e_entry,
                        "flags": e_flags,
                        "program_header_offset": e_phoff,
                        "program_header_count": e_phnum,
                        "section_header_offset": e_shoff,
                        "section_header_count": e_shnum,
                        "section_name_index": e_shstrndx,
                    })
                    # Program headers (segments), interpreter and dynamic segment location.
                    ph_count = int(e_phnum)
                    if ph_count > BINARY_MAX_SEGMENTS:
                        limit_reasons.append(f"ELF program headers capped at {BINARY_MAX_SEGMENTS} of {ph_count}")
                        ph_count = BINARY_MAX_SEGMENTS
                    if ph_count and (e_phentsize < expected_ph or e_phoff + ph_count * e_phentsize > len(raw)):
                        malformed.append("truncated ELF program header table")
                        ph_count = max(0, min(ph_count, (len(raw) - e_phoff) // max(1, e_phentsize))) if e_phoff < len(raw) else 0
                    dynamic_segment: Optional[Dict[str, Any]] = None
                    for idx in range(ph_count):
                        if time.monotonic() > deadline:
                            limit_reasons.append("binary scan exceeded 2.0 s time budget")
                            break
                        off = e_phoff + idx * e_phentsize
                        if elf_class == 1:
                            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
                                endian + "IIIIIIII", raw, off
                            )
                        else:
                            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                                endian + "IIQQQQQQ", raw, off
                            )
                        segment = {
                            "index": idx, "type": int(p_type), "flags": _elf_flags(int(p_flags)),
                            "offset": int(p_offset), "virtual_address": int(p_vaddr),
                            "physical_address": int(p_paddr), "file_size": int(p_filesz),
                            "memory_size": int(p_memsz), "alignment": int(p_align),
                        }
                        segments.append(segment)
                        if p_filesz and p_offset + p_filesz > len(raw):
                            malformed.append(f"segment {idx} file range beyond EOF")
                        if p_type == 3 and not interpreter:
                            if p_offset < len(raw):
                                interpreter = _read_cstring(raw, int(p_offset), 256)
                                segment["value"] = interpreter
                        elif p_type == 2:
                            dynamic_segment = segment
                        if p_type == 0x6474E551:
                            segment["kind"] = "GNU_STACK"
                        if int(p_flags) & 3 == 3:
                            findings.append(_finding(
                                "elf_wx_segment", "defense_evasion", "medium",
                                f"ELF segment {idx} is writable and executable ({_elf_flags(int(p_flags))})",
                                offset=int(p_offset), end_offset=int(p_offset) + min(int(p_filesz), 64),
                                evidence=f"segment={idx} type=0x{int(p_type):x} flags={_elf_flags(int(p_flags))}",
                                source="elf_segment", method="elf_program_header",
                                provenance={
                                    "kind": "observed", "method": "elf_program_header",
                                    "segment_index": idx, "segment_type": int(p_type),
                                    "flags": _elf_flags(int(p_flags)), "offset": int(p_offset),
                                },
                            ))
                    # Section headers, names, dynamic DT_NEEDED via linked .dynstr.
                    sh_count = int(e_shnum)
                    if sh_count > BINARY_MAX_SECTIONS:
                        limit_reasons.append(f"ELF section headers capped at {BINARY_MAX_SECTIONS} of {sh_count}")
                        sh_count = BINARY_MAX_SECTIONS
                    if sh_count and (e_shentsize < expected_sh or e_shoff + sh_count * e_shentsize > len(raw)):
                        malformed.append("truncated ELF section header table")
                        sh_count = max(0, min(sh_count, (len(raw) - e_shoff) // max(1, e_shentsize))) if e_shoff < len(raw) else 0
                    for idx in range(sh_count):
                        if time.monotonic() > deadline:
                            limit_reasons.append("binary scan exceeded 2.0 s time budget")
                            break
                        off = e_shoff + idx * e_shentsize
                        if elf_class == 1:
                            (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                             sh_link, sh_info, sh_addralign, sh_entsize) = struct.unpack_from(
                                endian + "IIIIIIIIII", raw, off
                            )
                        else:
                            (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                             sh_link, sh_info, sh_addralign, sh_entsize) = struct.unpack_from(
                                endian + "IIQQQQIIQQ", raw, off
                            )
                        raw_sections.append({
                            "index": idx, "name_offset": int(sh_name), "type": int(sh_type),
                            "flags": int(sh_flags), "address": int(sh_addr), "offset": int(sh_offset),
                            "size": int(sh_size), "link": int(sh_link), "info": int(sh_info),
                            "alignment": int(sh_addralign), "entry_size": int(sh_entsize),
                        })
                    shstrtab = b""
                    if 0 < e_shstrndx < len(raw_sections):
                        str_section = raw_sections[int(e_shstrndx)]
                        s_off = str_section["offset"]
                        s_size = min(str_section["size"], 1024 * 1024)
                        if s_off + s_size <= len(raw):
                            shstrtab = raw[s_off:s_off + s_size]
                        else:
                            malformed.append("ELF section-name string table beyond EOF")
                    for entry in raw_sections:
                        name = ""
                        name_off = entry["name_offset"]
                        if 0 <= name_off < len(shstrtab):
                            end = shstrtab.find(b"\x00", name_off, min(len(shstrtab), name_off + 128))
                            if end < 0:
                                end = min(len(shstrtab), name_off + 128)
                            name = shstrtab[name_off:end].decode("latin-1", errors="replace")
                        entry["name"] = _sanitize_member_name(name or f"section_{entry['index']}")
                        if entry["type"] != 8 and entry["size"] and entry["offset"] + entry["size"] > len(raw):
                            malformed.append(f"section {entry['name']} data beyond file bounds")
                        sections.append({
                            "name": entry["name"], "type": entry["type"], "flags": _elf_section_flags(entry["flags"]),
                            "address": entry["address"], "offset": entry["offset"],
                            "size": entry["size"], "link": entry["link"], "alignment": entry["alignment"],
                        })
                    dyn_section = next((item for item in raw_sections if item.get("name") == ".dynamic"), None)
                    dynstr_section = next((item for item in raw_sections if item.get("name") == ".dynstr"), None)
                    dyn_off: Optional[int] = None
                    dyn_size = 0
                    if dyn_section is not None and dyn_section["type"] != 8 and dyn_section["offset"] + min(dyn_section["size"], 1024 * 1024) <= len(raw):
                        dyn_off = int(dyn_section["offset"])
                        dyn_size = min(int(dyn_section["size"]), 1024 * 1024)
                        if dyn_section["link"] and 0 < dyn_section["link"] < len(raw_sections):
                            dynstr_section = raw_sections[int(dyn_section["link"])]
                    elif dynamic_segment is not None and dynamic_segment["offset"] + min(dynamic_segment["file_size"], 1024 * 1024) <= len(raw):
                        dyn_off = int(dynamic_segment["offset"])
                        dyn_size = min(int(dynamic_segment["file_size"]), 1024 * 1024)
                    dynstr = b""
                    if dynstr_section is not None and dynstr_section["size"] and dynstr_section["offset"] + min(dynstr_section["size"], 1024 * 1024) <= len(raw):
                        d_off = int(dynstr_section["offset"])
                        dynstr = raw[d_off:d_off + min(int(dynstr_section["size"]), 1024 * 1024)]
                    if dyn_off is not None and dynstr:
                        dynamic_status = "ran"
                        dynamic_detail = "DT_NEEDED entries from bounded .dynamic/.dynstr parse"
                        entry_size = 8 if elf_class == 1 else 16
                        tag_fmt = endian + ("iI" if elf_class == 1 else "qQ")
                        count = min(dyn_size // entry_size, 512)
                        if dyn_size // entry_size > 512:
                            limit_reasons.append("ELF dynamic entries capped at 512")
                        for idx in range(count):
                            if len(libraries) >= 64:
                                limit_reasons.append("ELF DT_NEEDED libraries capped at 64")
                                break
                            tag, value = struct.unpack_from(tag_fmt, raw, dyn_off + idx * entry_size)
                            if tag == 0:
                                break
                            if tag == 1 and 0 <= value < len(dynstr):
                                end = dynstr.find(b"\x00", value, min(len(dynstr), value + 256))
                                if end < 0:
                                    end = min(len(dynstr), value + 256)
                                lib = dynstr[value:end].decode("latin-1", errors="replace")
                                if lib and lib not in libraries:
                                    libraries.append(lib)
                    else:
                        dynamic_detail = "dynamic segment/section present but .dynstr not mapped"
    except (ValueError, struct.error) as exc:
        malformed.append(f"struct error: {type(exc).__name__}: {exc}")

    preload_offset = raw.find(b"/etc/ld.so.preload")
    if preload_offset >= 0 and len(findings) < MAX_FINDINGS:
        findings.append(_finding(
            "ld_preload_reference", "persistence", "high",
            "Reference to /etc/ld.so.preload in ELF content",
            offset=preload_offset, end_offset=preload_offset + len(b"/etc/ld.so.preload"),
            evidence="/etc/ld.so.preload", source="elf_content", method="bounded_byte_search",
            provenance={
                "kind": "observed", "method": "bounded_byte_search",
                "offset": preload_offset,
            },
        ))
    scan = _scan_printable_strings(
        raw, deadline=deadline, source_label="elf_binary_string",
    )
    for item in scan["findings"]:
        if len(findings) < MAX_FINDINGS:
            findings.append(item)
    if scan["timed_out"]:
        limit_reasons.append("binary strings scan exceeded 2.0 s time budget")
    if scan["truncated"]:
        limit_reasons.append("printable-string/IOC scan bounded to the first bytes of the sample")
    iocs = {key: sorted(values) for key, values in scan["iocs"].items()}
    reasons = list(malformed) + list(limit_reasons)
    status = "partial" if reasons else "complete"
    indicator_count = len(findings) + sum(len(values) for values in scan["network_literals"].values()) + sum(
        len(values) for key, values in iocs.items() if key in ("emails", "sha256")
    )
    if indicator_count:
        verdict = "indicators_observed"
        verdict_reason = f"{indicator_count} indicator(s) found in declared ELF checks"
    elif status == "complete":
        verdict = "no_indicators_in_declared_checks"
        verdict_reason = (
            "declared bounded ELF checks found no suspicious segment, section, dynamic, "
            "literal or network indicator; this is not a benign verdict"
        )
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])
    if verdict == "indicators_observed":
        confidence, confidence_reason = (
            ("medium" if status == "complete" else "low"),
            "observed indicators are static facts; binary is not executed",
        )
    elif status == "complete":
        confidence, confidence_reason = "medium", "bounded ELF header/segment/section/dynamic checks completed; no dynamic behaviour observed"
    else:
        confidence, confidence_reason = "low", "analysis incomplete; ELF structure or scan limits prevent full coverage"
    if status == "partial" and verdict != "indicators_observed":
        next_step = "review malformed/limited ELF structure manually; do not treat as benign; use Aegis deep static or an isolated detonator"
    elif verdict == "indicators_observed":
        next_step = "review ELF findings/segments/sections/libraries; use Aegis deep static or an isolated detonator to confirm behaviour"
    else:
        next_step = "no indicators in declared ELF static checks only; do not treat as benign; dynamic confirmation requires an isolated detonator"
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran", "detail": "ELF magic/content check"},
        {"name": "elf_header_parse", "status": "limit" if malformed else "ran", "detail": "bounded ELF32/ELF64 header parse"},
        {"name": "elf_segment_scan", "status": "limit" if limit_reasons else "ran", "detail": "program headers, interpreter and W+X flags"},
        {"name": "elf_section_scan", "status": "limit" if limit_reasons else "ran", "detail": "section table and section-name parse"},
        {"name": "elf_dynamic_scan", "status": dynamic_status, "detail": dynamic_detail[:240]},
        {"name": "strings_ioc_extract", "status": "limit" if scan["truncated"] or scan["timed_out"] else "ran",
         "detail": "bounded printable-string token/IOC extraction"},
        {"name": "disassembly", "status": "skipped", "detail": "no disassembler or behavioural emulator in Kraken static"},
        {"name": "execution", "status": "skipped", "detail": "ELF is never executed"},
    ]
    if malformed:
        checks.append({"name": "syntax_consistency", "status": "limit", "detail": "; ".join(malformed[:4])[:240]})
    if any("time budget" in item for item in limit_reasons):
        checks.append({"name": "time_budget", "status": "limit", "detail": f"binary scan stopped at {BINARY_MAX_SECONDS} s budget"})
    parser = _parser_info("elf", specific=True, name="kraken-elf-parser", note="bounded ELF header/segment/section/dynamic parser; no disassembly or execution")
    structure = {
        "format": "elf", "metadata": metadata, "interpreter": interpreter,
        "segments": segments[:BINARY_MAX_SEGMENTS], "sections": sections[:BINARY_MAX_SECTIONS],
        "libraries": libraries[:64],
        "strings": {
            "scanned_bytes": scan["scanned_bytes"], "string_count": scan["string_count"],
            "truncated": scan["truncated"], "timed_out": scan["timed_out"],
        },
        "malformed": malformed[:8], "truncated": bool(limit_reasons),
    }
    unknowns = [
        "no disassembly, control-flow or behavioural emulation ran",
        "ELF is never executed in the Kraken process",
        "DT_NEEDED libraries are static metadata; resolved behaviour and packed payloads are not evaluated",
        "printable strings/IOC scan is bounded to the first bytes of the sample",
    ]
    limits = _binary_limits()
    limits["max_elf_sections"] = BINARY_MAX_SECTIONS
    return _build_result(
        file_type="elf", language="elf", parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=findings, unknowns=unknowns, next_step=next_step,
        provenance_method="bounded_elf_parser", reasons=reasons,
        network_literals=scan["network_literals"],
        network_references=scan["network_references"],
        structure=structure, iocs=iocs,
    )


def _archive_limits() -> Dict[str, Any]:
    return {
        "max_archive_entries": ARCHIVE_MAX_ENTRIES,
        "max_archive_depth": ARCHIVE_MAX_DEPTH,
        "max_nested_archives": ARCHIVE_MAX_NESTED,
        "max_archive_member_bytes": ARCHIVE_MAX_MEMBER_BYTES,
        "max_archive_expanded_bytes": ARCHIVE_MAX_EXPANDED_BYTES,
        "max_archive_compression_ratio": ARCHIVE_MAX_RATIO,
        "compression_ratio_min_bytes": ARCHIVE_RATIO_MIN_BYTES,
        "max_archive_seconds": ARCHIVE_MAX_SECONDS,
        "max_findings": MAX_FINDINGS,
        "max_strings": BINARY_MAX_STRINGS,
        "ioc_scan_bytes": BINARY_STRINGS_SCAN_BYTES,
    }


class _ArchiveBudget:
    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self.entries: List[Dict[str, Any]] = []
        self.findings: List[Dict[str, Any]] = []
        self.reasons: List[str] = []
        self.iocs: Dict[str, set[str]] = {
            key: set() for key in ("ips", "domains", "urls", "sha256", "emails")
        }
        self.network_references: List[Dict[str, Any]] = []
        self.entries_seen = 0
        self.declared_expanded = 0
        self.expanded_bytes = 0
        self.nested_archives = 0
        self.encrypted_entries = 0
        self.truncated = False
        self.bomb_suspected = False
        self.malformed = False
        self.member_deep_files = 0
        self.member_deep_findings = 0
        self._once: set[str] = set()

    def add_reason(self, reason: str) -> None:
        text = str(reason or "")[:240]
        if text and text not in self.reasons:
            self.reasons.append(text)

    def add_finding(self, finding: Dict[str, Any]) -> None:
        if len(self.findings) >= MAX_FINDINGS:
            self.truncated = True
            self.add_reason(f"finding output capped at {MAX_FINDINGS}")
            return
        self.findings.append(finding)

    def once(self, key: str) -> bool:
        if key in self._once:
            return False
        self._once.add(key)
        return True

    def add_iocs(self, values: Dict[str, Any]) -> None:
        if not isinstance(values, dict):
            return
        for key in self.iocs:
            items = values.get(key)
            if isinstance(items, (list, tuple, set)):
                for item in items:
                    _add_ioc_value(self.iocs, key, str(item))

    def merge_scan(self, scan: Dict[str, Any]) -> None:
        for finding in scan.get("findings") or []:
            self.add_finding(finding)
        self.add_iocs(scan.get("iocs") or {})
        for ref in scan.get("network_references") or []:
            if len(self.network_references) < MAX_NETWORK_REFERENCES:
                self.network_references.append(ref)
        if scan.get("timed_out"):
            self.truncated = True
            self.add_reason("archive scan exceeded 2.0 s time budget")
        if scan.get("truncated"):
            self.truncated = True
            self.add_reason("member string/IOC scan truncated by bounded limits")

    def iocs_sorted(self) -> Dict[str, List[str]]:
        return {key: sorted(values)[:200] for key, values in self.iocs.items()}


def _looks_like_tar(raw: bytes) -> bool:
    return len(raw) >= 262 and raw[257:262] == b"ustar"


def _nested_archive_type(data: bytes, filename: str) -> Optional[str]:
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if _looks_like_tar(data):
        return "tar"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:3] == b"BZh":
        return "bzip2"
    if data[:6] == b"\xfd7zXZ\x00":
        return "xz"
    ext = _extension(filename)
    if ext in (".tar",):
        return "tar"
    if ext in ARCHIVE_EXT_TYPES:
        mapped = ARCHIVE_EXT_TYPES[ext]
        if mapped in ("zip", "tar", "gzip", "bzip2", "xz"):
            return mapped
    return None


def _bounded_decompress(data: bytes, fmt: str, limit: int) -> Dict[str, Any]:
    compressed_size = len(data)
    if fmt == "gzip":
        decompressor: Any = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif fmt == "bzip2":
        decompressor = bz2.BZ2Decompressor()
    elif fmt == "xz":
        decompressor = lzma.LZMADecompressor()
    else:
        return {"data": b"", "truncated": False, "error": f"unsupported compression format {fmt}",
                "compressed_size": compressed_size, "expanded_size": 0, "ratio": 0.0}
    out = bytearray()
    truncated = False
    error: Optional[str] = None
    try:
        chunk_size = 64 * 1024
        for offset in range(0, len(data), chunk_size):
            chunk = data[offset:offset + chunk_size]
            remaining = limit + 1 - len(out)
            if remaining <= 0:
                truncated = True
                break
            if fmt == "gzip":
                out.extend(decompressor.decompress(chunk, remaining))
                if getattr(decompressor, "unconsumed_tail", b""):
                    # max_length was reached before consuming the chunk
                    truncated = True
                    break
            else:
                produced = decompressor.decompress(chunk, max_length=remaining)
                if produced:
                    out.extend(produced)
                while (not getattr(decompressor, "eof", False)
                       and not getattr(decompressor, "needs_input", True)
                       and len(out) <= limit):
                    remaining = limit + 1 - len(out)
                    if remaining <= 0:
                        truncated = True
                        break
                    more = decompressor.decompress(b"", max_length=remaining)
                    if not more:
                        break
                    out.extend(more)
            if len(out) > limit:
                truncated = True
                break
            if getattr(decompressor, "eof", False):
                break
        if fmt == "gzip":
            # Flush data buffered by zlib when input was fully consumed.
            if not truncated and not getattr(decompressor, "eof", False) and len(out) <= limit:
                remaining = limit + 1 - len(out)
                flushed = decompressor.flush(remaining) if remaining > 0 else b""
                if flushed:
                    out.extend(flushed)
                if len(out) > limit:
                    truncated = True
        elif not truncated and not getattr(decompressor, "eof", False) and len(out) <= limit:
            trailing = decompressor.decompress(b"", max_length=limit + 1 - len(out))
            if trailing:
                out.extend(trailing)
            if len(out) > limit:
                truncated = True
            elif not getattr(decompressor, "eof", False) and not getattr(decompressor, "needs_input", True):
                truncated = True
    except (zlib.error, OSError, EOFError, ValueError, lzma.LZMAError) as exc:
        error = f"{type(exc).__name__}: {exc}"[:240]
    expanded_size = len(out)
    ratio = round(expanded_size / max(1, compressed_size), 3)
    return {
        "data": bytes(out[:limit]),
        "truncated": truncated or expanded_size > limit,
        "error": error,
        "compressed_size": compressed_size,
        "expanded_size": expanded_size,
        "ratio": ratio,
    }


def _deep_member_triage(
    content: bytes, member_name: str, member_type: str
) -> Optional[tuple[Dict[str, Any], List[Dict[str, Any]]]]:
    """Bounded format-specific triage for a small archive member.

    Only source, structured, PE, ELF, Mach-O, PDF and OLE members are parsed;
    archives are handled by the nested-archive path and generic binaries keep
    the strings/IOC scan. Nothing is executed, rendered or written to disk.
    """
    if member_type in SOURCE_TYPES:
        result = _triage_source(content, member_name, member_type, None)
    elif member_type == "pe":
        result = _triage_pe(content, member_name)
    elif member_type == "elf":
        result = _triage_elf(content, member_name)
    elif member_type == "macho":
        result = static_formats_extra.triage_macho(content, member_name)
    elif member_type == "pdf":
        result = static_formats_extra.triage_pdf(content, member_name)
    elif member_type == "ole":
        result = static_formats_extra.triage_ole(content, member_name)
    else:
        return None
    if not isinstance(result, dict):
        return None
    findings = [item for item in (result.get("findings") or []) if isinstance(item, dict)]
    risk = result.get("risk") if isinstance(result.get("risk"), dict) else {}
    compact: List[Dict[str, Any]] = []
    for item in findings[:10]:
        compact.append({
            "rule": item.get("rule"),
            "category": item.get("category"),
            "severity": item.get("severity"),
            "description": item.get("description"),
            "explanation": item.get("explanation"),
            "line": item.get("line"),
            "column": item.get("column"),
            "offset": item.get("offset"),
            "evidence": str(item.get("evidence") or "")[:EVIDENCE_MAX_CHARS],
            "source": item.get("source"),
        })
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    max_severity = max(
        (str(item.get("severity") or "low").lower() for item in findings),
        key=lambda value: severity_rank.get(value, 0),
        default="",
    )
    parser = result.get("parser") if isinstance(result.get("parser"), dict) else {}
    indicators = result.get("indicators") if isinstance(result.get("indicators"), dict) else {}
    summary: Dict[str, Any] = {
        "file_type": result.get("file_type") or member_type,
        "language": result.get("language") or member_type,
        "parser": parser.get("name"),
        "status": result.get("status") or "partial",
        "verdict": result.get("verdict") or "inconclusive",
        "verdict_reason": str(result.get("verdict_reason") or "")[:240],
        "score": risk.get("score"),
        "band": risk.get("band"),
        "severity": max_severity or None,
        "rules": sorted({str(item.get("rule")) for item in findings if item.get("rule")}),
        "findings_count": len(findings),
        "findings": compact,
        "iocs_counts": indicators.get("iocs_counts") if isinstance(indicators.get("iocs_counts"), dict) else {},
    }
    return summary, findings


def _member_scan(
    budget: _ArchiveBudget,
    content: bytes,
    member_name: str,
    depth: int,
    archive_path: str,
    *,
    source_label: str,
) -> Dict[str, Any]:
    nested_type = _nested_archive_type(content, member_name)
    if nested_type:
        nested_path = f"{archive_path}!{member_name}" if archive_path else member_name
        if depth < ARCHIVE_MAX_DEPTH and budget.nested_archives < ARCHIVE_MAX_NESTED:
            budget.nested_archives += 1
            nested = _inspect_archive(content, member_name, nested_type, depth + 1, budget, nested_path)
            return {"nested": nested, "member_type": nested_type, "deep_scan": "nested_archive"}
        budget.truncated = True
        budget.add_reason(f"nested archive depth/limit reached at {nested_path}")
        # Do not scan raw archive bytes as printable strings: ZIP/TAR headers
        # can concatenate names and fallback content into fake IOC/domain
        # matches. The nested member stays unanalysed and inconclusive.
        return {
            "member_type": nested_type,
            "deep_scan": "limited",
            "note": "nested archive depth/limit reached; raw member not string-scanned",
        }
    member_type = detect_file_type(content, member_name) if content else "empty"
    if budget_timed_out(budget):
        return {"member_type": member_type, "deep_scan": "limited"}
    scan = _scan_printable_strings(
        content, deadline=budget.deadline, source_label=source_label,
        archive_path=archive_path, member=member_name,
    )
    budget.merge_scan(scan)
    analysis: Dict[str, Any] = {
        "member_type": member_type,
        "deep_scan": "bounded_strings_ioc",
        "string_count": scan["string_count"],
        "truncated": scan["truncated"],
    }
    if (
        content
        and len(content) <= ARCHIVE_MEMBER_DEEP_MAX_BYTES
        and budget.member_deep_files < ARCHIVE_MEMBER_DEEP_MAX_FILES
        and time.monotonic() + 0.05 < budget.deadline
        and len(budget.findings) < MAX_FINDINGS
    ):
        deep = _deep_member_triage(content, member_name, member_type)
        if deep is not None:
            summary, member_findings = deep
            budget.member_deep_files += 1
            analysis["deep_scan"] = "format_triage"
            analysis["triage"] = summary
            for finding in member_findings:
                if len(budget.findings) >= MAX_FINDINGS:
                    budget.truncated = True
                    budget.add_reason(f"finding output capped at {MAX_FINDINGS}")
                    break
                enriched = dict(finding)
                enriched["archive_path"] = archive_path
                enriched["member"] = member_name
                provenance = dict(enriched.get("provenance") or {"kind": "observed"})
                provenance.update({
                    "archive_path": archive_path,
                    "member": member_name,
                    "member_scan": "format_triage",
                })
                if enriched.get("offset") is not None:
                    provenance["member_offset"] = enriched["offset"]
                enriched["provenance"] = provenance
                budget.findings.append(enriched)
                budget.member_deep_findings += 1
            if time.monotonic() > budget.deadline:
                budget.truncated = True
                budget.add_reason("archive scan exceeded 2.0 s time budget")
    return analysis


def budget_timed_out(budget: _ArchiveBudget) -> bool:
    if time.monotonic() > budget.deadline:
        budget.truncated = True
        budget.add_reason("archive scan exceeded 2.0 s time budget")
        return True
    return False


def _inspect_zip_content(
    raw: bytes, filename: str, depth: int, budget: _ArchiveBudget, archive_path: str
) -> Dict[str, Any]:
    start_entries = len(budget.entries)
    summary: Dict[str, Any] = {"format": "zip", "container": archive_path or "top", "status": "complete"}
    if budget_timed_out(budget):
        summary["status"] = "partial"
        return summary
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, RuntimeError) as exc:
        budget.malformed = True
        budget.truncated = True
        budget.add_reason(f"malformed ZIP archive: {type(exc).__name__}: {exc}")
        summary.update({"status": "partial", "reasons": list(budget.reasons[-4:])})
        return summary
    with zf:
        try:
            infos = zf.infolist()
        except (zipfile.BadZipFile, OSError, ValueError, EOFError) as exc:
            budget.malformed = True
            budget.truncated = True
            budget.add_reason(f"malformed ZIP central directory: {type(exc).__name__}: {exc}")
            summary["status"] = "partial"
            return summary
        summary["declared_entries"] = len(infos)
        if len(infos) > ARCHIVE_MAX_ENTRIES:
            budget.truncated = True
            budget.add_reason(f"archive entry count capped at {ARCHIVE_MAX_ENTRIES} of {len(infos)}")
        raw_names = [str(item.filename or "") for item in infos]
        lower_names = [item.replace("\\", "/").lower() for item in raw_names]
        if "[content_types].xml" in lower_names:
            document_type = ""
            if "word/document.xml" in lower_names:
                document_type = "docx"
            elif "xl/workbook.xml" in lower_names:
                document_type = "xlsx"
            elif "ppt/presentation.xml" in lower_names:
                document_type = "pptx"
            if document_type:
                macro_name = next((
                    raw_names[index] for index, lowered in enumerate(lower_names)
                    if lowered.endswith("vbaproject.bin")
                ), "")
                summary["ooxml"] = {
                    "document_type": document_type,
                    "macro_project": _sanitize_member_name(macro_name) if macro_name else "",
                    "has_macros": bool(macro_name),
                }
                if macro_name and budget.once("ooxml_macro"):
                    budget.add_finding(_finding(
                        "ooxml_macro_present", "execution", "high",
                        "OOXML document contains a VBA macro project (vbaProject.bin)",
                        evidence=_sanitize_member_name(macro_name), source="archive_metadata",
                        method="ooxml_member_check", archive_path=archive_path,
                        member=_sanitize_member_name(macro_name),
                        provenance={"kind": "observed", "method": "ooxml_member_check",
                                    "archive_path": archive_path,
                                    "member": _sanitize_member_name(macro_name),
                                    "document_type": document_type},
                    ))
        expanded_limit_hit = False
        for info in infos:
            if budget.entries_seen >= ARCHIVE_MAX_ENTRIES:
                budget.truncated = True
                budget.add_reason(f"archive entry count capped at {ARCHIVE_MAX_ENTRIES}")
                break
            if budget_timed_out(budget):
                break
            budget.entries_seen += 1
            raw_name = str(info.filename or "")
            name = _sanitize_member_name(raw_name)
            is_dir = bool(info.is_dir()) or raw_name.endswith(("/", "\\"))
            mode = (int(info.external_attr or 0) >> 16) & 0xFFFF
            symlink = (mode & 0o170000) == 0o120000
            encrypted = bool(int(info.flag_bits or 0) & 0x1)
            traversal = _is_unsafe_member_path(raw_name)
            size = max(0, int(info.file_size or 0))
            compressed_size = max(0, int(info.compress_size or 0))
            entry: Dict[str, Any] = {
                "name": name, "archive_path": archive_path, "size": size,
                "compressed_size": compressed_size,
                "type": "dir" if is_dir else ("symlink" if symlink else "file"),
            }
            if info.flag_bits:
                entry["flags"] = int(info.flag_bits)
            if traversal:
                entry["unsafe"] = True
                entry["traversal"] = True
                budget.add_finding(_finding(
                    "archive_path_traversal", "archive", "high",
                    "Archive member path is absolute or contains parent-directory traversal",
                    evidence=_sanitize_member_name(raw_name), source="archive_metadata", method="zip_member_path_check",
                    archive_path=archive_path, member=name,
                    provenance={"kind": "observed", "method": "zip_member_path_check",
                                "archive_path": archive_path, "member": name,
                                "raw_name": _sanitize_member_name(raw_name)},
                ))
            if symlink:
                entry["symlink"] = True
                budget.add_finding(_finding(
                    "archive_symlink", "archive", "medium",
                    "Archive member is marked as a symbolic link",
                    evidence=_sanitize_member_name(raw_name), source="archive_metadata", method="zip_external_attr",
                    archive_path=archive_path, member=name,
                    provenance={"kind": "observed", "method": "zip_external_attr",
                                "archive_path": archive_path, "member": name, "mode": oct(mode)},
                ))
            if encrypted:
                budget.encrypted_entries += 1
                budget.truncated = True
                entry["encrypted"] = True
                entry["skipped"] = "encrypted"
                budget.add_reason(f"encrypted ZIP entries present ({budget.encrypted_entries}); not inspectable")
            if not is_dir and size:
                budget.declared_expanded += size
                if budget.declared_expanded > ARCHIVE_MAX_EXPANDED_BYTES and not expanded_limit_hit:
                    expanded_limit_hit = True
                    budget.truncated = True
                    budget.bomb_suspected = True
                    budget.add_reason(f"archive declared expanded size exceeds {ARCHIVE_MAX_EXPANDED_BYTES} bytes")
            budget.entries.append(entry)
            if is_dir or symlink or encrypted or expanded_limit_hit:
                continue
            if size > ARCHIVE_MAX_MEMBER_BYTES:
                budget.truncated = True
                entry["skipped"] = "member_size_limit"
                budget.add_reason(f"ZIP member {name} exceeds {ARCHIVE_MAX_MEMBER_BYTES} byte member limit")
                continue
            if size >= ARCHIVE_RATIO_MIN_BYTES and (
                compressed_size <= 0 or size / max(1, compressed_size) > ARCHIVE_MAX_RATIO
            ):
                ratio = round(size / max(1, compressed_size), 3)
                budget.truncated = True
                budget.bomb_suspected = True
                entry["skipped"] = "compression_ratio_limit"
                entry["compression_ratio"] = ratio
                budget.add_reason(f"ZIP member {name} compression ratio {ratio} exceeds {ARCHIVE_MAX_RATIO}")
                if budget.once("ratio_limit"):
                    budget.add_finding(_finding(
                        "archive_compression_ratio", "archive", "high",
                        "Archive member compression ratio exceeds the bounded limit (possible archive bomb)",
                        evidence=f"member={name} size={size} compressed={compressed_size} ratio={ratio}",
                        source="archive_metadata", method="zip_ratio_check",
                        archive_path=archive_path, member=name,
                        provenance={"kind": "observed", "method": "zip_ratio_check",
                                    "archive_path": archive_path, "member": name,
                                    "ratio": ratio, "limit": ARCHIVE_MAX_RATIO},
                    ))
                continue
            if budget.expanded_bytes + size > ARCHIVE_MAX_EXPANDED_BYTES:
                budget.truncated = True
                budget.bomb_suspected = True
                entry["skipped"] = "expanded_size_limit"
                budget.add_reason(f"ZIP expanded size limit {ARCHIVE_MAX_EXPANDED_BYTES} reached before {name}")
                continue
            try:
                with zf.open(info, "r") as handle:
                    data = handle.read(size + 1)
                if len(data) > size:
                    data = data[:size]
                full_read = len(data) == size
                if not full_read:
                    budget.truncated = True
                    budget.add_reason(f"ZIP member {name} ended early ({len(data)} of {size} bytes)")
                    entry["truncated"] = True
                budget.expanded_bytes += len(data)
                if full_read:
                    entry["sha256"] = hashlib.sha256(data).hexdigest()
                entry["analyzed"] = True
                analysis = _member_scan(
                    budget, data, name, depth, archive_path, source_label="archive_member_string"
                )
                entry["analysis"] = analysis
                if analysis.get("nested"):
                    entry["nested"] = analysis["nested"]
                    entry["type"] = "nested_archive"
            except (RuntimeError, NotImplementedError, zipfile.BadZipFile, OSError, EOFError, ValueError, zlib.error) as exc:
                if encrypted or "encrypted" in str(exc).lower():
                    budget.truncated = True
                    budget.add_reason(f"encrypted ZIP member {name} cannot be read")
                    entry["skipped"] = "encrypted"
                    if not entry.get("encrypted"):
                        budget.encrypted_entries += 1
                        entry["encrypted"] = True
                else:
                    budget.truncated = True
                    budget.add_reason(f"ZIP member {name} unreadable: {type(exc).__name__}: {exc}")
                    entry["error"] = f"{type(exc).__name__}: {exc}"[:240]
    summary["entries_listed"] = len(budget.entries) - start_entries
    summary["status"] = "partial" if budget.truncated or budget.malformed else "complete"
    return summary


def _inspect_tar_content(
    raw: bytes,
    filename: str,
    depth: int,
    budget: _ArchiveBudget,
    archive_path: str,
) -> Dict[str, Any]:
    start_entries = len(budget.entries)
    summary: Dict[str, Any] = {"format": "tar", "container": archive_path or "top", "status": "complete"}
    if budget_timed_out(budget):
        summary["status"] = "partial"
        return summary
    try:
        tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        budget.malformed = True
        budget.truncated = True
        budget.add_reason(f"malformed TAR archive: {type(exc).__name__}: {exc}")
        summary["status"] = "partial"
        return summary
    with tf:
        try:
            iterator = iter(tf)
            while True:
                if budget.entries_seen >= ARCHIVE_MAX_ENTRIES:
                    budget.truncated = True
                    budget.add_reason(f"archive entry count capped at {ARCHIVE_MAX_ENTRIES}")
                    break
                if budget_timed_out(budget):
                    break
                try:
                    member = next(iterator)
                except StopIteration:
                    break
                budget.entries_seen += 1
                raw_name = str(member.name or "")
                name = _sanitize_member_name(raw_name)
                traversal = _is_unsafe_member_path(raw_name)
                is_symlink = bool(member.issym())
                is_hardlink = bool(member.islnk())
                is_dir = bool(member.isdir())
                special = bool(member.ischr() or member.isblk() or member.isfifo())
                size = max(0, int(member.size or 0))
                entry: Dict[str, Any] = {
                    "name": name, "archive_path": archive_path, "size": size,
                    "compressed_size": None,
                    "type": "dir" if is_dir else ("symlink" if is_symlink else ("hardlink" if is_hardlink else ("special" if special else "file"))),
                    "mode": int(member.mode or 0),
                }
                if member.linkname:
                    entry["linkname"] = _sanitize_member_name(str(member.linkname))
                if traversal or (is_symlink or is_hardlink) and _is_unsafe_member_path(str(member.linkname or "")):
                    entry["unsafe"] = True
                    entry["traversal"] = True
                    budget.add_finding(_finding(
                        "archive_path_traversal", "archive", "high",
                        "TAR member path or link target is absolute or contains parent traversal",
                        evidence=f"{_sanitize_member_name(raw_name)} -> {_sanitize_member_name(str(member.linkname or ''))}".strip(),
                        source="archive_metadata", method="tar_member_path_check",
                        archive_path=archive_path, member=name,
                        provenance={"kind": "observed", "method": "tar_member_path_check",
                                    "archive_path": archive_path, "member": name,
                                    "raw_name": _sanitize_member_name(raw_name),
                                    "linkname": _sanitize_member_name(str(member.linkname or ""))},
                    ))
                if is_symlink or is_hardlink:
                    entry["symlink"] = is_symlink
                    budget.add_finding(_finding(
                        "archive_symlink", "archive", "medium",
                        "TAR member is a symbolic or hard link",
                        evidence=f"{_sanitize_member_name(raw_name)} -> {_sanitize_member_name(str(member.linkname or ''))}".strip(),
                        source="archive_metadata", method="tar_link_metadata",
                        archive_path=archive_path, member=name,
                        provenance={"kind": "observed", "method": "tar_link_metadata",
                                    "archive_path": archive_path, "member": name,
                                    "kind": entry["type"],
                                    "linkname": _sanitize_member_name(str(member.linkname or ""))},
                    ))
                if special:
                    entry["special"] = True
                    budget.add_finding(_finding(
                        "archive_special_file", "archive", "medium",
                        "TAR member is a device, FIFO or other special file",
                        evidence=_sanitize_member_name(raw_name), source="archive_metadata", method="tar_member_type",
                        archive_path=archive_path, member=name,
                        provenance={"kind": "observed", "method": "tar_member_type",
                                    "archive_path": archive_path, "member": name},
                    ))
                if not is_dir and size:
                    budget.declared_expanded += size
                    if budget.declared_expanded > ARCHIVE_MAX_EXPANDED_BYTES:
                        budget.truncated = True
                        budget.add_reason(f"archive declared expanded size exceeds {ARCHIVE_MAX_EXPANDED_BYTES} bytes")
                budget.entries.append(entry)
                if is_dir or is_symlink or is_hardlink or special:
                    continue
                if size > ARCHIVE_MAX_MEMBER_BYTES:
                    budget.truncated = True
                    entry["skipped"] = "member_size_limit"
                    budget.add_reason(f"TAR member {name} exceeds {ARCHIVE_MAX_MEMBER_BYTES} byte member limit")
                    continue
                if budget.expanded_bytes + size > ARCHIVE_MAX_EXPANDED_BYTES:
                    budget.truncated = True
                    budget.bomb_suspected = True
                    entry["skipped"] = "expanded_size_limit"
                    budget.add_reason(f"TAR expanded size limit {ARCHIVE_MAX_EXPANDED_BYTES} reached before {name}")
                    continue
                file_handle = tf.extractfile(member)
                if file_handle is None:
                    entry["skipped"] = "unreadable"
                    budget.truncated = True
                    budget.add_reason(f"TAR member {name} has no readable data stream")
                    continue
                with file_handle:
                    data = file_handle.read(size + 1)
                full_read = len(data) == size
                if len(data) > size:
                    data = data[:size]
                if not full_read:
                    budget.truncated = True
                    entry["truncated"] = True
                    budget.add_reason(f"TAR member {name} ended early ({len(data)} of {size} bytes)")
                budget.expanded_bytes += len(data)
                if full_read:
                    entry["sha256"] = hashlib.sha256(data).hexdigest()
                entry["analyzed"] = True
                analysis = _member_scan(
                    budget, data, name, depth, archive_path, source_label="archive_member_string"
                )
                entry["analysis"] = analysis
                if analysis.get("nested"):
                    entry["nested"] = analysis["nested"]
                    entry["type"] = "nested_archive"
        except (tarfile.TarError, EOFError, OSError, ValueError, RuntimeError) as exc:
            budget.malformed = True
            budget.truncated = True
            budget.add_reason(f"malformed TAR data: {type(exc).__name__}: {exc}")
    summary["entries_listed"] = len(budget.entries) - start_entries
    summary["status"] = "partial" if budget.truncated or budget.malformed else "complete"
    return summary


def _inspect_archive(
    data: bytes,
    filename: str,
    fmt: str,
    depth: int,
    budget: _ArchiveBudget,
    archive_path: str = "",
) -> Dict[str, Any]:
    if fmt == "zip":
        return _inspect_zip_content(data, filename, depth, budget, archive_path)
    if fmt == "tar":
        return _inspect_tar_content(data, filename, depth, budget, archive_path)
    if fmt in ("gzip", "bzip2", "xz"):
        dec = _bounded_decompress(data, fmt, ARCHIVE_MAX_EXPANDED_BYTES)
        container: Dict[str, Any] = {
            "format": fmt,
            "compressed_size": dec["compressed_size"],
            "decompressed_size": dec["expanded_size"],
            "ratio": dec["ratio"],
            "truncated": dec["truncated"],
        }
        if dec["error"]:
            budget.malformed = True
            budget.truncated = True
            budget.add_reason(f"malformed {fmt} stream: {dec['error']}")
            container["status"] = "partial"
            return container
        out: bytes = dec["data"]
        ratio = len(out) / max(1, len(data))
        if dec["truncated"] or (len(out) >= ARCHIVE_RATIO_MIN_BYTES and ratio > ARCHIVE_MAX_RATIO):
            budget.truncated = True
            budget.bomb_suspected = True
            budget.add_reason(
                f"{fmt} decompression limit/ratio exceeded (expanded={len(out)} compressed={len(data)} ratio={ratio:.1f})"
            )
            if budget.once(f"{fmt}_ratio_limit"):
                budget.add_finding(_finding(
                    "archive_compression_ratio", "archive", "high",
                    f"{fmt} decompressed size or ratio exceeds the bounded limit (possible compression bomb)",
                    evidence=f"expanded={len(out)} compressed={len(data)} ratio={round(ratio, 3)} limit={ARCHIVE_MAX_RATIO}",
                    source="archive_parser", method=f"{fmt}_ratio_check",
                    archive_path=archive_path,
                    provenance={"kind": "observed", "method": f"{fmt}_ratio_check",
                                "archive_path": archive_path, "ratio": round(ratio, 3),
                                "expanded_bytes": len(out), "limit": ARCHIVE_MAX_RATIO},
                ))
            scan = _scan_printable_strings(
                out[:min(len(out), ARCHIVE_MAX_MEMBER_BYTES)], deadline=budget.deadline,
                source_label=f"{fmt}_stream_string", archive_path=archive_path,
                member=filename or f"{fmt}_stream",
            )
            budget.merge_scan(scan)
            container["status"] = "partial"
            return container
        stripped_name = re.sub(r"(?i)\.(?:tar\.)?(?:gz|gzip|bz2|bzip|xz|tgz)$", "", filename or "")
        if _looks_like_tar(out):
            nested_summary = _inspect_tar_content(out, stripped_name, depth, budget, archive_path)
            merged = dict(nested_summary)
            merged["container"] = {**container, "payload_type": "tar"}
            merged["format"] = f"{fmt}(tar)"
            merged["status"] = "partial" if budget.truncated or budget.malformed else merged.get("status", "complete")
            return merged
        payload_type = detect_file_type(out, stripped_name or filename)
        if payload_type in ("zip", "tar", "gzip", "bzip2", "xz") and depth < ARCHIVE_MAX_DEPTH:
            nested_path = f"{archive_path}!{stripped_name}" if archive_path else stripped_name
            if budget.nested_archives < ARCHIVE_MAX_NESTED:
                budget.nested_archives += 1
                nested = _inspect_archive(out, stripped_name, payload_type, depth + 1, budget, nested_path)
                container.update({"payload_type": payload_type, "nested": nested, "status": nested.get("status", "complete")})
                return container
            budget.truncated = True
            budget.add_reason(f"nested archive depth/limit reached at {nested_path}")
        entry_name = _sanitize_member_name(stripped_name or f"{fmt}_stream")
        entry: Dict[str, Any] = {
            "name": entry_name, "archive_path": archive_path, "size": len(out),
            "compressed_size": len(data), "type": "stream", "member_type": payload_type,
            "sha256": hashlib.sha256(out).hexdigest(), "analyzed": True,
        }
        if budget.entries_seen < ARCHIVE_MAX_ENTRIES:
            budget.entries_seen += 1
            analysis = _member_scan(
                budget, out, entry_name, depth, archive_path, source_label=f"{fmt}_stream_string"
            )
            entry["analysis"] = analysis
            if analysis.get("nested"):
                entry["nested"] = analysis["nested"]
                entry["type"] = "nested_archive"
            budget.entries.append(entry)
        else:
            budget.truncated = True
            budget.add_reason(f"archive entry count capped at {ARCHIVE_MAX_ENTRIES}")
        container.update({
            "payload_type": payload_type, "payload_sha256": entry["sha256"],
            "status": "complete", "entries_listed": 1,
            "note": "single-stream payload fully decompressed within bounds and scanned with bounded strings/IOC",
        })
        return container
    return {"format": fmt, "status": "unsupported"}


def _build_archive_tree(
    entries: List[Dict[str, Any]],
    *,
    archive_status: str,
    archive_verdict: str,
    findings_count: int,
    ioc_count: int,
    member_deep_files: int,
) -> Dict[str, Any]:
    folders: Dict[str, Dict[str, Any]] = {}
    files: List[Dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        raw_path = str(entry.get("name") or "").replace("\\", "/").strip("/")
        if not raw_path:
            continue
        parts = [part for part in raw_path.split("/") if part]
        if not parts:
            continue
        is_dir = entry.get("type") == "dir"
        entry_type = str(entry.get("type") or "file")
        analysis = entry.get("analysis") if isinstance(entry.get("analysis"), dict) else {}
        triage = analysis.get("triage") if isinstance(analysis.get("triage"), dict) else {}
        assessed = bool(triage)
        if triage:
            verdict = str(triage.get("verdict") or "inconclusive")
            score = triage.get("score") if isinstance(triage.get("score"), int) else None
            rules = [str(rule) for rule in (triage.get("rules") or []) if rule][:8]
            member_findings_count = int(triage.get("findings_count") or 0)
            band = triage.get("band")
            max_severity = triage.get("severity")
            member_type = str(triage.get("file_type") or entry.get("member_type") or analysis.get("member_type") or "")
        else:
            if entry.get("skipped") or entry.get("error"):
                verdict = "inconclusive"
            else:
                verdict = "not_assessed"
            score = None
            rules = []
            member_findings_count = 0
            band = None
            max_severity = None
            member_type = str(entry.get("member_type") or analysis.get("member_type") or "")
        if not is_dir:
            files.append({
                "path": raw_path[:512],
                "name": parts[-1][:255],
                "type": entry_type,
                "size": int(entry.get("size") or 0),
                "member_type": member_type[:64],
                "verdict": verdict,
                "score": score,
                "band": band,
                "severity": max_severity,
                "findings_count": member_findings_count,
                "rules": rules,
                "deep_scan": str(analysis.get("deep_scan") or ("skipped" if entry.get("skipped") else "none")),
                "sha256": entry.get("sha256") if isinstance(entry.get("sha256"), str) else None,
                "skipped": str(entry.get("skipped") or "") or None,
                "archive_member_of": str(entry.get("archive_path") or "") or None,
            })
        prefix_parts = parts if is_dir else parts[:-1]
        for index in range(1, len(prefix_parts) + 1):
            folder_path = "/".join(prefix_parts[:index])
            node = folders.get(folder_path)
            if node is None:
                node = {
                    "path": folder_path[:512],
                    "name": prefix_parts[index - 1][:255],
                    "files": 0,
                    "bytes": 0,
                    "members_assessed": 0,
                    "members_with_indicators": 0,
                    "findings_count": 0,
                    "max_member_score": None,
                    "rules": [],
                    "verdict": "not_assessed",
                }
                folders[folder_path] = node
            if not is_dir:
                node["files"] += 1
                node["bytes"] += int(entry.get("size") or 0)
                if assessed:
                    node["members_assessed"] += 1
                node["findings_count"] += member_findings_count
                if score is not None:
                    current = node["max_member_score"]
                    node["max_member_score"] = score if current is None else max(int(current), int(score))
                if verdict == "indicators_observed":
                    node["members_with_indicators"] += 1
                for rule in rules:
                    if rule not in node["rules"] and len(node["rules"]) < 12:
                        node["rules"].append(rule)
    for node in folders.values():
        if node["members_with_indicators"] or node["findings_count"]:
            node["verdict"] = "indicators_observed"
        elif archive_status == "partial":
            node["verdict"] = "inconclusive"
        elif node["members_assessed"] == 0:
            node["verdict"] = "not_assessed"
        else:
            node["verdict"] = "no_indicators_in_declared_checks"
    ordered_folders = sorted(folders.values(), key=lambda item: str(item["path"]))[:ARCHIVE_MAX_FOLDER_NODES]
    max_member_score: Optional[int] = None
    for item in files:
        if isinstance(item.get("score"), int):
            max_member_score = item["score"] if max_member_score is None else max(max_member_score, item["score"])
    root = {
        "path": "",
        "name": "",
        "files": len(files),
        "bytes": sum(int(item.get("size") or 0) for item in files),
        "members_assessed": sum(1 for item in files if item.get("deep_scan") == "format_triage"),
        "members_deep_scanned": int(member_deep_files),
        "members_with_indicators": sum(1 for item in files if item.get("verdict") == "indicators_observed"),
        "findings_count": int(findings_count),
        "iocs_count": int(ioc_count),
        "max_member_score": max_member_score,
        "verdict": archive_verdict,
        "rules": sorted({rule for item in files for rule in (item.get("rules") or [])})[:20],
    }
    return {
        "schema": "kraken.archive_tree.v1",
        "root": root,
        "folders": ordered_folders,
        "files": files[:ARCHIVE_MAX_ENTRIES],
        "members_deep_scanned": int(member_deep_files),
        "members_limited": sum(1 for item in files if item.get("skipped")),
        "limits": {
            "max_folder_nodes": ARCHIVE_MAX_FOLDER_NODES,
            "max_files": ARCHIVE_MAX_ENTRIES,
            "member_deep_max_bytes": ARCHIVE_MEMBER_DEEP_MAX_BYTES,
            "member_deep_max_files": ARCHIVE_MEMBER_DEEP_MAX_FILES,
        },
    }


def _triage_archive_container(raw: bytes, filename: str, file_type: str) -> Dict[str, Any]:
    started = time.monotonic()
    deadline = started + max(0.0, float(ARCHIVE_MAX_SECONDS))
    budget = _ArchiveBudget(deadline)
    summary = _inspect_archive(raw, filename, file_type, 0, budget, "")
    if summary.get("status") == "partial":
        budget.truncated = True
    entries = budget.entries
    iocs = budget.iocs_sorted()
    network_literals = {
        "urls": list(iocs.get("urls") or [])[:50],
        "domains": list(iocs.get("domains") or [])[:50],
        "ips": list(iocs.get("ips") or [])[:50],
    }
    reasons = list(budget.reasons)
    status = "partial" if reasons or budget.truncated or budget.malformed else "complete"
    indicator_count = len(budget.findings) + sum(len(values) for values in iocs.values())
    if indicator_count:
        verdict = "indicators_observed"
        verdict_reason = f"{indicator_count} indicator(s) found in declared {file_type} archive checks"
    elif status == "complete":
        verdict = "no_indicators_in_declared_checks"
        verdict_reason = (
            f"declared bounded {file_type} archive checks found no traversal, symlink, bomb, "
            "literal or network indicator; this is not a benign verdict"
        )
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])
    if verdict == "indicators_observed":
        confidence, confidence_reason = (
            ("medium" if status == "complete" else "low"),
            "observed indicators/archive metadata are static facts; archive is never extracted to disk",
        )
    elif status == "complete":
        confidence, confidence_reason = (
            "medium",
            "bounded archive manifest, safety and member string/IOC checks completed; members were not executed",
        )
    else:
        confidence, confidence_reason = (
            "low", "analysis partial: archive limits, encryption, malformed data or unsupported member scans reduce coverage",
        )
    if status == "partial" and verdict != "indicators_observed":
        next_step = "review archive limits/encrypted/malformed reasons manually; do not treat as benign; use an isolated environment for controlled unpacking if authorized"
    elif verdict == "indicators_observed":
        next_step = "review archive findings/entries and member provenance; use Aegis deep static or an isolated detonator for behaviour; do not unpack untrusted archives on the host"
    else:
        next_step = "no indicators in declared bounded archive checks only; do not treat as benign; dynamic confirmation requires an isolated detonator"
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran", "detail": f"container magic/content check: {file_type}"},
        {"name": "container_structure_scan", "status": "limit" if budget.malformed or budget.truncated else "ran",
         "detail": "bounded container manifest/structure scan without disk extraction"},
        {"name": "archive_safety_checks", "status": "limit" if (budget.encrypted_entries or budget.malformed or any('limit' in item or 'exceeds' in item for item in reasons)) else "ran",
         "detail": "traversal, symlink/hardlink, entry count, member/expanded size, compression ratio, encryption and nesting checks"},
        {"name": "strings_ioc_extract", "status": "limit" if budget.truncated else "ran",
         "detail": "bounded printable-string token/IOC scan of inspected member contents"},
        {"name": "extraction", "status": "skipped", "detail": "archive members are never extracted to disk"},
        {"name": "execution", "status": "skipped", "detail": "archive members are never executed, rendered or opened by their default application"},
    ]
    if budget.nested_archives:
        checks.append({"name": "nested_archive_scan", "status": "limit" if any("nested archive" in item and "limit" in item for item in reasons) else "ran",
                       "detail": f"inspected {budget.nested_archives} nested archive(s) up to depth {ARCHIVE_MAX_DEPTH}"})
    else:
        checks.append({"name": "nested_archive_scan", "status": "skipped", "detail": "no nested archive encountered"})
    if budget.member_deep_files:
        checks.append({
            "name": "member_format_triage",
            "status": "limit" if budget.truncated else "ran",
            "detail": f"bounded format-specific triage on {budget.member_deep_files} small member(s)",
        })
    else:
        checks.append({
            "name": "member_format_triage",
            "status": "skipped",
            "detail": "no small source/document/binary member triaged by a format parser",
        })
    if budget.malformed:
        checks.append({"name": "syntax_consistency", "status": "limit", "detail": "; ".join(reasons[:4])[:240]})
    if any("time budget" in item for item in reasons):
        checks.append({"name": "time_budget", "status": "limit", "detail": f"archive scan stopped at {ARCHIVE_MAX_SECONDS} s budget"})
    archive = {
        "format": file_type,
        "status": status,
        "extracted_to_disk": False,
        "entries": entries[:ARCHIVE_MAX_ENTRIES],
        "entries_seen": len(entries),
        "declared_expanded_bytes": budget.declared_expanded,
        "inspected_bytes": budget.expanded_bytes,
        "nested_archives": budget.nested_archives,
        "encrypted_entries": budget.encrypted_entries,
        "bomb_suspected": budget.bomb_suspected,
        "truncated": budget.truncated,
        "malformed": budget.malformed,
        "reasons": reasons[:12],
        "limits": _archive_limits(),
        "container": summary,
        "member_scan": (
            "bounded printable strings/IOC for all members; up to "
            f"{ARCHIVE_MEMBER_DEEP_MAX_FILES} small members (<= {ARCHIVE_MEMBER_DEEP_MAX_BYTES} bytes) get "
            "format-specific code/format triage; nested archives inspected up to depth 2"
        ),
        "member_deep_analyses": budget.member_deep_files,
        "iocs": iocs,
    }
    archive["folder_tree"] = _build_archive_tree(
        entries,
        archive_status=status,
        archive_verdict=verdict,
        findings_count=len(budget.findings),
        ioc_count=sum(len(values) for values in iocs.values()),
        member_deep_files=budget.member_deep_files,
    )
    archive["max_member_score"] = archive["folder_tree"]["root"]["max_member_score"]
    structure = {
        "format": file_type,
        "container": summary,
        "entries_count": len(entries),
        "malformed": budget.malformed,
        "truncated": budget.truncated,
        "reasons": reasons[:8],
    }
    unknowns = [
        "archive members are never extracted to disk or executed in the Kraken process",
        "all members get bounded printable strings/IOC scans; only small source/document/binary members (capped count and size) get format-specific triage, and no member is disassembled or executed",
        "encrypted, malformed, over-limit or too-deeply nested content may not be fully inspected",
        "decompressed single-stream payloads without a TAR/ZIP structure use the same bounded member checks",
    ]
    parser = _parser_info(
        file_type, specific=True, name=f"kraken-{file_type}-archive-parser",
        note=f"bounded {file_type} container inspection; no disk extraction or execution",
    )
    limits = _archive_limits()
    return _build_result(
        file_type=file_type, language=file_type, parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=budget.findings, unknowns=unknowns, next_step=next_step,
        provenance_method=f"bounded_{file_type}_archive_parser", reasons=reasons,
        network_literals=network_literals,
        network_references=budget.network_references[:MAX_NETWORK_REFERENCES],
        structure=structure, iocs=iocs, archive=archive,
    )


def _triage_source(raw: bytes, filename: str, file_type: str, indicators: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    language = SOURCE_LANGUAGE_BY_TYPE.get(file_type, "text")
    if language in ("c", "cpp"):
        return _triage_c_source(raw, filename, file_type)
    if language in STRUCTURED_SOURCE_LANGUAGES:
        return static_formats_extra.triage_structured_source(raw, filename, file_type)
    if file_type in GENERIC_SOURCE_TYPES:
        return _triage_generic_source(raw, filename, file_type, indicators)
    return _triage_language_source(raw, filename, file_type)


def _triage_c_source(raw: bytes, filename: str, file_type: str) -> Dict[str, Any]:
    started = time.monotonic()
    deadline = started + max(0.0, float(SOURCE_MAX_SECONDS))
    truncated_bytes = len(raw) > SOURCE_MAX_BYTES
    sample = raw[:SOURCE_MAX_BYTES]
    text = sample.decode("utf-8", errors="replace")
    all_lines = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
    truncated_lines = all_lines > SOURCE_MAX_LINES
    if truncated_lines:
        text = "\n".join(text.splitlines()[:SOURCE_MAX_LINES])
    lines = text.splitlines()
    starts = _line_starts(text)
    scan = _scan_c(text, deadline)
    masked = scan["masked"]
    literals = scan["literals"]
    malformed: List[str] = []
    unknowns = [
        "preprocessor macros and includes are not expanded",
        "compilation, linking and execution are not performed",
        "string literals and comments are not interpreted as behaviour",
    ]
    if scan["errors"]:
        for error in scan["errors"]:
            if error not in malformed:
                malformed.append(error)
    if "\x00" in text:
        unknowns.append("null bytes present in decoded source")
        malformed.append("null bytes present in decoded source")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        unknowns.append("UTF-16 byte order mark detected; only UTF-8/ASCII sources are in declared checks")
        malformed.append("UTF-16 byte order mark detected; only UTF-8/ASCII sources are in declared checks")
    replacement = text.count("\ufffd")
    if replacement:
        unknowns.append(f"{replacement} invalid UTF-8 byte(s) replaced during decode")
        malformed.append(f"{replacement} invalid UTF-8 byte(s) replaced during decode")

    open_braces = masked.count("{")
    close_braces = masked.count("}")
    if open_braces != close_braces:
        malformed.append(f"unbalanced braces: {open_braces} open / {close_braces} close")
    open_parens = masked.count("(")
    close_parens = masked.count(")")
    if open_parens != close_parens:
        malformed.append(f"unbalanced parentheses: {open_parens} open / {close_parens} close")
    if not text.strip():
        malformed.append("source has no non-whitespace content")

    findings: List[Dict[str, Any]] = []
    seen_rules: set[tuple[str, int]] = set()
    timed_out = bool(scan["timed_out"])
    findings_truncated = False
    for rule, category, severity, description, pattern in _RISK_RULES:
        if timed_out or len(findings) >= MAX_FINDINGS:
            break
        for match in pattern.finditer(masked):
            if time.monotonic() > deadline:
                timed_out = True
                break
            line_no, column = _position(starts, match.start())
            key = (rule, line_no)
            if key in seen_rules:
                continue
            seen_rules.add(key)
            source_line = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""
            findings.append({
                "rule": rule,
                "category": category,
                "severity": severity,
                "line": line_no,
                "column": column,
                "offset": int(match.start()),
                "end_offset": int(match.end()),
                "evidence": source_line[:EVIDENCE_MAX_CHARS],
                "description": description,
                "source": "code",
                "provenance": {
                    "kind": "observed",
                    "method": "lexical_regex",
                    "rule": rule,
                    "line": line_no,
                    "column": column,
                    "offset": int(match.start()),
                },
            })
            if len(findings) >= MAX_FINDINGS:
                findings_truncated = True
                break
        if timed_out or findings_truncated:
            break

    literal_count = 0
    for literal in literals:
        if literal_count >= MAX_LITERALS or len(findings) >= MAX_FINDINGS or timed_out:
            break
        literal_count += 1
        value = literal["value"]
        suspicious = _SUSPICIOUS_LITERAL.search(value)
        if not suspicious:
            continue
        global_offset = int(literal["content_offset"]) + suspicious.start()
        line_no, column = _position(starts, global_offset)
        key = ("suspicious_literal", line_no)
        if key in seen_rules:
            continue
        seen_rules.add(key)
        source_line = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""
        findings.append({
            "rule": "suspicious_literal",
            "category": "indicator",
            "severity": "high",
            "line": line_no,
            "column": column,
            "offset": global_offset,
            "end_offset": int(literal["content_offset"]) + suspicious.end(),
            "evidence": source_line[:EVIDENCE_MAX_CHARS],
            "description": f"Suspicious token in string literal: {suspicious.group(0)[:60]}",
            "source": "string_literal",
            "provenance": {
                "kind": "observed",
                "method": "literal_token_regex",
                "rule": "suspicious_literal",
                "line": line_no,
                "column": column,
                "offset": global_offset,
            },
        })
        if len(findings) >= MAX_FINDINGS:
            findings_truncated = True

    includes: List[str] = []
    include_references: List[Dict[str, Any]] = []
    masked_lines = masked.splitlines()
    for line_no, line in enumerate(lines, start=1):
        if len(includes) >= MAX_STRUCTURE_ITEMS:
            break
        masked_line = masked_lines[line_no - 1] if line_no <= len(masked_lines) else ""
        if not masked_line.lstrip().startswith("#"):
            continue
        include = _INCLUDE_LINE.match(line)
        if not include:
            continue
        target = include.group(1)
        column = line.find(target) + 1 if target in line else 1
        offset = starts[line_no - 1] + max(0, column - 1)
        include_references.append({
            "name": target, "line": line_no, "column": column, "offset": int(offset),
        })
        if target not in includes:
            includes.append(target)

    functions: List[Dict[str, Any]] = []
    function_names: set[str] = set()
    structure_truncated = False
    for match in _FUNCTION_DEF.finditer(masked):
        if time.monotonic() > deadline:
            timed_out = True
            break
        name = match.group(1)
        if name in _C_KEYWORDS or name in function_names:
            continue
        function_names.add(name)
        line_no, column = _position(starts, match.start())
        functions.append({
            "name": name, "line": line_no, "column": column,
            "offset": int(match.start()),
        })
        if len(functions) >= MAX_STRUCTURE_ITEMS:
            structure_truncated = True
            break

    classes: List[Dict[str, Any]] = []
    class_names: set[str] = set()
    for match in _CLASS_DEF.finditer(masked):
        if time.monotonic() > deadline:
            timed_out = True
            break
        name = match.group(1)
        if name in class_names:
            continue
        class_names.add(name)
        line_no, column = _position(starts, match.start())
        classes.append({
            "name": name, "line": line_no, "column": column,
            "offset": int(match.start()),
        })
        if len(classes) >= MAX_STRUCTURE_ITEMS:
            structure_truncated = True
            break

    # Network literals are read from string literal contents only: a method
    # call such as ``calc.add`` in code must not be mistaken for a domain.
    network_literals: Dict[str, List[str]] = {"urls": [], "domains": [], "ips": []}
    network_references: List[Dict[str, Any]] = []
    network_truncated = False
    seen_network: Dict[str, set[str]] = {"urls": set(), "domains": set(), "ips": set()}

    def add_network(kind: str, value: str, global_offset: int, end_offset: int) -> None:
        nonlocal network_truncated
        if value in seen_network[kind]:
            return
        seen_network[kind].add(value)
        if len(network_literals[kind]) >= 50:
            network_truncated = True
            return
        network_literals[kind].append(value)
        if len(network_references) < MAX_NETWORK_REFERENCES:
            line_no, column = _position(starts, global_offset)
            network_references.append({
                "type": kind[:-1] if kind.endswith("s") else kind,
                "value": value,
                "line": line_no,
                "column": column,
                "offset": int(global_offset),
                "end_offset": int(end_offset),
                "provenance": "string_literal",
            })
        else:
            network_truncated = True

    for literal in literals:
        if timed_out:
            break
        value = literal["value"]
        base = int(literal["content_offset"])
        for match in _URL.finditer(value):
            add_network("urls", match.group(0)[:512], base + match.start(), base + match.end())
        for match in _DOMAIN.finditer(value):
            domain = match.group(0)
            if is_likely_file_domain(domain):
                continue
            add_network("domains", domain[:255], base + match.start(), base + match.end())
        for match in _IP.finditer(value):
            ip_value = match.group(0)
            if not _is_plausible_ip_literal(ip_value):
                continue
            add_network("ips", ip_value, base + match.start(), base + match.end())

    reasons: List[str] = []
    if truncated_bytes:
        reasons.append(f"source truncated at {SOURCE_MAX_BYTES} bytes")
    if truncated_lines:
        reasons.append(f"source truncated at {SOURCE_MAX_LINES} lines")
    if timed_out:
        reasons.append(f"source scan exceeded {SOURCE_MAX_SECONDS} s time budget")
    if findings_truncated:
        reasons.append(f"finding output capped at {MAX_FINDINGS}")
    if scan["literal_scan_truncated"] or len(literals) > MAX_LITERALS:
        reasons.append(f"string literal scan capped at {MAX_LITERALS_SCANNED} literals / {MAX_LITERALS} suspicious checks")
    if network_truncated:
        reasons.append("network literal output capped")
    if structure_truncated:
        reasons.append(f"structure output capped at {MAX_STRUCTURE_ITEMS} items")
    for reason in malformed:
        if reason not in reasons:
            reasons.append(reason)

    status = "partial" if reasons else "complete"
    indicator_count = len(findings) + sum(len(v) for v in network_literals.values())
    if indicator_count:
        verdict = "indicators_observed"
        verdict_reason = f"{indicator_count} indicator(s) found in declared checks"
    elif status == "complete":
        verdict = "no_indicators_in_declared_checks"
        verdict_reason = (
            "declared static checks found no suspicious API, literal or network "
            "indicator; this is not a benign verdict"
        )
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])

    if verdict == "indicators_observed":
        confidence, confidence_reason = (
            ("medium" if status == "complete" else "low"),
            "observed indicators are static facts; behaviour is not executed",
        )
    elif status == "complete":
        confidence, confidence_reason = (
            "medium",
            "bounded source checks completed; no dynamic behaviour observed",
        )
    else:
        confidence, confidence_reason = (
            "low",
            "analysis incomplete; result cannot cover the whole source",
        )

    if status == "partial" and verdict != "indicators_observed":
        next_step = "review the truncated/malformed source manually or re-upload a complete text source; do not treat as benign"
    elif verdict == "indicators_observed":
        next_step = "review findings with line references; use Aegis deep static or an isolated detonator to confirm behaviour"
    else:
        next_step = "no indicators in the declared static checks only; do not treat as benign; dynamic confirmation requires Aegis deep static or an isolated detonator"

    checks = _source_checks(truncated=truncated_bytes or truncated_lines, malformed=malformed, timed_out=timed_out)[:MAX_CHECKS]
    limits = _limits()
    summary = _summary_block(
        checks=checks,
        verdict_reason=verdict_reason,
        findings_count=len(findings),
        network_count=sum(len(v) for v in network_literals.values()),
        limits=limits,
    )
    language = "cpp" if file_type.startswith("source_cpp") else "c"
    parser = _parser_info(
        language, specific=True, name="kraken-c-lexical",
        note="bounded C/C++ lexical scan; no preprocessor, compilation or execution",
    )
    risk = _risk_block(
        findings=findings[:MAX_FINDINGS], status=status, verdict=verdict,
        checks=checks, reasons=reasons,
        network_count=sum(len(v) for v in network_literals.values()),
    )
    capped_findings = findings[:MAX_FINDINGS]
    rule_names = sorted({
        str(item.get("rule")) for item in capped_findings
        if isinstance(item, dict) and item.get("rule")
    })
    return {
        "tool": {"name": TOOL_NAME, "version": "K4"},
        "engine": _engine(),
        "file_type": file_type,
        "language": language,
        "parser": parser,
        "status": status,
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "confidence": confidence,
        "confidence_reason": confidence_reason,
        "risk": risk,
        "risk_score": risk["score"],
        "risk_status": risk["status"],
        "risk_band": risk.get("band"),
        "status_reason": "; ".join(str(item) for item in reasons[:6])[:EVIDENCE_MAX_CHARS],
        "coverage": {
            "formats": [file_type],
            "parser": parser,
            "checks": checks,
            "limits": limits,
            "status_is_separate_from_verdict": True,
        },
        "limits": limits,
        "indicators": {
            "findings_count": len(capped_findings),
            "rules": rule_names,
            "network_literals_count": sum(len(v) for v in network_literals.values()),
            "iocs_counts": {},
        },
        "findings": capped_findings,
        "network_literals": network_literals,
        "network_literal_references": network_references[:MAX_NETWORK_REFERENCES],
        "structure": {
            "language": language,
            "includes": includes,
            "include_references": include_references[:MAX_STRUCTURE_ITEMS],
            "functions": functions[:MAX_STRUCTURE_ITEMS],
            "classes": classes[:MAX_STRUCTURE_ITEMS],
            "line_count": all_lines,
            "truncated": truncated_bytes or truncated_lines,
            "malformed": malformed[:8],
        },
        "summary": summary,
        "provenance": _provenance_block(method="bounded_lexical_scan"),
        "unknowns": unknowns,
        "next_step": next_step,
        "error": None,
    }


def _has_iocs(indicators: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(indicators, dict):
        return False
    return any(isinstance(values, list) and values for values in indicators.values())


def capability_summary() -> Dict[str, Any]:
    """Machine-readable coverage contract for the Kraken static engine.

    Exposed by ``GET /api/v1/ops/analysis-capabilities`` so the UI and API
    consumers can state what the engine actually checks and what it does not
    run, independently of any verdict wording.
    """
    complete_formats = [
        "text", "source_c", "source_c_header", "source_cpp", "source_cpp_header",
        "source_python", "source_javascript", "source_typescript", "source_shell",
        "source_powershell", "source_html", "source_json", "source_yaml", "source_xml",
        "source_css", "source_sql", "source_batch", "source_config",
        "pe", "elf", "macho", "pdf", "ole", "zip", "tar", "gzip", "bzip2", "xz",
    ]
    partial_formats = ["7z", "binary", "rar"]
    archive_checks = ["container_structure_scan", "archive_safety_checks", "nested_archive_scan", "strings_ioc_extract", "member_format_triage"]
    formats: List[Dict[str, Any]] = [
        {"format": "text", "status": "supported", "fields": ["iocs", "structure.line_count"],
         "checks": ["language_detection", "strings_ioc_extract"], "limits": ["max_source_bytes", "max_strings", "ioc_scan_bytes"],
         "tests": ["tests/unit/test_static_cpp.py"]},
        {"format": "source_c/source_cpp (incl. headers)", "status": "supported",
         "fields": ["language", "parser.kind=specific", "structure.includes", "structure.functions", "structure.classes", "findings", "network_literals", "risk"],
         "checks": ["c_structure_scan", "risky_api_scan", "string_literal_scan"],
         "limits": ["max_source_bytes", "max_source_lines", "max_source_seconds", "max_string_literals_scanned"],
         "tests": ["tests/unit/test_static_cpp.py"]},
        {"format": "source_python/javascript/typescript/shell/powershell/html", "status": "supported",
         "fields": ["language", "parser.kind=specific", "structure", "findings", "network_literals", "risk"],
         "checks": ["language_detection", "language_structure_scan", "risky_api_scan", "string_literal_scan"],
         "limits": ["max_source_bytes", "max_source_lines", "max_source_seconds", "max_string_literals_scanned"],
         "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "source_json/yaml/xml/css/sql/batch/config", "status": "supported",
         "fields": ["language", "parser.kind=specific", "structure", "findings", "network_literals", "risk"],
         "checks": ["language_detection", "format_parse", "structured_rule_scan", "strings_ioc_extract"],
         "limits": ["max_source_bytes", "max_source_lines", "max_source_seconds", "max_structured_nodes", "max_string_literals_scanned"],
         "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "pe", "status": "supported",
         "fields": ["pe_format", "metadata", "sections", "directories", "imports", "strings", "findings", "risk"],
         "checks": ["pe_header_parse", "pe_section_scan", "pe_import_scan", "strings_ioc_extract"],
         "limits": ["max_pe_sections", "max_imports", "max_binary_seconds", "ioc_scan_bytes"],
         "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "elf", "status": "supported",
         "fields": ["metadata", "interpreter", "segments", "sections", "libraries", "strings", "findings", "risk"],
         "checks": ["elf_header_parse", "elf_segment_scan", "elf_section_scan", "elf_dynamic_scan", "strings_ioc_extract"],
         "limits": ["max_elf_segments", "max_elf_sections", "max_binary_seconds", "ioc_scan_bytes"],
         "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "macho", "status": "supported",
         "fields": ["metadata", "segments", "libraries", "rpaths", "interpreter", "code_signature", "findings", "risk"],
         "checks": ["macho_header_parse", "macho_load_command_scan", "macho_segment_scan", "strings_ioc_extract"],
         "limits": ["max_macho_commands", "max_macho_libraries", "max_macho_segments", "max_binary_seconds", "ioc_scan_bytes"],
         "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "zip", "status": "supported",
         "fields": ["archive.entries", "archive.folder_tree", "archive.member_deep_analyses", "archive.max_member_score", "archive.encrypted_entries", "archive.bomb_suspected", "archive.nested_archives", "archive.iocs", "findings"],
         "checks": archive_checks, "limits": ["max_archive_entries", "max_archive_depth", "max_archive_member_bytes", "max_archive_expanded_bytes", "max_archive_compression_ratio", "max_archive_seconds"],
         "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "tar", "status": "supported",
         "fields": ["archive.entries", "archive.folder_tree", "archive.member_deep_analyses", "archive.max_member_score", "archive.nested_archives", "archive.iocs", "findings"],
         "checks": archive_checks, "limits": ["max_archive_entries", "max_archive_depth", "max_archive_member_bytes", "max_archive_expanded_bytes", "max_archive_seconds"],
         "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "gzip/bzip2/xz", "status": "supported",
         "fields": ["archive.container", "archive.entries", "archive.iocs"],
         "checks": ["container_structure_scan", "archive_safety_checks", "strings_ioc_extract", "nested_archive_scan"],
         "limits": ["max_archive_expanded_bytes", "max_archive_compression_ratio", "max_archive_member_bytes", "max_archive_seconds"],
         "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "ooxml (docx/xlsx/pptx)", "status": "supported",
         "fields": ["archive.container.ooxml", "archive.entries", "findings", "risk"],
         "checks": ["container_structure_scan", "ooxml_macro_scan", "strings_ioc_extract"],
         "limits": ["max_archive_entries", "max_archive_member_bytes", "max_archive_expanded_bytes", "max_archive_seconds"],
         "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "pdf", "status": "supported",
         "fields": ["structure.pages", "structure.encrypted", "structure.javascript", "structure.open_action", "findings", "network_literals", "risk"],
         "checks": ["pdf_structure_parse", "pdf_object_scan", "pdf_keyword_scan", "strings_ioc_extract"],
         "limits": ["max_pdf_bytes", "max_pdf_pages", "max_strings", "ioc_scan_bytes"],
         "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "ole", "status": "supported",
         "fields": ["structure.streams", "structure.vba_project", "structure.embedded_objects", "findings", "network_literals", "risk"],
         "checks": ["ole_structure_parse", "ole_stream_scan", "ole_vba_scan", "strings_ioc_extract"],
         "limits": ["max_ole_bytes", "max_ole_streams", "max_strings", "ioc_scan_bytes"],
         "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "7z", "status": "partial",
         "fields": ["structure.header_valid", "structure.start_header_crc", "iocs", "findings"],
         "checks": ["7z_header_verify", "strings_ioc_extract"],
         "limits": ["ioc_scan_bytes", "max_strings"], "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "rar", "status": "partial",
         "fields": ["archive.entries", "archive.encrypted_entries", "findings", "risk"],
         "checks": ["rar_header_parse", "archive_safety_checks"],
         "limits": ["max_archive_entries", "max_strings"], "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "binary", "status": "partial",
         "fields": ["iocs", "structure.format"],
         "checks": ["format_detection", "strings_ioc_extract"],
         "limits": ["ioc_scan_bytes", "max_strings"], "tests": ["tests/unit/test_static_formats.py"]},
        {"format": "empty", "status": "unsupported", "fields": [],
         "checks": ["format_detection"], "limits": [], "tests": ["tests/unit/test_static_cpp.py"]},
    ]
    limits = _limits()
    limits.update({
        "max_binary_seconds": BINARY_MAX_SECONDS,
        "max_pe_sections": BINARY_MAX_SECTIONS,
        "max_elf_segments": BINARY_MAX_SEGMENTS,
        "max_elf_sections": BINARY_MAX_SECTIONS,
        "max_imports": BINARY_MAX_IMPORTS,
        "max_strings": BINARY_MAX_STRINGS,
        "ioc_scan_bytes": BINARY_STRINGS_SCAN_BYTES,
        "max_archive_entries": ARCHIVE_MAX_ENTRIES,
        "max_archive_depth": ARCHIVE_MAX_DEPTH,
        "max_nested_archives": ARCHIVE_MAX_NESTED,
        "max_archive_member_bytes": ARCHIVE_MAX_MEMBER_BYTES,
        "max_archive_expanded_bytes": ARCHIVE_MAX_EXPANDED_BYTES,
        "max_archive_compression_ratio": ARCHIVE_MAX_RATIO,
        "compression_ratio_min_bytes": ARCHIVE_RATIO_MIN_BYTES,
        "max_archive_seconds": ARCHIVE_MAX_SECONDS,
        "max_archive_member_deep_bytes": ARCHIVE_MEMBER_DEEP_MAX_BYTES,
        "max_archive_member_deep_files": ARCHIVE_MEMBER_DEEP_MAX_FILES,
        "max_archive_folder_nodes": ARCHIVE_MAX_FOLDER_NODES,
        "max_structured_nodes": STRUCTURED_MAX_NODES,
        "max_structured_depth": STRUCTURED_MAX_DEPTH,
        "max_structured_aliases": STRUCTURED_MAX_ALIASES,
        "max_pdf_bytes": PDF_MAX_BYTES,
        "max_pdf_pages": PDF_MAX_PAGES,
        "max_ole_bytes": OLE_MAX_BYTES,
        "max_ole_streams": OLE_MAX_STREAMS,
        "max_rar_entries": RAR_MAX_ENTRIES,
        "max_macho_commands": MACHO_MAX_COMMANDS,
        "max_macho_libraries": MACHO_MAX_LIBRARIES,
        "max_macho_segments": MACHO_MAX_SEGMENTS,
    })
    return {
        "engine": _engine(),
        "complete": complete_formats,
        "partial_strings_only": partial_formats,
        "unsupported": ["empty"],
        "source_extensions": sorted(SOURCE_EXTENSIONS),
        "checks": [
            "format_detection", "language_detection", "c_structure_scan",
            "language_structure_scan", "risky_api_scan", "string_literal_scan",
            "format_parse", "structured_rule_scan",
            "pe_header_parse", "pe_section_scan", "pe_import_scan",
            "elf_header_parse", "elf_segment_scan", "elf_section_scan", "elf_dynamic_scan",
            "macho_header_parse", "macho_load_command_scan", "macho_segment_scan",
            "container_structure_scan", "archive_safety_checks", "nested_archive_scan",
            "ooxml_macro_scan", "rar_header_parse", "7z_header_verify",
            "pdf_structure_parse", "pdf_object_scan", "pdf_keyword_scan",
            "ole_structure_parse", "ole_stream_scan", "ole_vba_scan",
            "member_format_triage", "eicar_test_string_scan",
            "strings_ioc_extract", "language_specific_scan",
        ],
        "skipped": [
            "preprocessor_expansion", "compilation", "execution", "rendering",
            "extraction", "disassembly", "sandbox_detonation",
            "7z_entry_decompression", "rar_entry_decompression",
        ],
        "limits": limits,
        "formats": formats,
        "risk_methodology": {
            "id": RISK_METHODOLOGY_ID, "version": RISK_METHODOLOGY_VERSION,
            "experimental": True, "labeled_corpus": False,
            "severity_weights": dict(RISK_SEVERITY_WEIGHTS),
            "category_spread_weight": RISK_CATEGORY_SPREAD_WEIGHT,
            "category_spread_cap": RISK_CATEGORY_SPREAD_CAP,
            "network_literal_weight": RISK_NETWORK_WEIGHT,
            "network_literal_cap": RISK_NETWORK_CAP,
            "bands": [dict(item) for item in RISK_BANDS],
            "formula": (
                "min(100, sum(weight_of_unique_finding_rule_by_highest_severity) "
                "+ min(category_spread_cap, max(0, distinct_categories - 1) * category_spread_weight) "
                "+ min(network_literal_cap, max(ioc_count, network_count) * network_literal_weight))"
            ),
            "not_assessed_when_no_indicators": True,
        },
        "statuses": ["complete", "partial", "unsupported", "error"],
        "judgments": [
            "indicators_observed",
            "no_indicators_in_declared_checks",
            "inconclusive",
        ],
        "verdict_note": (
            "technical judgment from the declared static checks; not an "
            "antivirus verdict; not an antivirus product"
        ),
    }


def _sample_is_binaryish(raw: bytes) -> bool:
    sample = raw[:4096]
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    printable = sum(1 for byte in sample if byte in (9, 10, 13) or 32 <= byte < 127)
    return printable / len(sample) < 0.85


def _looks_like_fat_macho(raw: bytes) -> bool:
    if len(raw) < 8:
        return False
    architectures = struct.unpack_from(">I", raw, 4)[0]
    if not (1 <= architectures <= 16) or len(raw) < 8 + architectures * 20:
        return False
    for index in range(architectures):
        _cputype, _subtype, offset, size, _align = struct.unpack_from(">IIIII", raw, 8 + index * 20)
        if offset < 8 or size <= 0 or offset + size > len(raw):
            return False
    return True


def detect_file_type(raw: bytes, filename: str) -> str:
    """Content-first file type detection with extension fallback.

    Binary magic signatures win over extensions.  Strong source markers or a
    shebang/HTML declaration can override a missing or different extension;
    otherwise the declared extension category is used.  UTF-16 source files
    with a source extension stay in the source path so malformed encoding is
    explained instead of being treated as opaque binary.
    """
    if not raw:
        return "empty"
    ext = _extension(filename)
    if raw[:2] == b"MZ":
        pe_match = False
        if len(raw) >= 64:
            try:
                pe_offset = struct.unpack_from("<I", raw, 0x3C)[0]
                if 0 < pe_offset < len(raw) - 4 and raw[pe_offset:pe_offset + 4] == b"PE\x00\x00":
                    pe_match = True
            except struct.error:
                pe_match = False
        if pe_match or ext in (".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl") or _sample_is_binaryish(raw):
            return "pe"
    if raw[:4] == b"\x7fELF":
        return "elf"
    if raw[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if raw[:2] == b"\x1f\x8b":
        return "gzip"
    if raw[:3] == b"BZh":
        return "bzip2"
    if raw[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if raw[:6] == b"7z\xbc\xaf'\x1c":
        return "7z"
    if raw[:4] == b"Rar!":
        return "rar"
    if raw[:5] == b"%PDF-":
        return "pdf"
    if raw[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if raw[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        return "macho"
    if raw[:4] == b"\xca\xfe\xba\xbe" and _looks_like_fat_macho(raw):
        return "macho"
    if _looks_like_tar(raw):
        return "tar"
    utf16_bom = raw[:2] in (b"\xff\xfe", b"\xfe\xff")
    if not utf16_bom:
        sample_text = raw[:65536].decode("utf-8", errors="replace")
        content_lang = _detect_source_language_from_content(raw, sample_text)
        if content_lang:
            ext_type = SOURCE_EXTENSIONS.get(ext)
            ext_lang = SOURCE_LANGUAGE_BY_TYPE.get(ext_type) if ext_type else None
            if ext_type and (
                ext_lang == content_lang
                or {ext_lang, content_lang} <= {"c", "cpp"}
                or (ext_lang == "typescript" and content_lang == "javascript")
            ):
                return ext_type
            return LANGUAGE_SOURCE_TYPE.get(content_lang, "text")
    ext_type = SOURCE_EXTENSIONS.get(ext)
    if ext_type:
        return ext_type
    if ext in TEXT_EXTENSIONS:
        return "text"
    if ext in ARCHIVE_EXT_TYPES:
        return ARCHIVE_EXT_TYPES[ext]
    if ext == ".pdf":
        return "pdf"
    if ext in (".doc", ".xls", ".ppt", ".docm", ".xlsm", ".pptm"):
        return "ole"
    if ext in (".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl"):
        return "pe"
    if ext in (".elf",):
        return "elf"
    if ext in (".dylib", ".macho", ".bundle"):
        return "macho"
    if utf16_bom:
        return "binary"
    sample = raw[:4096]
    printable = sum(1 for byte in sample if byte in (9, 10, 13) or 32 <= byte < 127)
    if len(sample) and printable / len(sample) >= 0.9:
        return "text"
    return "binary"


def make_error_report(
    message: str,
    *,
    filename: str = "",
    file_type: str = "binary",
    sha256: str = "",
    size: int = 0,
) -> Dict[str, Any]:
    """Structured engine-error report; judgment is always ``inconclusive``."""
    error_text = str(message or "static triage error")[:EVIDENCE_MAX_CHARS]
    limits = _limits()
    checks = [
        {"name": "format_detection", "status": "ran" if file_type else "limit",
         "detail": "file type known before the engine error" if file_type else "file type not determined"},
        {"name": "static_engine", "status": "limit", "detail": error_text},
        {"name": "preprocessor_expansion", "status": "skipped",
         "detail": "macros and #include targets are not resolved"},
        {"name": "compilation", "status": "skipped", "detail": "source is never compiled or linked"},
        {"name": "execution", "status": "skipped", "detail": "sample is never executed or rendered"},
    ]
    checks = checks[:MAX_CHECKS]
    summary = _summary_block(
        checks=checks,
        verdict_reason=f"static triage error: {error_text}",
        findings_count=0,
        network_count=0,
        limits=limits,
    )
    language = SOURCE_LANGUAGE_BY_TYPE.get(file_type, file_type or "unknown")
    parser = _parser_info(language, specific=False, name="kraken-static-error", note="static engine error before completion")
    risk = _risk_block(
        findings=[], status="error", verdict="inconclusive", checks=checks, reasons=[error_text]
    )
    return {
        "tool": {"name": TOOL_NAME, "version": "K4"},
        "engine": _engine(),
        "file_type": file_type,
        "language": language,
        "parser": parser,
        "status": "error",
        "verdict": "inconclusive",
        "verdict_reason": f"static triage error: {error_text}",
        "confidence": "low",
        "confidence_reason": "static engine error; no conclusion can be drawn",
        "risk": risk,
        "risk_score": risk["score"],
        "risk_status": risk["status"],
        "risk_band": risk.get("band"),
        "status_reason": error_text,
        "coverage": {"formats": [file_type], "parser": parser, "checks": checks, "limits": limits,
                     "status_is_separate_from_verdict": True},
        "limits": limits,
        "indicators": {
            "findings_count": 0, "rules": [], "network_literals_count": 0,
            "iocs_counts": {"ips": 0, "domains": 0, "urls": 0, "sha256": 0, "emails": 0},
        },
        "findings": [],
        "network_literals": {"urls": [], "domains": [], "ips": []},
        "network_literal_references": [],
        "structure": {},
        "summary": summary,
        "provenance": _provenance_block(method="engine_error"),
        "unknowns": ["static engine error; no conclusion can be drawn"],
        "next_step": "static engine error: do not treat as benign; retry or inspect the source manually",
        "error": error_text,
        "sha256": sha256,
        "size": int(size or 0),
    }


def _triage_other(
    raw: bytes,
    filename: str,
    file_type: str,
    indicators: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    indicator_source = indicators if isinstance(indicators, dict) else {}
    ioc_count = sum(
        len(values) for values in indicator_source.values() if isinstance(values, list)
    )
    has_iocs = _has_iocs(indicator_source)
    network_literals = {
        "urls": list(indicator_source.get("urls") or [])[:50],
        "domains": list(indicator_source.get("domains") or [])[:50],
        "ips": list(indicator_source.get("ips") or [])[:50],
    }
    limits = {
        "max_findings": MAX_FINDINGS,
        "max_source_bytes": SOURCE_MAX_BYTES,
        "max_source_lines": SOURCE_MAX_LINES,
        "max_strings": BINARY_MAX_STRINGS,
        "ioc_scan_bytes": BINARY_STRINGS_SCAN_BYTES,
    }
    findings: List[Dict[str, Any]] = []
    structure: Dict[str, Any] = {}
    unknowns: List[str] = ["no dynamic behaviour, process tree or DNS history is observed"]
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran",
         "detail": f"content-first detection with extension fallback: {file_type}"},
    ]
    if file_type == "empty":
        status = "unsupported"
        verdict = "inconclusive"
        verdict_reason = "empty file: no content to analyse"
        next_step = "upload a non-empty file"
        confidence, confidence_reason = "low", "no content analysed"
        checks.extend([
            {"name": "content_checks", "status": "skipped", "detail": "empty file"},
            {"name": "execution", "status": "skipped", "detail": "sample is never executed or rendered"},
        ])
        unknowns.append("no content to analyse")
        parser = _parser_info("none", specific=False, name="kraken-empty", note="empty file")
        return _build_result(
            file_type=file_type, language="none", parser=parser, status=status,
            verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
            confidence_reason=confidence_reason, checks=checks, limits=limits,
            findings=[], unknowns=unknowns, next_step=next_step,
            provenance_method="empty_file", reasons=[verdict_reason],
            network_literals={"urls": [], "domains": [], "ips": []},
            structure={"line_count": 0, "truncated": False, "malformed": []},
        )
    if file_type == "text":
        status = "complete"
        verdict = "indicators_observed" if has_iocs else "no_indicators_in_declared_checks"
        verdict_reason = (
            f"{ioc_count} IOC(s) extracted from text"
            if has_iocs
            else "declared text IOC checks found no indicator; this is not a benign verdict"
        )
        next_step = (
            "review extracted indicators and enable Aegis deep static or an isolated detonator"
            if has_iocs
            else "no indicator in declared text checks only; do not treat as benign; behaviour can only be confirmed dynamically"
        )
        confidence, confidence_reason = (
            ("low" if has_iocs else "medium"),
            "text-only checks; no behaviour observed",
        )
        checks.extend([
            {"name": "language_detection", "status": "ran", "detail": "plain text; parser kind: generic (IOC-only)"},
            {"name": "strings_ioc_extract", "status": "ran",
             "detail": "bounded printable-string IOC extraction (URL, domain, IP, SHA256, email)"},
            {"name": "language_specific_scan", "status": "skipped", "detail": "plain text has no language-specific parser"},
            {"name": "execution", "status": "skipped", "detail": "sample is never executed or rendered"},
        ])
        text = raw[:SOURCE_MAX_BYTES].decode("utf-8", errors="replace")
        line_count = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
        structure = {"line_count": line_count, "truncated": len(raw) > SOURCE_MAX_BYTES, "malformed": []}
        unknowns.extend([
            "plain text checks are IOC-only; no semantics, rendering or execution",
            "absence of indicators in text is not evidence of safety",
        ])
        parser = _parser_info("text", specific=False, name="kraken-generic-text-ioc", note="generic bounded IOC-only text parser")
        return _build_result(
            file_type=file_type, language="text", parser=parser, status=status,
            verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
            confidence_reason=confidence_reason, checks=checks, limits=limits,
            findings=[], unknowns=unknowns, next_step=next_step,
            provenance_method="bounded_text_ioc_scan",
            reasons=[f"text source truncated at {SOURCE_MAX_BYTES} bytes"] if len(raw) > SOURCE_MAX_BYTES else [],
            network_literals=network_literals, structure=structure,
            iocs=indicator_source,
        )
    # Partial format-level paths: PDF keyword scan; 7z/RAR/OLE/unknown binary
    # use bounded strings/IOC checks only and declare the missing parser.
    status = "partial"
    if file_type == "pdf":
        tokens = [
            (b"/javascript", "pdf_javascript", "execution", "critical", "PDF JavaScript action token"),
            (b"/openaction", "pdf_openaction", "execution", "high", "PDF auto-open action token"),
            (b"/launch", "pdf_launch_action", "execution", "critical", "PDF launch action token"),
            (b"/embeddedfile", "pdf_embedded_file", "archive", "high", "PDF embedded file token"),
            (b"/xfa", "pdf_xfa_form", "execution", "medium", "PDF XFA form token"),
        ]
        lower = raw[:BINARY_STRINGS_SCAN_BYTES].lower()
        for needle, rule, category, severity, description in tokens:
            offset = lower.find(needle)
            if offset >= 0 and len(findings) < MAX_FINDINGS:
                findings.append(_finding(
                    rule, category, severity, description,
                    offset=offset, end_offset=offset + len(needle),
                    evidence=needle.decode("ascii"), source="pdf_token",
                    method="pdf_keyword_token_scan",
                    provenance={"kind": "observed", "method": "pdf_keyword_token_scan",
                                "rule": rule, "offset": offset},
                ))
        checks.extend([
            {"name": "strings_ioc_extract", "status": "ran",
             "detail": "bounded printable-string IOC extraction"},
            {"name": "pdf_token_scan", "status": "ran",
             "detail": "bounded PDF keyword scan for JavaScript/OpenAction/Launch/EmbeddedFile/XFA tokens"},
            {"name": "format_parser", "status": "skipped",
             "detail": "no full PDF object/stream parser in Kraken static triage"},
            {"name": "execution", "status": "skipped", "detail": "PDF is never rendered or executed"},
        ])
        structure = {"format": "pdf", "tokens_found": [item["rule"] for item in findings], "malformed": []}
        parser = _parser_info("pdf", specific=False, name="kraken-pdf-token-scan", note="partial PDF keyword token scan; no object/stream parser")
    else:
        checks.extend([
            {"name": "strings_ioc_extract", "status": "ran",
             "detail": "bounded printable-string IOC extraction"},
            {"name": "format_parser", "status": "skipped",
             "detail": f"no {file_type} parser/decompressor in Kraken static triage"},
            {"name": "execution", "status": "skipped", "detail": "sample is never executed or rendered"},
        ])
        structure = {"format": file_type, "malformed": []}
        parser = _parser_info(file_type, specific=False, name=f"kraken-{file_type}-strings-only", note=f"{file_type} strings/IOC-only path; no format parser")
    verdict = "indicators_observed" if (has_iocs or findings) else "inconclusive"
    if has_iocs or findings:
        kind_label = "PDF token/" if file_type == "pdf" else ""
        verdict_reason = (
            f"{len(findings) + ioc_count} indicator(s) extracted by bounded {kind_label}strings checks; "
            f"format-specific checks for {file_type} were not fully run"
        )
    else:
        verdict_reason = f"only bounded strings/IOC{(' and PDF keyword token' if file_type == 'pdf' else '')} checks ran for {file_type}; no format parser or sandbox completed"
    next_step = "use Aegis deep static (YARA/disassembly) or an isolated detonator for format-level evidence; do not treat as benign"
    confidence, confidence_reason = "low", "partial analysis: format parser/sandbox not completed"
    unknowns.extend([
        f"format-specific parser and disassembly for {file_type} are not run by Kraken static triage",
        "strings/PDF token scan is bounded to the first bytes of the sample",
    ])
    return _build_result(
        file_type=file_type, language=file_type, parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=findings, unknowns=unknowns, next_step=next_step,
        provenance_method="bounded_pdf_token_scan" if file_type == "pdf" else "bounded_strings_ioc_scan",
        reasons=[verdict_reason], network_literals=network_literals,
        structure=structure, iocs=indicator_source,
    )


def _apply_eicar_finding(result: Dict[str, Any], data: bytes) -> Dict[str, Any]:
    """Add a deterministic finding when the standard EICAR test string is present."""
    if EICAR_MARKER not in data[:1024 * 1024]:
        return result
    findings = [item for item in (result.get("findings") or []) if isinstance(item, dict)]
    if any(str(item.get("rule")) == "eicar_test_string" for item in findings):
        return result
    offset = data.find(EICAR_MARKER)
    finding = _finding(
        "eicar_test_string", "test_artifact", "medium",
        "Standard EICAR antivirus test string detected in sample content",
        offset=offset if offset >= 0 else None,
        end_offset=(offset + len(EICAR_MARKER)) if offset >= 0 else None,
        evidence=EICAR_MARKER.decode("ascii"), source="content_signature",
        method="eicar_test_string_scan",
        provenance={"kind": "observed", "method": "eicar_test_string_scan",
                    "rule": "eicar_test_string", "test_file": True},
    )
    findings.insert(0, finding)
    findings = findings[:MAX_FINDINGS]
    coverage = result.get("coverage") if isinstance(result.get("coverage"), dict) else {}
    checks = [item for item in (coverage.get("checks") or []) if isinstance(item, dict)]
    if not any(item.get("name") == "eicar_test_string_scan" for item in checks):
        checks.append({
            "name": "eicar_test_string_scan", "status": "ran",
            "detail": "standard EICAR test string matched in sample content",
        })
    coverage["checks"] = checks
    result["coverage"] = coverage
    status = str(result.get("status") or "partial")
    literals = result.get("network_literals") if isinstance(result.get("network_literals"), dict) else {}
    iocs = result.get("iocs") if isinstance(result.get("iocs"), dict) else {}
    network_count = sum(len(values) for values in literals.values() if isinstance(values, list))
    ioc_count = sum(len(values) for values in iocs.values() if isinstance(values, list))
    verdict_reason = "EICAR standard antivirus test string matched (known test artifact, not malware)"
    risk = _risk_block(
        findings=findings, status=status, verdict="indicators_observed",
        checks=checks, reasons=[verdict_reason],
        ioc_count=ioc_count, network_count=network_count,
    )
    limits = result.get("limits") if isinstance(result.get("limits"), dict) else {}
    result["findings"] = findings
    result["verdict"] = "indicators_observed"
    result["verdict_reason"] = verdict_reason
    result["risk"] = risk
    result["risk_score"] = risk["score"]
    result["risk_status"] = risk["status"]
    result["risk_band"] = risk.get("band")
    result["summary"] = _summary_block(
        checks=checks, verdict_reason=verdict_reason,
        findings_count=len(findings), network_count=max(network_count, ioc_count),
        limits=limits,
    )
    indicators = dict(result.get("indicators") or {})
    indicators.update({
        "findings_count": len(findings),
        "rules": sorted({str(item.get("rule")) for item in findings if item.get("rule")}),
        "network_literals_count": max(network_count, ioc_count),
    })
    result["indicators"] = indicators
    return result


def triage_sample(
    raw: bytes,
    filename: str,
    indicators: Optional[Dict[str, Any]] = None,
    *,
    sha256: Optional[str] = None,
    size: Optional[int] = None,
) -> Dict[str, Any]:
    """Return the bounded static triage block for one sample.

    ``indicators`` is the IOC dictionary already extracted by the caller; it is
    used to decide the verdict for non-source files without re-scanning.
    ``sha256`` and ``size`` let the caller pass the hash/size of the complete
    sample when only a bounded prefix was read.  Any unexpected exception is
    converted into a structured ``status="error"`` / ``verdict="inconclusive"``
    block, never into ``no_indicators_in_declared_checks``.
    """
    data = bytes(raw) if isinstance(raw, (bytes, bytearray)) else bytes(raw or b"")
    digest = sha256
    if not digest:
        try:
            digest = hashlib.sha256(data).hexdigest()
        except Exception:
            digest = ""
    total_size = int(size) if size is not None else len(data)
    file_type = "binary"
    try:
        file_type = detect_file_type(data, filename)
        if file_type in SOURCE_TYPES:
            result = _triage_source(data, filename, file_type, indicators)
        elif file_type == "pe":
            result = _triage_pe(data, filename)
        elif file_type == "elf":
            result = _triage_elf(data, filename)
        elif file_type in ("zip", "tar", "gzip", "bzip2", "xz"):
            result = _triage_archive_container(data, filename, file_type)
        elif file_type == "pdf":
            result = static_formats_extra.triage_pdf(data, filename)
        elif file_type == "ole":
            result = static_formats_extra.triage_ole(data, filename)
        elif file_type == "7z":
            result = static_formats_extra.triage_7z(data, filename)
        elif file_type == "rar":
            result = static_formats_extra.triage_rar(data, filename)
        elif file_type == "macho":
            result = static_formats_extra.triage_macho(data, filename)
        else:
            result = _triage_other(data, filename, file_type, indicators)
        result = _apply_eicar_finding(result, data)
        result["sha256"] = digest
        result["size"] = total_size
        result["engine"] = _engine()
        result["error"] = None
        return result
    except Exception as exc:
        return make_error_report(
            f"{type(exc).__name__}: {exc}",
            filename=filename,
            file_type=file_type,
            sha256=digest,
            size=total_size,
        )
