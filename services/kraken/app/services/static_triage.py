"""Bounded static triage for Kraken file analysis (K4).

Pure, local and bounded: this module never compiles, executes, renders or makes
network calls.  It separates two different facts that must not be merged in the
UI/API:

- analysis status: ``complete`` | ``partial`` | ``unsupported`` | ``error``
  (what the engine managed to do);
- technical judgment: ``indicators_observed`` |
  ``no_indicators_in_declared_checks`` | ``inconclusive`` (what the declared
  checks can and cannot say; it is never an antivirus verdict).

C/C++ source files (``.c/.h/.cpp/.cc/.cxx/.hpp/.hh``) use a bounded lexical
pass: a small linear lexer masks comments, character/string literals and C++
raw string literals while preserving newlines and character offsets.  The
masked source is used for structure (includes, functions, classes) and risky
API patterns; string literal contents are scanned separately for suspicious
tokens and network references.  Preprocessor expansion, compilation and
execution are explicitly declared as not run.

Unexpected engine failures are returned as a structured ``error`` report with
judgment ``inconclusive``; they are never reported as
``no_indicators_in_declared_checks``.
"""
from __future__ import annotations

import hashlib
import re
import time
from bisect import bisect_right
from typing import Any, Dict, List, Optional

TOOL_NAME = "kraken-static"
ENGINE_VERSION = "k4.1-lexical"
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

SOURCE_EXTENSIONS = {
    ".c": "source_c",
    ".h": "source_c_header",
    ".cpp": "source_cpp",
    ".cc": "source_cpp",
    ".cxx": "source_cpp",
    ".hpp": "source_cpp_header",
    ".hh": "source_cpp_header",
}
SOURCE_TYPES = frozenset(SOURCE_EXTENSIONS.values())

TEXT_EXTENSIONS = frozenset({
    ".txt", ".md", ".log", ".csv", ".json", ".xml", ".yml", ".yaml", ".ini",
    ".conf", ".cfg", ".py", ".js", ".ts", ".sh", ".ps1", ".html", ".htm",
    ".css", ".sql", ".bat", ".cmd", ".rst",
})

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
]
_SUSPICIOUS_LITERAL = re.compile(
    r"(?i)\b(?:xmrig|minerd|cryptonight|stratum\+tcp|meterpreter|mimikatz|"
    r"cobalt\s*strike|powershell(?:\.exe)?\s+-(?:enc|encodedcommand)|"
    r"cmd(?:\.exe)?\s+/c|/bin/(?:ba)?sh\s+-c)\b"
)
_LITERAL_FILE_EXTENSIONS = (
    ".exe", ".dll", ".bin", ".txt", ".csv", ".zip", ".cpp", ".hpp", ".c", ".h",
)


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


def _triage_source(raw: bytes, filename: str, file_type: str) -> Dict[str, Any]:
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
            if domain.lower().endswith(_LITERAL_FILE_EXTENSIONS):
                continue
            add_network("domains", domain[:255], base + match.start(), base + match.end())
        for match in _IP.finditer(value):
            add_network("ips", match.group(0), base + match.start(), base + match.end())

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
    return {
        "tool": {"name": TOOL_NAME, "version": "K4"},
        "engine": _engine(),
        "file_type": file_type,
        "status": status,
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "confidence": confidence,
        "confidence_reason": confidence_reason,
        "coverage": {
            "formats": [file_type],
            "checks": checks,
            "limits": limits,
        },
        "findings": findings[:MAX_FINDINGS],
        "network_literals": network_literals,
        "network_literal_references": network_references[:MAX_NETWORK_REFERENCES],
        "structure": {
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
    return {
        "engine": _engine(),
        "complete": ["text", *sorted(SOURCE_TYPES)],
        "partial_strings_only": ["pe", "elf", "zip", "binary"],
        "unsupported": ["empty"],
        "source_extensions": sorted(SOURCE_EXTENSIONS),
        "checks": [
            "format_detection",
            "c_structure_scan",
            "risky_api_scan",
            "string_literal_scan",
            "strings_ioc_extract",
        ],
        "skipped": [
            "preprocessor_expansion",
            "compilation",
            "execution",
            "format_parser",
        ],
        "limits": {
            "max_source_bytes": SOURCE_MAX_BYTES,
            "max_source_lines": SOURCE_MAX_LINES,
            "max_source_seconds": SOURCE_MAX_SECONDS,
            "max_findings": MAX_FINDINGS,
            "max_string_literals": MAX_LITERALS,
            "max_string_literals_scanned": MAX_LITERALS_SCANNED,
            "ioc_scan_bytes": 8 * 1024 * 1024,
        },
        "statuses": ["complete", "partial", "unsupported", "error"],
        "judgments": [
            "indicators_observed",
            "no_indicators_in_declared_checks",
            "inconclusive",
        ],
        "verdict_note": (
            "technical judgment from the declared static checks; not an "
            "antivirus verdict"
        ),
    }


def detect_file_type(raw: bytes, filename: str) -> str:
    name = (filename or "").lower()
    ext = "." + name.rsplit(".", 1)[1] if "." in name else ""
    if not raw:
        return "empty"
    if raw[:2] == b"MZ":
        return "pe"
    if raw[:4] == b"\x7fELF":
        return "elf"
    if raw[:4] == b"PK\x03\x04":
        return "zip"
    if ext in SOURCE_EXTENSIONS:
        return SOURCE_EXTENSIONS[ext]
    if ext in TEXT_EXTENSIONS:
        return "text"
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
    summary = _summary_block(
        checks=checks,
        verdict_reason=f"static triage error: {error_text}",
        findings_count=0,
        network_count=0,
        limits=limits,
    )
    return {
        "tool": {"name": TOOL_NAME, "version": "K4"},
        "engine": _engine(),
        "file_type": file_type,
        "status": "error",
        "verdict": "inconclusive",
        "verdict_reason": f"static triage error: {error_text}",
        "confidence": "low",
        "confidence_reason": "static engine error; no conclusion can be drawn",
        "coverage": {"formats": [file_type], "checks": checks[:MAX_CHECKS], "limits": limits},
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
    checks: list[dict[str, str]] = [
        {"name": "format_detection", "status": "ran",
         "detail": f"detected file type: {file_type}"},
        {"name": "strings_ioc_extract", "status": "ran",
         "detail": "bounded printable-string IOC extraction (URL, domain, IP, SHA256, email)"},
    ]
    has_iocs = _has_iocs(indicators)
    is_text = file_type == "text"

    if file_type == "empty":
        status = "unsupported"
        verdict = "inconclusive"
        verdict_reason = "empty file: no content to analyse"
        next_step = "upload a non-empty file"
        confidence, confidence_reason = "low", "no content analysed"
        checks.append({"name": "content_checks", "status": "skipped", "detail": "empty file"})
    elif is_text:
        status = "complete"
        verdict = "indicators_observed" if has_iocs else "no_indicators_in_declared_checks"
        verdict_reason = (
            f"{sum(len(v) for v in indicators.values())} IOC(s) extracted from text"
            if has_iocs
            else "declared text IOC checks found no indicator; this is not a benign verdict"
        )
        next_step = (
            "review extracted indicators and enable Aegis deep static or an isolated detonator"
            if has_iocs
            else "no indicator in declared text checks only; do not treat as benign; behaviour can only be confirmed dynamically"
        )
        confidence, confidence_reason = (
            "low" if has_iocs else "medium",
            "text-only checks; no behaviour observed",
        )
    else:
        status = "partial"
        verdict = "indicators_observed" if has_iocs else "inconclusive"
        verdict_reason = (
            "IOC indicators extracted by bounded strings scan; format-specific checks were not run"
            if has_iocs
            else f"only the bounded strings IOC scan ran for {file_type}; no format parser or sandbox completed"
        )
        next_step = (
            "use Aegis deep static (YARA/disassembly) or an isolated detonator for format-level evidence; do not treat as benign"
        )
        confidence, confidence_reason = "low", "partial analysis: no format parser or dynamic behaviour observed"
        checks.extend([
            {"name": "format_parser", "status": "skipped",
             "detail": f"no {file_type} parser in Kraken static triage"},
            {"name": "execution", "status": "skipped", "detail": "sample is never executed or rendered"},
        ])

    if not is_text and file_type != "empty":
        checks.append({"name": "execution", "status": "skipped", "detail": "sample is never executed or rendered"})

    unknowns = [
        "no dynamic behaviour, process tree or DNS history is observed",
        "format-specific parser and disassembly are not run by Kraken static triage",
    ]
    if not is_text and file_type != "empty":
        unknowns.append("strings IOC scan is bounded to the first bytes of the sample")

    limits = {"max_findings": MAX_FINDINGS, "ioc_scan_bytes": 8 * 1024 * 1024}
    checks = checks[:MAX_CHECKS]
    summary = _summary_block(
        checks=checks,
        verdict_reason=verdict_reason,
        findings_count=0,
        network_count=sum(len(v) for v in indicators.values())
        if has_iocs and isinstance(indicators, dict)
        else 0,
        limits=limits,
    )
    return {
        "tool": {"name": TOOL_NAME, "version": "K4"},
        "engine": _engine(),
        "file_type": file_type,
        "status": status,
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "confidence": confidence,
        "confidence_reason": confidence_reason,
        "coverage": {"formats": [file_type], "checks": checks, "limits": limits},
        "findings": [],
        "network_literals": {"urls": [], "domains": [], "ips": []},
        "network_literal_references": [],
        "structure": {},
        "summary": summary,
        "provenance": _provenance_block(method="bounded_strings_ioc_scan"),
        "unknowns": unknowns,
        "next_step": next_step,
        "error": None,
    }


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
            result = _triage_source(data, filename, file_type)
        else:
            result = _triage_other(data, filename, file_type, indicators)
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
