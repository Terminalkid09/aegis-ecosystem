"""Bounded static triage for Kraken file analysis (K4).

Pure, local and bounded: this module never compiles, executes, renders or
makes network calls.  It separates two different facts that must not be
merged in the UI/API:

- analysis status: ``complete`` | ``partial`` | ``unsupported`` | ``error``
  (what the engine managed to do);
- technical judgment: ``indicators_observed`` |
  ``no_indicators_in_declared_checks`` | ``inconclusive`` (what the declared
  checks can and cannot say; it is never an antivirus verdict).

C/C++ source files (``.c/.h/.cpp/.cc/.cxx/.hpp/.hh``) use a bounded lexical
pass: structure (includes, functions, classes), risky API patterns and string
literals, each with line number and a short evidence snippet.  Preprocessor
expansion, compilation and execution are explicitly declared as not run.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from typing import Any, Dict, List, Optional

TOOL_NAME = "kraken-static"
SOURCE_MAX_BYTES = 2 * 1024 * 1024
SOURCE_MAX_LINES = 20000
MAX_FINDINGS = 100
MAX_STRUCTURE_ITEMS = 50
MAX_CHECKS = 24
EVIDENCE_MAX_CHARS = 240
MAX_LITERALS = 500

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

_COMMENT_OR_STRING = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'",
    re.DOTALL,
)
_FUNCTION_DEF = re.compile(r"\b([A-Za-z_]\w*)\s*\([^;{}()]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{")
_CLASS_DEF = re.compile(r"\b(?:class|struct)\s+([A-Za-z_]\w*)")
_INCLUDE_LINE = re.compile(r"^\s*#\s*include\s*[<\"]([^>\"]{1,200})[>\"]")
_STRING_LITERAL = re.compile(r"\"((?:\\.|[^\"\\\n]){4,400})\"")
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


def _line_starts(text: str) -> list[int]:
    starts = [0]
    for match in re.finditer("\n", text):
        starts.append(match.end())
    return starts


def _line_at(starts: list[int], pos: int) -> int:
    return bisect_right(starts, pos)


def _mask_c(text: str) -> str:
    """Blank comments and literals, preserving every newline and offset."""
    return _COMMENT_OR_STRING.sub(
        lambda match: re.sub(r"[^\n]", " ", match.group(0)), text
    )


def _source_checks(*, truncated: bool, malformed: List[str]) -> list[dict[str, str]]:
    structure_status = "limit" if truncated else "ran"
    checks = [
        {"name": "format_detection", "status": "ran", "detail": "extension plus magic/content check"},
        {"name": "c_structure_scan", "status": structure_status,
         "detail": "bounded lexical scan of includes, functions and classes"},
        {"name": "risky_api_scan", "status": "ran",
         "detail": "fixed API pattern list over code with comments/literals masked"},
        {"name": "string_literal_scan", "status": structure_status,
         "detail": "suspicious literal tokens and network literals"},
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
    return checks


def _triage_source(raw: bytes, filename: str, file_type: str) -> Dict[str, Any]:
    truncated_bytes = len(raw) > SOURCE_MAX_BYTES
    text = raw[:SOURCE_MAX_BYTES].decode("utf-8", errors="replace")
    all_lines = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
    truncated_lines = all_lines > SOURCE_MAX_LINES
    if truncated_lines:
        text = "\n".join(text.splitlines()[:SOURCE_MAX_LINES])
    truncated = truncated_bytes or truncated_lines
    lines = text.splitlines()
    starts = _line_starts(text)
    masked = _mask_c(text)

    unknowns = [
        "preprocessor macros and includes are not expanded",
        "compilation, linking and execution are not performed",
        "string literals and comments are not interpreted as behaviour",
    ]
    if "\x00" in text:
        unknowns.append("null bytes present in decoded source")
    replacement = text.count("\ufffd")
    if replacement:
        unknowns.append(f"{replacement} invalid UTF-8 byte(s) replaced during decode")

    malformed: List[str] = []
    open_braces = masked.count("{")
    close_braces = masked.count("}")
    if open_braces != close_braces:
        malformed.append(f"unbalanced braces: {open_braces} open / {close_braces} close")
    open_parens = masked.count("(")
    close_parens = masked.count(")")
    if open_parens != close_parens:
        malformed.append(f"unbalanced parentheses: {open_parens} open / {close_parens} close")
    if text.count("/*") > text.count("*/"):
        malformed.append("unterminated block comment")
    if replacement and len(text) and (replacement / max(1, len(text))) > 0.01:
        malformed.append("high share of invalid UTF-8 bytes")
    if not text.strip():
        malformed.append("source has no non-whitespace content")

    findings: List[Dict[str, Any]] = []
    seen_rules: set[tuple[str, int]] = set()
    for rule, category, severity, description, pattern in _RISK_RULES:
        for match in pattern.finditer(masked):
            line_no = _line_at(starts, match.start())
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
                "offset": int(match.start()),
                "evidence": source_line[:EVIDENCE_MAX_CHARS],
                "description": description,
                "source": "code",
            })
            if len(findings) >= MAX_FINDINGS:
                break
        if len(findings) >= MAX_FINDINGS:
            break

    literal_count = 0
    for literal_match in _STRING_LITERAL.finditer(text):
        if literal_count >= MAX_LITERALS or len(findings) >= MAX_FINDINGS:
            break
        literal_count += 1
        literal = literal_match.group(1)
        suspicious = _SUSPICIOUS_LITERAL.search(literal)
        if not suspicious:
            continue
        line_no = _line_at(starts, literal_match.start())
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
            "offset": int(literal_match.start()),
            "evidence": source_line[:EVIDENCE_MAX_CHARS],
            "description": f"Suspicious token in string literal: {suspicious.group(0)[:60]}",
            "source": "string_literal",
        })

    includes: List[str] = []
    for line_no, line in enumerate(lines, start=1):
        include = _INCLUDE_LINE.match(line)
        if include and include.group(1) not in includes and len(includes) < MAX_STRUCTURE_ITEMS:
            includes.append(include.group(1))

    functions: List[Dict[str, Any]] = []
    function_names: set[str] = set()
    for match in _FUNCTION_DEF.finditer(masked):
        name = match.group(1)
        if name in _C_KEYWORDS or name in function_names:
            continue
        function_names.add(name)
        functions.append({"name": name, "line": _line_at(starts, match.start())})
        if len(functions) >= MAX_STRUCTURE_ITEMS:
            break

    classes: List[Dict[str, Any]] = []
    class_names: set[str] = set()
    for match in _CLASS_DEF.finditer(masked):
        name = match.group(1)
        if name in class_names:
            continue
        class_names.add(name)
        classes.append({"name": name, "line": _line_at(starts, match.start())})
        if len(classes) >= MAX_STRUCTURE_ITEMS:
            break

    # Network literals are read from string literals only: a method call such
    # as ``calc.add`` in code must not be mistaken for a domain.
    literal_text = "\n".join(match.group(1) for match in _STRING_LITERAL.finditer(text))
    network_literals: Dict[str, List[str]] = {"urls": [], "domains": [], "ips": []}
    for match in _URL.finditer(literal_text):
        if match.group(0) not in network_literals["urls"]:
            network_literals["urls"].append(match.group(0)[:512])
    for match in _DOMAIN.finditer(literal_text):
        value = match.group(0)
        if value.lower().endswith((".exe", ".dll", ".bin", ".txt", ".csv", ".zip", ".cpp", ".hpp", ".c", ".h")):
            continue
        if value not in network_literals["domains"]:
            network_literals["domains"].append(value[:255])
    for match in _IP.finditer(literal_text):
        if match.group(0) not in network_literals["ips"]:
            network_literals["ips"].append(match.group(0))
    for key in network_literals:
        network_literals[key] = network_literals[key][:50]

    has_network = any(network_literals.values())
    reasons: List[str] = []
    if truncated_bytes:
        reasons.append(f"source truncated at {SOURCE_MAX_BYTES} bytes")
    if truncated_lines:
        reasons.append(f"source truncated at {SOURCE_MAX_LINES} lines")
    reasons.extend(malformed)

    if reasons:
        status = "partial"
    else:
        status = "complete"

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
            "analysis incomplete; result cannot cover the whole source" if status == "partial"
            else "no reliable static check completed",
        )

    if status == "partial" and verdict != "indicators_observed":
        next_step = "review the truncated/malformed source manually or re-upload a complete text source; do not treat as benign"
    elif verdict == "indicators_observed":
        next_step = "review findings with line references; use Aegis deep static or an isolated detonator to confirm behaviour"
    else:
        next_step = "no indicators in the declared static checks only; do not treat as benign; dynamic confirmation requires Aegis deep static or an isolated detonator"

    return {
        "tool": {"name": TOOL_NAME, "version": "K4"},
        "file_type": file_type,
        "status": status,
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "confidence": confidence,
        "confidence_reason": confidence_reason,
        "coverage": {
            "formats": [file_type],
            "checks": _source_checks(truncated=truncated, malformed=malformed)[:MAX_CHECKS],
            "limits": {
                "max_source_bytes": SOURCE_MAX_BYTES,
                "max_source_lines": SOURCE_MAX_LINES,
                "max_findings": MAX_FINDINGS,
                "max_string_literals": MAX_LITERALS,
            },
        },
        "findings": findings[:MAX_FINDINGS],
        "network_literals": network_literals,
        "structure": {
            "includes": includes,
            "functions": functions,
            "classes": classes,
            "line_count": all_lines,
            "truncated": truncated,
            "malformed": malformed[:8],
        },
        "unknowns": unknowns,
        "next_step": next_step,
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
            "max_findings": MAX_FINDINGS,
            "max_string_literals": MAX_LITERALS,
            "ioc_scan_bytes": 8 * 1024 * 1024,
        },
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


def triage_sample(
    raw: bytes,
    filename: str,
    indicators: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Return the bounded static triage block for one sample.

    ``indicators`` is the IOC dictionary already extracted by the caller; it is
    used to decide the verdict for non-source files without re-scanning.
    """
    file_type = detect_file_type(raw, filename)
    if file_type in SOURCE_TYPES:
        return _triage_source(raw, filename, file_type)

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

    return {
        "tool": {"name": TOOL_NAME, "version": "K4"},
        "file_type": file_type,
        "status": status,
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "confidence": confidence,
        "confidence_reason": confidence_reason,
        "coverage": {
            "formats": [file_type],
            "checks": checks[:MAX_CHECKS],
            "limits": {
                "max_findings": MAX_FINDINGS,
                "ioc_scan_bytes": 8 * 1024 * 1024,
            },
        },
        "findings": [],
        "network_literals": {"urls": [], "domains": [], "ips": []},
        "structure": {},
        "unknowns": unknowns,
        "next_step": next_step,
    }
