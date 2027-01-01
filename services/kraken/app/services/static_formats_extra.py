"""Bounded format-specific static parsers added to Kraken static triage (K5).

This module is imported by ``static_triage`` and reuses its shared result,
finding, risk and printable-string helpers through a lazy import.  Every parser
is pure/local/bounded: no sample is compiled, rendered, extracted to disk or
executed, and no network call is made.
"""
from __future__ import annotations

import io
import json
import re
import struct
import time
import zlib
from typing import Any, Dict, List, Optional, Tuple

VERSION = "k5.0-bounded"
PDF_MAX_SECONDS = 5.0

_COMMAND_VALUE_RE = re.compile(
    r"(?i)\b(?:powershell(?:\.exe)?\s+[^\n\"']{0,80}?-(?:enc|encodedcommand)\b|"
    r"cmd(?:\.exe)?\s+/c\b|/bin/(?:ba)?sh\s+-c\b|invoke-expression\b|downloadstring\b|"
    r"frombase64string\b|wscript\.shell\b|activexobject\b|mshta(?:\.exe)?\b|"
    r"regsvr32(?:\.exe)?\b[^\n]{0,60}/s\b)"
)
_EXECUTION_KEY_RE = re.compile(
    r"(?i)(?:[\"']?\b(?:command|cmd|script|exec|execute|shell|autorun|entrypoint|loader)\b[\"']?\s*[:=])"
)

_MARKUP_DATA_RULES: List[Tuple[str, str, str, str, re.Pattern[str]]] = [
    ("structured_command_value", "execution", "high", "Serialized command or script interpreter reference", _COMMAND_VALUE_RE),
    ("structured_execution_key", "execution", "medium", "Serialized configuration key associated with command/script execution", _EXECUTION_KEY_RE),
]
_YAML_RULES = _MARKUP_DATA_RULES + [
    ("yaml_python_tag", "execution", "high", "YAML language-specific object tag",
     re.compile(r"(?i)!!(?:python|ruby|java|perl|js)[/:]")),
]
_XML_RULES = _MARKUP_DATA_RULES + [
    ("xml_xinclude", "network", "medium", "XML XInclude directive",
     re.compile(r"(?i)\bxi:include\b")),
]
_CSS_RULES: List[Tuple[str, str, str, str, re.Pattern[str]]] = [
    ("css_expression", "execution", "high", "Legacy CSS expression() dynamic code", re.compile(r"(?i)\bexpression\s*\(")),
    ("css_javascript_url", "execution", "high", "javascript: URL in CSS url()", re.compile(r"(?i)url\s*\(\s*[\"']?\s*javascript\s*:")),
    ("css_import", "network", "medium", "Remote CSS @import directive", re.compile(r"(?i)@import\b")),
    ("css_behavior_binding", "execution", "medium", "Legacy script binding in CSS", re.compile(r"(?i)(?:\bbehavior\s*:|-moz-binding\s*:|\bbinding\s*:)")),
]
_SQL_RULES: List[Tuple[str, str, str, str, re.Pattern[str]]] = [
    ("sql_xp_cmdshell", "execution", "high", "SQL Server xp_cmdshell command execution", re.compile(r"(?i)\bxp_cmdshell\b")),
    ("sql_os_command", "execution", "high", "Database OS command or file execution primitive",
     re.compile(r"(?i)\b(?:sp_oacreate|sp_oamethod|wscript\.shell|shell\.application|pg_read_file|pg_write_file|lo_import|lo_export|sys_exec)\b|"
                r"\bcopy\b[^;\n]{0,160}\bprogram\b")),
    ("sql_file_access", "file_system", "medium", "Database file read/write statement",
     re.compile(r"(?i)\b(?:load_file\s*\(|into\s+(?:out|dump)file\b|attach\s+database\b)")),
]
_BATCH_RULES: List[Tuple[str, str, str, str, re.Pattern[str]]] = [
    ("batch_powershell_encoded", "execution", "high", "Encoded PowerShell invocation in batch script",
     re.compile(r"(?i)\bpowershell(?:\.exe)?\b[^\n]{0,120}\s-(?:enc|encodedcommand)\b")),
    ("batch_download_execute", "execution", "high", "Batch download/decode-and-execute utility chain",
     re.compile(r"(?i)\b(?:certutil(?:\.exe)?\b[^\n]{0,120}(?:-urlcache|-decode|urlcache)|"
                r"bitsadmin(?:\.exe)?\b[^\n]{0,120}/transfer\b|mshta(?:\.exe)?\b[^\n]{0,80}https?://|"
                r"regsvr32(?:\.exe)?\b[^\n]{0,100}/s\b[^\n]{0,60}https?://)")),
    ("batch_lolbin", "execution", "medium", "Living-off-the-land Windows utility reference",
     re.compile(r"(?i)\b(?:wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?\b")),
    ("batch_persistence", "persistence", "medium", "Batch scheduled-task or Run-key persistence",
     re.compile(r"(?i)\b(?:schtasks(?:\.exe)?\s+/create\b|reg(?:\.exe)?\s+add\b[^\n]{0,160}\\(?:Run|RunOnce)\b|sc(?:\.exe)?\s+create\b)")),
    ("batch_defense_evasion", "defense_evasion", "medium", "Shadow copy or boot/event-log tampering command",
     re.compile(r"(?i)\b(?:vssadmin(?:\.exe)?\s+delete\s+shadows\b|bcdedit(?:\.exe)?\s+/set\b|wevtutil(?:\.exe)?\s+cl\b|wbadmin(?:\.exe)?\s+delete\b)")),
    ("batch_account_change", "persistence", "medium", "Local account creation command",
     re.compile(r"(?i)\bnet(?:\.exe)?\s+user\b[^\n]{0,80}\s/add\b")),
    ("batch_echo_pipe_shell", "execution", "high", "Batch pipeline into a script interpreter",
     re.compile(r"(?i)\becho\b[^\n|]{0,200}\|\s*(?:powershell|cmd|wscript|cscript|mshta)\b")),
]
_CONFIG_RULES: List[Tuple[str, str, str, str, re.Pattern[str]]] = [
    ("config_command_value", "execution", "high", "Command or script interpreter value in configuration", _COMMAND_VALUE_RE),
    ("config_execution_key", "execution", "medium", "Configuration key associated with command/script startup",
     re.compile(r"(?im)^\s*(?:run|runonce|command|cmd|script|exec|execute|autorun|entrypoint|loader|shell)\s*=")),
]
_STRUCTURED_RULES: Dict[str, List[Tuple[str, str, str, str, re.Pattern[str]]]] = {
    "json": _MARKUP_DATA_RULES,
    "yaml": _YAML_RULES,
    "xml": _XML_RULES,
    "css": _CSS_RULES,
    "sql": _SQL_RULES,
    "batch": _BATCH_RULES,
    "config": _CONFIG_RULES,
}


def _st():
    from app.services import static_triage
    return static_triage


def _blank_keep_newlines(segment: str) -> str:
    return "".join("\n" if char == "\n" else " " for char in segment)


def _source_prelude(raw: bytes, st) -> Dict[str, Any]:
    started = time.monotonic()
    deadline = started + max(0.0, float(st.SOURCE_MAX_SECONDS))
    truncated_bytes = len(raw) > st.SOURCE_MAX_BYTES
    sample = raw[:st.SOURCE_MAX_BYTES]
    text = sample.decode("utf-8", errors="replace")
    all_lines = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
    truncated_lines = all_lines > st.SOURCE_MAX_LINES
    if truncated_lines:
        text = "\n".join(text.splitlines()[:st.SOURCE_MAX_LINES])
    malformed: List[str] = []
    if "\x00" in text:
        malformed.append("null bytes present in decoded source")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        malformed.append("UTF-16 byte order mark detected; only UTF-8/ASCII sources are in declared checks")
    replacement = text.count("\ufffd")
    if replacement:
        malformed.append(f"{replacement} invalid UTF-8 byte(s) replaced during decode")
    if not text.strip():
        malformed.append("source has no non-whitespace content")
    return {
        "started": started,
        "deadline": deadline,
        "truncated_bytes": truncated_bytes,
        "truncated_lines": truncated_lines,
        "text": text,
        "lines": text.splitlines(),
        "starts": st._line_starts(text),
        "all_lines": all_lines,
        "malformed": malformed,
    }


def _scan_text_and_iocs(
    st,
    text: str,
    masked: str,
    starts: List[int],
    lines: List[str],
    deadline: float,
    rules: List[Tuple[str, str, str, str, re.Pattern[str]]],
    *,
    ignore_spans: Optional[List[Tuple[int, int]]] = None,
    source: str = "structured",
) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    seen_rules: set[Tuple[str, int]] = set()
    findings_truncated = False
    timed_out = False
    for rule, category, severity, description, pattern in rules:
        if timed_out or findings_truncated:
            break
        for match in pattern.finditer(masked):
            if time.monotonic() > deadline:
                timed_out = True
                break
            line_no, column = st._position(starts, match.start())
            key = (rule, line_no)
            if key in seen_rules:
                continue
            seen_rules.add(key)
            source_line = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""
            findings.append(st._finding(
                rule, category, severity, description,
                line=line_no, column=column, offset=int(match.start()), end_offset=int(match.end()),
                evidence=source_line or match.group(0)[:240],
                source=source, method="structured_rule_regex",
                provenance={
                    "kind": "observed", "method": "structured_rule_regex", "rule": rule,
                    "line": line_no, "column": column, "offset": int(match.start()),
                },
            ))
            if len(findings) >= st.MAX_FINDINGS:
                findings_truncated = True
                break
    if not timed_out and not findings_truncated:
        for match in st._SUSPICIOUS_LITERAL.finditer(masked):
            if time.monotonic() > deadline:
                timed_out = True
                break
            line_no, column = st._position(starts, match.start())
            key = ("suspicious_literal", line_no)
            if key in seen_rules:
                continue
            seen_rules.add(key)
            source_line = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""
            findings.append(st._finding(
                "suspicious_literal", "indicator", "high",
                f"Suspicious token in serialized/text content: {match.group(0)[:60]}",
                line=line_no, column=column, offset=int(match.start()), end_offset=int(match.end()),
                evidence=source_line or match.group(0),
                source="string_literal", method="literal_token_regex",
                provenance={
                    "kind": "observed", "method": "literal_token_regex",
                    "rule": "suspicious_literal", "line": line_no,
                    "column": column, "offset": int(match.start()),
                },
            ))
            if len(findings) >= st.MAX_FINDINGS:
                findings_truncated = True
                break

    network_literals: Dict[str, List[str]] = {"urls": [], "domains": [], "ips": []}
    network_references: List[Dict[str, Any]] = []
    seen_network: Dict[str, set[str]] = {"urls": set(), "domains": set(), "ips": set()}
    network_truncated = False
    spans = ignore_spans or []

    def _ignored(position: int) -> bool:
        for start, end in spans:
            if start <= position < end:
                return True
        return False

    def _add_network(kind: str, value: str, match_start: int, match_end: int) -> None:
        nonlocal network_truncated
        if value in seen_network[kind]:
            return
        cap = 50
        if len(network_literals[kind]) >= cap:
            network_truncated = True
            return
        seen_network[kind].add(value)
        network_literals[kind].append(value)
        line_no, column = st._position(starts, match_start)
        if len(network_references) < st.MAX_NETWORK_REFERENCES:
            network_references.append({
                "type": kind[:-1] if kind.endswith("s") else kind,
                "value": value, "line": line_no, "column": column,
                "offset": int(match_start), "end_offset": int(match_end),
                "provenance": "decoded_source",
            })
        else:
            network_truncated = True

    checked = 0
    for match in st._URL.finditer(text):
        checked += 1
        if (checked & 0x3FF) == 0 and time.monotonic() > deadline:
            timed_out = True
            break
        if _ignored(match.start()):
            continue
        _add_network("urls", match.group(0)[:512], match.start(), match.end())
    if not timed_out:
        for match in st._DOMAIN.finditer(text):
            checked += 1
            if (checked & 0x3FF) == 0 and time.monotonic() > deadline:
                timed_out = True
                break
            if _ignored(match.start()):
                continue
            domain = match.group(0)
            if st.is_likely_file_domain(domain):
                continue
            _add_network("domains", domain[:255], match.start(), match.end())
    if not timed_out:
        for match in st._IP.finditer(text):
            checked += 1
            if (checked & 0x3FF) == 0 and time.monotonic() > deadline:
                timed_out = True
                break
            if _ignored(match.start()):
                continue
            _add_network("ips", match.group(0), match.start(), match.end())
    return {
        "findings": findings,
        "findings_truncated": findings_truncated,
        "network_literals": network_literals,
        "network_references": network_references,
        "network_truncated": network_truncated,
        "timed_out": timed_out,
    }


def _mask_css(text: str) -> Tuple[str, Optional[str]]:
    parts: List[str] = []
    pos = 0
    while True:
        start = text.find("/*", pos)
        if start < 0:
            parts.append(text[pos:])
            return "".join(parts), None
        close = text.find("*/", start + 2)
        if close < 0:
            parts.append(text[pos:start])
            parts.append(_blank_keep_newlines(text[start:]))
            return "".join(parts), "unterminated CSS comment"
        parts.append(text[pos:start])
        parts.append(_blank_keep_newlines(text[start:close + 2]))
        pos = close + 2


def _mask_sql(text: str) -> Tuple[str, Optional[str]]:
    chars = list(text)
    n = len(chars)
    index = 0
    in_single = in_double = in_backtick = False
    while index < n:
        ch = chars[index]
        if in_single or in_double or in_backtick:
            quote = "'" if in_single else ('"' if in_double else "`")
            if ch == "\\" and index + 1 < n:
                chars[index] = chars[index + 1] = " "
                index += 2
                continue
            if ch == quote:
                if index + 1 < n and chars[index + 1] == quote:
                    chars[index] = chars[index + 1] = " "
                    index += 2
                    continue
                in_single = in_double = in_backtick = False
            if ch != "\n":
                chars[index] = " "
            index += 1
            continue
        if ch == "-" and index + 1 < n and chars[index + 1] == "-":
            while index < n and chars[index] != "\n":
                chars[index] = " "
                index += 1
            continue
        if ch == "/" and index + 1 < n and chars[index + 1] == "*":
            close = text.find("*/", index + 2)
            if close < 0:
                for pos in range(index, n):
                    if chars[pos] != "\n":
                        chars[pos] = " "
                return "".join(chars), "unterminated SQL block comment"
            for pos in range(index, close + 2):
                if chars[pos] != "\n":
                    chars[pos] = " "
            index = close + 2
            continue
        if ch == "'":
            in_single = True
            chars[index] = " "
            index += 1
            continue
        if ch == '"':
            in_double = True
            chars[index] = " "
            index += 1
            continue
        if ch == "`":
            in_backtick = True
            chars[index] = " "
            index += 1
            continue
        index += 1
    return "".join(chars), None


def _sql_syntax(text: str) -> Tuple[bool, bool]:
    index = 0
    n = len(text)
    quote: Optional[str] = None
    while index < n:
        ch = text[index]
        if quote:
            if ch == "\\" and index + 1 < n:
                index += 2
                continue
            if ch == quote:
                if index + 1 < n and text[index + 1] == quote:
                    index += 2
                    continue
                quote = None
            index += 1
            continue
        if ch == "-" and index + 1 < n and text[index + 1] == "-":
            newline = text.find("\n", index + 2)
            index = n if newline < 0 else newline + 1
            continue
        if ch == "/" and index + 1 < n and text[index + 1] == "*":
            close = text.find("*/", index + 2)
            if close < 0:
                break
            index = close + 2
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            index += 1
            continue
        index += 1
    depth = 0
    paren_error = False
    quote = None
    index = 0
    while index < n:
        ch = text[index]
        if quote:
            if ch == "\\" and index + 1 < n:
                index += 2
                continue
            if ch == quote:
                if index + 1 < n and text[index + 1] == quote:
                    index += 2
                    continue
                quote = None
            index += 1
            continue
        if ch == "-" and index + 1 < n and text[index + 1] == "-":
            newline = text.find("\n", index + 2)
            index = n if newline < 0 else newline + 1
            continue
        if ch == "/" and index + 1 < n and text[index + 1] == "*":
            close = text.find("*/", index + 2)
            if close < 0:
                break
            index = close + 2
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                paren_error = True
                depth = 0
        index += 1
    return quote is not None, paren_error or depth != 0


def triage_structured_source(raw: bytes, filename: str, file_type: str) -> Dict[str, Any]:
    st = _st()
    language = st.SOURCE_LANGUAGE_BY_TYPE.get(file_type, "config")
    prelude = _source_prelude(raw, st)
    text = prelude["text"]
    lines = prelude["lines"]
    starts = prelude["starts"]
    malformed: List[str] = list(prelude["malformed"])
    deadline = prelude["deadline"]
    reasons: List[str] = []
    parse_state = "valid"
    masked = text
    ignore_spans: List[Tuple[int, int]] = []
    extra_findings: List[Dict[str, Any]] = []
    parser_name = f"kraken-{language}-parser"
    parser_note = f"bounded {language} parser/checks; input is never executed or evaluated"

    if language == "json":
        def _reject_constant(value: str) -> None:
            raise ValueError(f"non-standard JSON constant {value}")

        parsed: Any = None
        try:
            parsed = json.loads(text, parse_constant=_reject_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            parse_state = "error"
            if isinstance(exc, json.JSONDecodeError):
                malformed.append(f"JSON syntax error at line {exc.lineno} column {exc.colno}: {exc.msg}")
            else:
                malformed.append(f"JSON parse error: {exc}"[:240])
        if parse_state == "valid":
            nodes = objects = arrays = keys = scalar_strings = max_depth = 0
            limit_hit = timed_out = False
            stack: List[Tuple[Any, int]] = [(parsed, 0)]
            while stack:
                value, depth = stack.pop()
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                nodes += 1
                if nodes > st.STRUCTURED_MAX_NODES or depth > st.STRUCTURED_MAX_DEPTH:
                    limit_hit = True
                    break
                max_depth = max(max_depth, depth)
                if isinstance(value, dict):
                    objects += 1
                    keys += len(value)
                    for child in value.values():
                        stack.append((child, depth + 1))
                elif isinstance(value, list):
                    arrays += 1
                    for child in value:
                        stack.append((child, depth + 1))
                elif isinstance(value, str):
                    scalar_strings += 1
            if limit_hit:
                parse_state = "limit"
                reasons.append(
                    f"structured node/depth limit reached ({st.STRUCTURED_MAX_NODES} nodes / depth {st.STRUCTURED_MAX_DEPTH})"
                )
            if timed_out:
                reasons.append(f"structured scan exceeded {st.SOURCE_MAX_SECONDS} s time budget")
            structure: Dict[str, Any] = {
                "format": "json", "language": "json", "parse": "valid" if parse_state == "valid" else "limit",
                "nodes": nodes, "max_depth": max_depth, "objects": objects, "arrays": arrays,
                "keys": keys, "strings": scalar_strings, "malformed": malformed[:8],
            }
        else:
            structure = {"format": "json", "language": "json", "parse": "error",
                         "nodes": 0, "max_depth": 0, "malformed": malformed[:8]}
    elif language == "yaml":
        nodes = mappings = sequences = scalars = aliases = depth = max_depth = 0
        limit_hit = timed_out = False
        parser_name = "kraken-yaml-parser"
        try:
            import yaml  # type: ignore

            try:
                for event in yaml.parse(text, Loader=yaml.SafeLoader):
                    nodes += 1
                    if nodes > st.STRUCTURED_MAX_NODES * 2:
                        limit_hit = True
                        break
                    if isinstance(event, yaml.AliasEvent):
                        aliases += 1
                        if aliases > st.STRUCTURED_MAX_ALIASES:
                            limit_hit = True
                            break
                    elif isinstance(event, yaml.MappingStartEvent):
                        mappings += 1
                        depth += 1
                        max_depth = max(max_depth, depth)
                    elif isinstance(event, yaml.MappingEndEvent):
                        depth = max(0, depth - 1)
                    elif isinstance(event, yaml.SequenceStartEvent):
                        sequences += 1
                        depth += 1
                        max_depth = max(max_depth, depth)
                    elif isinstance(event, yaml.SequenceEndEvent):
                        depth = max(0, depth - 1)
                    elif isinstance(event, yaml.ScalarEvent):
                        scalars += 1
                    if time.monotonic() > deadline:
                        timed_out = True
                        break
            except yaml.YAMLError as exc:
                mark = getattr(exc, "problem_mark", None)
                location = f" at line {mark.line + 1} column {mark.column + 1}" if mark else ""
                problem = getattr(exc, "problem", None) or str(exc)
                malformed.append(f"YAML syntax error{location}: {str(problem)[:160]}")
                parse_state = "error"
            if parse_state == "valid":
                if limit_hit:
                    parse_state = "limit"
                    reasons.append(
                        f"YAML event/alias limit reached ({st.STRUCTURED_MAX_NODES * 2} events / {st.STRUCTURED_MAX_ALIASES} aliases)"
                    )
                if timed_out:
                    reasons.append(f"structured scan exceeded {st.SOURCE_MAX_SECONDS} s time budget")
                if not limit_hit and not timed_out and nodes == 0:
                    malformed.append("YAML document has no events")
                    parse_state = "error"
            structure = {
                "format": "yaml", "language": "yaml", "parse": parse_state,
                "events": nodes, "mappings": mappings, "sequences": sequences,
                "scalars": scalars, "aliases": aliases, "max_depth": max_depth,
                "malformed": malformed[:8],
            }
        except ImportError:
            parse_state = "error"
            malformed.append("PyYAML is not available; YAML parser did not run")
            structure = {"format": "yaml", "language": "yaml", "parse": "error", "malformed": malformed[:8]}
    elif language == "xml":
        parse_state = "valid"
        parser_name = "kraken-xml-parser"
        root = None
        try:
            import xml.etree.ElementTree as StdET
            from defusedxml import ElementTree as DefusedET
            from defusedxml.common import DefusedXmlException

            try:
                root = DefusedET.fromstring(text)
            except DefusedXmlException as exc:
                parse_state = "blocked"
                evidence_match = re.search(r"(?is)<!DOCTYPE[^>]{0,200}>|<!ENTITY[^>]{0,200}>", text)
                evidence = evidence_match.group(0)[:240] if evidence_match else str(exc)[:160]
                extra_findings.append(st._finding(
                    "xml_doctype_or_entity", "execution", "high",
                    "XML DOCTYPE/entity declaration blocked by safe parser (XXE/entity-expansion risk)",
                    evidence=evidence, source="markup", method="defusedxml_guard",
                    provenance={"kind": "observed", "method": "defusedxml_guard", "rule": "xml_doctype_or_entity"},
                ))
                reasons.append("XML DOCTYPE/entity declaration blocked; XML parser did not expand entities")
            except StdET.ParseError as exc:
                parse_state = "error"
                malformed.append(f"XML syntax error: {str(exc)[:200]}")
            except Exception as exc:
                parse_state = "error"
                malformed.append(f"XML parse error: {type(exc).__name__}: {str(exc)[:160]}")
            if root is not None:
                elements = attributes = max_depth = 0
                limit_hit = timed_out = False
                stack = [(root, 0)]
                while stack:
                    element, depth = stack.pop()
                    if time.monotonic() > deadline:
                        timed_out = True
                        break
                    elements += 1
                    if elements > st.STRUCTURED_MAX_NODES or depth > st.STRUCTURED_MAX_DEPTH:
                        limit_hit = True
                        break
                    max_depth = max(max_depth, depth)
                    attributes += len(element.attrib)
                    for child in list(element):
                        stack.append((child, depth + 1))
                if limit_hit:
                    parse_state = "limit"
                    reasons.append(
                        f"structured node/depth limit reached ({st.STRUCTURED_MAX_NODES} elements / depth {st.STRUCTURED_MAX_DEPTH})"
                    )
                if timed_out:
                    reasons.append(f"structured scan exceeded {st.SOURCE_MAX_SECONDS} s time budget")
                structure = {
                    "format": "xml", "language": "xml", "parse": parse_state,
                    "root": str(root.tag)[:200], "elements": elements, "attributes": attributes,
                    "max_depth": max_depth, "malformed": malformed[:8],
                }
            else:
                structure = {"format": "xml", "language": "xml", "parse": parse_state,
                             "root": "", "elements": 0, "attributes": 0, "malformed": malformed[:8]}
            for match in re.finditer(r"(?is)\bxmlns(?::[\w.-]+)?\s*=\s*(?:\"[^\"]*\"|'[^']*')", text):
                ignore_spans.append((match.start(), match.end()))
        except ImportError:
            parse_state = "error"
            malformed.append("defusedxml is not available; XML parser did not run")
            structure = {"format": "xml", "language": "xml", "parse": "error", "malformed": malformed[:8]}
    elif language == "css":
        masked, comment_error = _mask_css(text)
        if comment_error:
            malformed.append(comment_error)
        open_braces, close_braces = masked.count("{"), masked.count("}")
        if open_braces != close_braces:
            malformed.append(f"unbalanced CSS braces: {open_braces} open / {close_braces} close")
        parse_state = "valid" if not any(item.startswith("unterminated") or item.startswith("unbalanced CSS") for item in malformed) else "error"
        parser_name = "kraken-css-lexical"
        parser_note = "bounded CSS lexical validation (comments/braces) and fixed rule scan; CSS is never rendered"
        structure = {
            "format": "css", "language": "css", "parse": parse_state,
            "rules": masked.count("{"),
            "imports": min(50, len(re.findall(r"(?i)@import\b", masked))),
            "url_references": min(50, len(re.findall(r"(?i)url\s*\(", masked))),
            "malformed": malformed[:8],
        }
    elif language == "sql":
        masked, comment_error = _mask_sql(text)
        if comment_error:
            malformed.append(comment_error)
        unbalanced_quotes, unbalanced_parens = _sql_syntax(text)
        if unbalanced_quotes:
            malformed.append("unbalanced SQL quote")
        if unbalanced_parens:
            malformed.append("unbalanced SQL parentheses")
        parse_state = "valid" if not comment_error and not unbalanced_quotes and not unbalanced_parens else "error"
        parser_name = "kraken-sql-lexical"
        parser_note = "bounded SQL lexical validation and fixed rule scan; SQL is never executed"
        statements = [part for part in masked.split(";") if part.strip()]
        tables = sorted({
            match.group(1)[:120]
            for match in re.finditer(r"(?i)\b(?:from|join|into|update|table)\s+([A-Za-z_][\w.$]*)", masked)
        })[:50]
        structure = {
            "format": "sql", "language": "sql", "parse": parse_state,
            "statements": min(1000, len(statements) or (1 if masked.strip() else 0)),
            "tables": tables, "malformed": malformed[:8],
        }
    elif language == "batch":
        commands = labels = 0
        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("::") or stripped.lower().startswith(("rem ", "@rem ")):
                continue
            commands += 1
            if stripped.startswith(":"):
                labels += 1
        parser_name = "kraken-batch-lexical"
        parser_note = "bounded batch lexical scan with fixed command patterns; batch is never executed"
        structure = {
            "format": "batch", "language": "batch", "parse": "valid",
            "commands": min(2000, commands), "labels": labels,
            "line_count": prelude["all_lines"], "malformed": malformed[:8],
        }
    else:  # config
        import configparser

        parser_name = "kraken-config-parser"
        parser_note = "bounded INI parser (ConfigParser, interpolation disabled) plus fixed rule scan"
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        parse_state = "valid"
        try:
            cp.read_string(text)
        except configparser.Error as exc:
            parse_state = "error"
            malformed.append(f"config syntax error: {type(exc).__name__}: {str(exc)[:180]}")
        sections = cp.sections() if parse_state == "valid" else []
        if parse_state == "valid" and not sections:
            parse_state = "error"
            malformed.append("config file has no INI sections")
        options = 0
        for section in sections[:100]:
            options += len(cp.options(section))
            if options > 2000:
                options = 2000
                reasons.append("config option count capped at 2000")
                break
        structure = {
            "format": "config", "language": "config", "parse": parse_state,
            "sections": len(sections), "options": options,
            "section_names": [item[:120] for item in sections[:50]],
            "malformed": malformed[:8],
        }
        masked = re.sub(r"(?m)^\s*[;#].*$", lambda match: _blank_keep_newlines(match.group(0)), text)

    rules = _STRUCTURED_RULES.get(language, _MARKUP_DATA_RULES)
    scan = _scan_text_and_iocs(
        st, text, masked, starts, lines, deadline, rules,
        ignore_spans=ignore_spans, source="markup" if language in ("json", "yaml", "xml") else "code",
    )
    findings = extra_findings + scan["findings"]
    if len(findings) > st.MAX_FINDINGS:
        findings = findings[:st.MAX_FINDINGS]
        scan["findings_truncated"] = True
    timed_out = bool(scan["timed_out"]) or "structured scan exceeded" in " ".join(reasons)
    if prelude["truncated_bytes"]:
        reasons.append(f"source truncated at {st.SOURCE_MAX_BYTES} bytes")
    if prelude["truncated_lines"]:
        reasons.append(f"source truncated at {st.SOURCE_MAX_LINES} lines")
    if scan["findings_truncated"]:
        reasons.append(f"finding output capped at {st.MAX_FINDINGS}")
    if scan["network_truncated"]:
        reasons.append("network literal output capped")
    for item in malformed:
        if item not in reasons:
            reasons.append(item)
    if timed_out and not any("time budget" in item for item in reasons):
        reasons.append(f"structured scan exceeded {st.SOURCE_MAX_SECONDS} s time budget")
    status = "partial" if reasons or parse_state in ("error", "limit", "blocked") else "complete"
    network_literals = scan["network_literals"]
    indicator_count = len(findings) + sum(len(values) for values in network_literals.values())
    if indicator_count:
        verdict = "indicators_observed"
        verdict_reason = f"{indicator_count} indicator(s) found in declared bounded {language} checks"
    elif status == "complete":
        verdict = "no_indicators_in_declared_checks"
        verdict_reason = (
            f"declared bounded {language} checks found no suspicious pattern, literal or network "
            "indicator; this is not a benign verdict"
        )
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])
    if verdict == "indicators_observed":
        confidence, confidence_reason = (
            ("medium" if status == "complete" else "low"),
            "observed indicators are static facts; content is not executed or evaluated",
        )
    elif status == "complete":
        confidence, confidence_reason = ("medium", f"bounded {language} checks completed; no dynamic behaviour observed")
    else:
        confidence, confidence_reason = ("low", "analysis incomplete; result cannot cover the whole source")
    if status == "partial" and verdict != "indicators_observed":
        next_step = "review parse/limit reasons and the source manually; do not treat as benign"
    elif verdict == "indicators_observed":
        next_step = "review findings with line references; use Aegis deep static or an isolated detonator to confirm behaviour"
    else:
        next_step = (
            "no indicators in the declared static checks only; do not treat as benign; "
            "dynamic confirmation requires Aegis deep static or an isolated detonator"
        )
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran", "detail": "content markers, signature and extension fallback"},
        {"name": "language_detection", "status": "ran",
         "detail": f"declared language: {language}; parser kind: specific ({parser_name})"},
        {"name": "format_parse", "status": "limit" if parse_state in ("error", "limit", "blocked") else "ran",
         "detail": f"{language} parse/validation state: {parse_state}; DTD/entities blocked for XML"},
        {"name": "structured_rule_scan", "status": "limit" if scan["findings_truncated"] or timed_out else "ran",
         "detail": "fixed structured/config rule patterns and suspicious literal tokens"},
        {"name": "strings_ioc_extract", "status": "limit" if scan["network_truncated"] or timed_out else "ran",
         "detail": "bounded URL/domain/IP extraction from decoded content"},
        {"name": "execution", "status": "skipped", "detail": "sample is never executed, evaluated or rendered"},
    ]
    if malformed:
        checks.append({"name": "syntax_consistency", "status": "limit", "detail": "; ".join(malformed[:4])[:240]})
    if timed_out:
        checks.append({"name": "time_budget", "status": "limit", "detail": f"structured scan stopped at {st.SOURCE_MAX_SECONDS} s budget"})
    unknowns = [
        "content is never executed, evaluated, rendered or sent to a network",
        "only UTF-8/ASCII decoding is supported; other encodings are reported as malformed",
        "obfuscated or dynamically generated content may hide indicators",
    ]
    if language in ("css", "sql", "batch", "config"):
        unknowns.append(f"{language} checks are bounded lexical/INI validation, not a complete grammar or evaluator")
    if language in ("json", "yaml"):
        unknowns.append("no schema validation or object construction; YAML aliases/tags are counted, not expanded")
    if language == "xml":
        unknowns.append("DOCTYPE/entity declarations are blocked by defusedxml; no schema, XSLT or rendering")
    parser = st._parser_info(language, specific=True, name=parser_name, note=parser_note)
    limits = {
        **st._limits(),
        "max_structured_nodes": st.STRUCTURED_MAX_NODES,
        "max_structured_depth": st.STRUCTURED_MAX_DEPTH,
        "max_structured_aliases": st.STRUCTURED_MAX_ALIASES,
    }
    iocs = {
        "urls": list(network_literals["urls"]),
        "domains": list(network_literals["domains"]),
        "ips": list(network_literals["ips"]),
        "sha256": [],
        "emails": [],
    }
    return st._build_result(
        file_type=file_type, language=language, parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=findings, unknowns=unknowns, next_step=next_step,
        provenance_method=f"bounded_{language}_parser", reasons=reasons,
        network_literals=network_literals, network_references=scan["network_references"],
        structure=structure, iocs=iocs,
    )


def _scan_findings_merge(st, scan: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any], List[Dict[str, Any]]]:
    findings = list(scan["findings"])
    iocs = {key: sorted(values) for key, values in (scan.get("iocs") or {}).items()}
    return findings, iocs, list(scan["network_references"])


def triage_pdf(raw: bytes, filename: str) -> Dict[str, Any]:
    st = _st()
    started = time.monotonic()
    deadline = started + PDF_MAX_SECONDS
    malformed: List[str] = []
    reasons: List[str] = []
    findings: List[Dict[str, Any]] = []
    seen_rules: set[str] = set()
    lower = raw[:st.BINARY_STRINGS_SCAN_BYTES].lower()
    tokens = [
        (b"/javascript", "pdf_javascript", "execution", "critical", "PDF JavaScript action token"),
        (b"/openaction", "pdf_openaction", "execution", "high", "PDF auto-open action token"),
        (b"/launch", "pdf_launch_action", "execution", "critical", "PDF launch action token"),
        (b"/embeddedfile", "pdf_embedded_file", "archive", "high", "PDF embedded file token"),
        (b"/xfa", "pdf_xfa_form", "execution", "medium", "PDF XFA form token"),
    ]
    token_rules: set[str] = set()
    for needle, rule, category, severity, description in tokens:
        offset = lower.find(needle)
        if offset >= 0 and len(findings) < st.MAX_FINDINGS:
            seen_rules.add(rule)
            token_rules.add(rule)
            findings.append(st._finding(
                rule, category, severity, description,
                offset=offset, end_offset=offset + len(needle),
                evidence=needle.decode("ascii"), source="pdf_token",
                method="pdf_keyword_token_scan",
                provenance={"kind": "observed", "method": "pdf_keyword_token_scan", "rule": rule, "offset": offset},
            ))
    scan = st._scan_printable_strings(
        raw, deadline=deadline, source_label="pdf_string", max_bytes=st.BINARY_STRINGS_SCAN_BYTES
    )
    for finding in scan["findings"]:
        rule = str(finding.get("rule") or "suspicious_literal")
        if rule == "suspicious_literal" or rule not in seen_rules:
            if len(findings) < st.MAX_FINDINGS:
                findings.append(finding)
                seen_rules.add(rule)
    if scan.get("timed_out"):
        reasons.append("PDF string scan exceeded time budget")
    if scan.get("truncated"):
        reasons.append("PDF string scan truncated by bounded limits")
    iocs = {key: sorted(values) for key, values in scan["iocs"].items()}
    network_literals = scan["network_literals"]
    network_references = scan["network_references"]

    parsed = False
    encrypted = False
    pages = 0
    version = ""
    header = raw[:16].decode("latin-1", errors="replace")
    version_match = re.match(r"%PDF-(\d\.\d)", header)
    if version_match:
        version = version_match.group(1)
    open_action_flag = "pdf_openaction" in token_rules
    javascript_flag = "pdf_javascript" in token_rules
    launch_flag = "pdf_launch_action" in token_rules
    embedded_flag = "pdf_embedded_file" in token_rules
    xfa_flag = "pdf_xfa_form" in token_rules
    acroform_flag = False
    pages_scanned = 0
    if len(raw) > st.PDF_MAX_BYTES:
        reasons.append(f"PDF exceeds {st.PDF_MAX_BYTES} byte parser limit; only bounded keyword/string scan ran")
    else:
        try:
            from pypdf import PdfReader  # type: ignore
        except ImportError:
            reasons.append("pypdf is not available; PDF object parser did not run")
        else:
            try:
                reader = PdfReader(io.BytesIO(raw), strict=False)
                parsed = True
                if reader.is_encrypted:
                    encrypted = True
                    decrypted = 0
                    try:
                        decrypted = reader.decrypt("")
                    except Exception:
                        decrypted = 0
                    if not decrypted:
                        reasons.append("encrypted PDF: objects not inspected without a password")
                if not encrypted or decrypted:
                    pages = len(reader.pages)
                    if pages > st.PDF_MAX_PAGES:
                        reasons.append(f"PDF page scan capped at {st.PDF_MAX_PAGES} of {pages} pages")
                    root_obj: Any = {}
                    try:
                        root_ref = reader.trailer.get("/Root")
                        root_obj = root_ref.get_object() if hasattr(root_ref, "get_object") else root_ref
                    except Exception:
                        root_obj = {}
                    if isinstance(root_obj, dict):
                        if root_obj.get("/OpenAction") is not None:
                            open_action_flag = True
                        if root_obj.get("/AA") is not None:
                            open_action_flag = True
                        if root_obj.get("/AcroForm") is not None:
                            acroform_flag = True
                            try:
                                acro = root_obj.get("/AcroForm")
                                acro_obj = acro.get_object() if hasattr(acro, "get_object") else acro
                                if isinstance(acro_obj, dict) and acro_obj.get("/XFA") is not None:
                                    xfa_flag = True
                            except Exception:
                                pass
                        for key in ("/Names", "/JavaScript"):
                            if key in root_obj:
                                javascript_flag = True
                    page_limit = min(pages, st.PDF_MAX_PAGES)
                    for index in range(page_limit):
                        if time.monotonic() > deadline:
                            reasons.append("PDF object scan exceeded time budget")
                            break
                        try:
                            page = reader.pages[index]
                            annots = page.get("/Annots")
                            if annots is None:
                                continue
                            annots_obj = annots.get_object() if hasattr(annots, "get_object") else annots
                            pages_scanned += 1
                            for ref in list(annots_obj)[:100]:
                                try:
                                    obj = ref.get_object() if hasattr(ref, "get_object") else ref
                                    action = obj.get("/A") if hasattr(obj, "get") else None
                                    if action is None:
                                        continue
                                    act_obj = action.get_object() if hasattr(action, "get_object") else action
                                    action_type = str(act_obj.get("/S") or "") if hasattr(act_obj, "get") else ""
                                    if action_type == "/JavaScript":
                                        javascript_flag = True
                                    elif action_type == "/Launch":
                                        launch_flag = True
                                except Exception:
                                    continue
                        except Exception:
                            continue
            except Exception as exc:
                malformed.append(f"PDF parse error: {type(exc).__name__}: {str(exc)[:180]}")
    if parsed and not encrypted and not malformed:
        parsed = True
    if malformed:
        reasons.extend(malformed)
    if not parsed and not malformed and not any("PDF" in item for item in reasons):
        reasons.append("PDF object parser did not complete")
    status = "partial" if reasons else "complete"
    indicator_count = len(findings) + sum(len(values) for values in network_literals.values())
    if indicator_count:
        verdict = "indicators_observed"
        verdict_reason = f"{indicator_count} indicator(s) found in declared bounded PDF checks"
    elif status == "complete":
        verdict = "no_indicators_in_declared_checks"
        verdict_reason = (
            "declared bounded PDF parser/keyword/string checks found no JavaScript, OpenAction, "
            "Launch, embedded-file, XFA or network indicator; this is not a benign verdict"
        )
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])
    if verdict == "indicators_observed":
        confidence, confidence_reason = (
            ("medium" if status == "complete" else "low"),
            "observed PDF tokens/strings are static facts; the document is never rendered or executed",
        )
    elif status == "complete":
        confidence, confidence_reason = ("medium", "bounded PDF parse and keyword/string checks completed; PDF is never rendered")
    else:
        confidence, confidence_reason = ("low", "analysis partial: PDF parser limit, encryption, malformed data or time budget")
    if status == "partial" and verdict != "indicators_observed":
        next_step = "review PDF parse/limit/encryption reasons manually; do not treat as benign; open only in a controlled viewer"
    elif verdict == "indicators_observed":
        next_step = "review PDF findings and provenance; open only in an isolated viewer or submit to an isolated detonator"
    else:
        next_step = "no indicators in declared bounded PDF checks only; do not treat as benign; dynamic confirmation requires an isolated detonator"
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran", "detail": "content-first PDF header magic check"},
        {"name": "pdf_structure_parse", "status": "limit" if len(raw) > st.PDF_MAX_BYTES or not parsed and not malformed else "ran",
         "detail": "pypdf bounded object/catalog/page-tree parse (strict=False)" if parsed else "PDF structure parse did not complete"},
        {"name": "pdf_object_scan", "status": "limit" if len(raw) > st.PDF_MAX_BYTES or pages > st.PDF_MAX_PAGES else "ran",
         "detail": f"catalog OpenAction/AcroForm/XFA and page annotation action scan (pages={pages}, annots_pages={pages_scanned})"},
        {"name": "pdf_keyword_scan", "status": "ran", "detail": "bounded keyword token scan for JavaScript/OpenAction/Launch/EmbeddedFile/XFA"},
        {"name": "strings_ioc_extract", "status": "limit" if scan.get("timed_out") or scan.get("truncated") else "ran",
         "detail": "bounded printable-string token/IOC scan"},
        {"name": "rendering", "status": "skipped", "detail": "PDF is never rendered"},
        {"name": "execution", "status": "skipped", "detail": "PDF JavaScript is never executed"},
    ]
    if malformed:
        checks.append({"name": "syntax_consistency", "status": "limit", "detail": "; ".join(malformed[:4])[:240]})
    if encrypted:
        checks.append({"name": "pdf_encryption", "status": "limit", "detail": "encrypted PDF objects are not inspected without a password"})
    if any("time budget" in item for item in reasons):
        checks.append({"name": "time_budget", "status": "limit", "detail": f"PDF scan stopped at {PDF_MAX_SECONDS} s budget"})
    structure = {
        "format": "pdf", "version": version, "parsed": parsed, "pages": pages,
        "encrypted": encrypted, "open_action": open_action_flag, "javascript": javascript_flag,
        "launch_action": launch_flag, "embedded_files": embedded_flag, "xfa_form": xfa_flag,
        "acroform": acroform_flag, "pages_scanned": pages_scanned,
        "tokens_found": sorted(token_rules), "malformed": malformed[:8],
    }
    unknowns = [
        "PDF is never rendered and embedded JavaScript/actions are never executed",
        "only catalog, AcroForm/XFA names and page annotation actions are traversed; arbitrary object streams are not fully decoded",
        "encrypted, over-size, malformed or over-page-limit PDFs may not be fully inspected",
        "token scan is lexical and can match keyword bytes inside streams or comments",
    ]
    pypdf_version = "unknown"
    try:
        import importlib.metadata
        pypdf_version = importlib.metadata.version("pypdf")
    except Exception:
        pass
    parser = st._parser_info(
        "pdf", specific=True, name="kraken-pdf-parser",
        note=f"bounded pypdf {pypdf_version} structure/keyword/string checks; PDF is never rendered or executed",
    )
    limits = {
        **st._limits(),
        "max_pdf_bytes": st.PDF_MAX_BYTES,
        "max_pdf_pages": st.PDF_MAX_PAGES,
        "max_strings": st.BINARY_MAX_STRINGS,
        "ioc_scan_bytes": st.BINARY_STRINGS_SCAN_BYTES,
        "max_pdf_seconds": PDF_MAX_SECONDS,
    }
    return st._build_result(
        file_type="pdf", language="pdf", parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=findings, unknowns=unknowns, next_step=next_step,
        provenance_method="bounded_pdf_parser", reasons=reasons,
        network_literals=network_literals, network_references=network_references,
        structure=structure, iocs=iocs,
    )


def triage_ole(raw: bytes, filename: str) -> Dict[str, Any]:
    st = _st()
    started = time.monotonic()
    deadline = started + st.BINARY_MAX_SECONDS
    reasons: List[str] = []
    malformed: List[str] = []
    findings: List[Dict[str, Any]] = []
    entries: List[Dict[str, Any]] = []
    parsed = False
    vba_paths: List[str] = []
    suspicious_paths: List[str] = []
    embedded_paths: List[str] = []
    if len(raw) > st.OLE_MAX_BYTES:
        reasons.append(f"OLE sample exceeds {st.OLE_MAX_BYTES} byte parser limit; only bounded string/IOC scan ran")
    else:
        try:
            import olefile  # type: ignore

            try:
                with olefile.OleFileIO(io.BytesIO(raw)) as ole:
                    try:
                        raw_entries = ole.listdir(streams=True, storages=True)
                    except Exception as exc:
                        raw_entries = []
                        malformed.append(f"OLE directory parse error: {type(exc).__name__}: {str(exc)[:160]}")
                    if len(raw_entries) > st.OLE_MAX_STREAMS:
                        reasons.append(f"OLE stream/storage list capped at {st.OLE_MAX_STREAMS} of {len(raw_entries)}")
                    for parts in raw_entries[:st.OLE_MAX_STREAMS]:
                        path = "/".join(st._sanitize_member_name(str(part)) for part in parts)
                        lowered = path.lower()
                        is_stream = bool(ole.exists(parts)) and ole.get_type(parts) == olefile.STGTY_STREAM
                        entries.append({"path": path, "stream": is_stream})
                        if any(component in ("vba", "_vba_project", "macros") for component in lowered.split("/")) \
                                or lowered.endswith("vbaproject.bin") or "/vba/dir" in lowered:
                            vba_paths.append(path)
                        if lowered.startswith("objectpool/") or lowered.endswith("ole10native") \
                                or lowered.endswith("\x01ole10native"):
                            embedded_paths.append(path)
                        if lowered.split("/")[-1].endswith((".exe", ".dll", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".scr", ".lnk", ".hta")):
                            suspicious_paths.append(path)
                    parsed = not malformed
                    if parsed and not ole.exists("Root Entry"):
                        parsed = False
                        malformed.append("OLE root entry missing")
            except Exception as exc:
                malformed.append(f"OLE parse error: {type(exc).__name__}: {str(exc)[:180]}")
        except ImportError:
            reasons.append("olefile is not available; OLE parser did not run")
    if parsed and vba_paths:
        findings.append(st._finding(
            "ole_vba_project", "execution", "high",
            "OLE document contains a VBA macro project storage/stream",
            evidence=vba_paths[0], source="ole_metadata", method="ole_vba_structure_scan",
            provenance={"kind": "observed", "method": "ole_vba_structure_scan",
                        "rule": "ole_vba_project", "paths": vba_paths[:10]},
        ))
    if parsed and embedded_paths:
        findings.append(st._finding(
            "ole_embedded_object", "archive", "medium",
            "OLE document contains an embedded object storage/stream",
            evidence=embedded_paths[0], source="ole_metadata", method="ole_embedded_object_scan",
            provenance={"kind": "observed", "method": "ole_embedded_object_scan",
                        "rule": "ole_embedded_object", "paths": embedded_paths[:10]},
        ))
    if parsed and suspicious_paths:
        findings.append(st._finding(
            "ole_suspicious_stream_name", "file_system", "medium",
            "OLE document contains a stream named like an executable or script",
            evidence=suspicious_paths[0], source="ole_metadata", method="ole_stream_name_scan",
            provenance={"kind": "observed", "method": "ole_stream_name_scan",
                        "rule": "ole_suspicious_stream_name", "paths": suspicious_paths[:10]},
        ))
    scan = st._scan_printable_strings(
        raw, deadline=deadline, source_label="ole_string", max_bytes=st.BINARY_STRINGS_SCAN_BYTES
    )
    for finding in scan["findings"]:
        if len(findings) < st.MAX_FINDINGS:
            findings.append(finding)
    if scan.get("timed_out"):
        reasons.append("OLE string scan exceeded time budget")
    if scan.get("truncated"):
        reasons.append("OLE string scan truncated by bounded limits")
    if malformed:
        reasons.extend(malformed)
    if not parsed and not malformed and not any("OLE" in item for item in reasons):
        reasons.append("OLE parser did not complete")
    status = "partial" if reasons else "complete"
    iocs = {key: sorted(values) for key, values in scan["iocs"].items()}
    network_literals = scan["network_literals"]
    indicator_count = len(findings) + sum(len(values) for values in network_literals.values())
    if indicator_count:
        verdict = "indicators_observed"
        verdict_reason = f"{indicator_count} indicator(s) found in declared bounded OLE checks"
    elif status == "complete":
        verdict = "no_indicators_in_declared_checks"
        verdict_reason = (
            "declared bounded OLE structure/stream/VBA-name checks found no macro project, embedded "
            "object, suspicious stream or network indicator; this is not a benign verdict"
        )
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])
    if verdict == "indicators_observed":
        confidence, confidence_reason = (
            ("medium" if status == "complete" else "low"),
            "observed OLE structure/strings are static facts; document is never opened or executed",
        )
    elif status == "complete":
        confidence, confidence_reason = ("medium", "bounded OLE structure/stream/string checks completed; document is never opened")
    else:
        confidence, confidence_reason = ("low", "analysis partial: OLE parser limit, malformed data or string scan limit")
    if status == "partial" and verdict != "indicators_observed":
        next_step = "review OLE parse/limit reasons manually; do not treat as benign; open only in a controlled environment"
    elif verdict == "indicators_observed":
        next_step = "review OLE findings/stream metadata; decompile macros or open only in an isolated environment"
    else:
        next_step = "no indicators in declared bounded OLE checks only; do not treat as benign; confirm dynamically in an isolated environment"
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran", "detail": "OLE compound-file magic check"},
        {"name": "ole_structure_parse", "status": "limit" if len(raw) > st.OLE_MAX_BYTES or not parsed else "ran",
         "detail": "olefile bounded directory/storage/stream listing" if parsed else "OLE structure parse did not complete"},
        {"name": "ole_stream_scan", "status": "ran" if parsed else "skipped",
         "detail": "stream/storage names checked for VBA, embedded objects and executable-like names"},
        {"name": "ole_vba_scan", "status": "ran" if parsed else "skipped",
         "detail": "VBA project storage/stream name check; compressed VBA source is not decompiled"},
        {"name": "strings_ioc_extract", "status": "limit" if scan.get("timed_out") or scan.get("truncated") else "ran",
         "detail": "bounded printable-string token/IOC scan"},
        {"name": "extraction", "status": "skipped", "detail": "OLE streams are never extracted to disk"},
        {"name": "execution", "status": "skipped", "detail": "OLE document and macros are never opened or executed"},
    ]
    if malformed:
        checks.append({"name": "syntax_consistency", "status": "limit", "detail": "; ".join(malformed[:4])[:240]})
    if "OLE stream/storage list capped" in " ".join(reasons):
        checks.append({"name": "stream_limit", "status": "limit", "detail": f"OLE stream listing capped at {st.OLE_MAX_STREAMS}"})
    structure = {
        "format": "ole", "parsed": parsed, "entries": len(entries), "streams": sum(1 for item in entries if item["stream"]),
        "storages": sum(1 for item in entries if not item["stream"]),
        "vba_project": bool(vba_paths), "embedded_objects": bool(embedded_paths),
        "suspicious_names": bool(suspicious_paths), "sample_streams": [item["path"] for item in entries[:50]],
        "malformed": malformed[:8],
    }
    unknowns = [
        "OLE document and VBA macros are never opened or executed",
        "VBA source decompilation, form analysis and embedded-object unpacking are not run",
        "malformed, encrypted or over-limit OLE containers may not be fully inspected",
        "stream-name checks are heuristic and can miss renamed macro storages",
    ]
    parser = st._parser_info(
        "ole", specific=True, name="kraken-ole-parser",
        note="bounded olefile structure/stream-name scan plus printable-string/IOC checks",
    )
    limits = {
        **st._limits(),
        "max_ole_bytes": st.OLE_MAX_BYTES,
        "max_ole_streams": st.OLE_MAX_STREAMS,
        "max_strings": st.BINARY_MAX_STRINGS,
        "ioc_scan_bytes": st.BINARY_STRINGS_SCAN_BYTES,
    }
    return st._build_result(
        file_type="ole", language="ole", parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=findings, unknowns=unknowns, next_step=next_step,
        provenance_method="bounded_ole_parser", reasons=reasons,
        network_literals=network_literals, network_references=scan["network_references"],
        structure=structure, iocs=iocs,
    )


def _7z_read_number(data: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(data):
        raise ValueError("truncated 7z number")
    first = data[pos]
    pos += 1
    mask = 0x80
    value = 0
    for index in range(8):
        if (first & mask) == 0:
            value |= (first & (mask - 1)) << (8 * index)
            return value, pos
        if pos >= len(data):
            raise ValueError("truncated 7z number")
        value |= data[pos] << (8 * index)
        pos += 1
        mask >>= 1
    return value, pos


def _7z_bit_is_set(bits: bytes, index: int) -> bool:
    byte_index = index // 8
    if byte_index >= len(bits):
        return False
    return bool(bits[byte_index] & (0x80 >> (index % 8)))


def _7z_skip_digests(data: bytes, pos: int, num_digests: Optional[int] = None) -> int:
    if num_digests is None:
        num_digests, pos = _7z_read_number(data, pos)
    if pos >= len(data):
        raise ValueError("truncated 7z digests")
    all_defined = data[pos]
    pos += 1
    defined_count = int(num_digests)
    if not all_defined:
        vector_len = (int(num_digests) + 7) // 8
        if pos + vector_len > len(data):
            raise ValueError("truncated 7z digest vector")
        bits = data[pos:pos + vector_len]
        pos += vector_len
        defined_count = sum(1 for index in range(int(num_digests)) if _7z_bit_is_set(bits, index))
    pos += 4 * defined_count
    if pos > len(data):
        raise ValueError("truncated 7z digest values")
    return pos


def _7z_parse_streams_info(data: bytes, pos: int) -> int:
    num_pack = 0
    num_folders = 0
    while True:
        if pos >= len(data):
            raise ValueError("truncated 7z streams info")
        prop = data[pos]
        pos += 1
        if prop == 0x00:
            return pos
        if prop == 0x06:  # PackInfo
            _, pos = _7z_read_number(data, pos)
            num_pack, pos = _7z_read_number(data, pos)
            if num_pack > 1000:
                raise ValueError("7z pack stream count exceeds bound")
            while True:
                if pos >= len(data):
                    raise ValueError("truncated 7z pack info")
                sub = data[pos]
                pos += 1
                if sub == 0x00:
                    break
                if sub == 0x0A:
                    pos = _7z_skip_digests(data, pos)
                elif sub == 0x09:
                    for _ in range(int(num_pack)):
                        _, pos = _7z_read_number(data, pos)
                else:
                    raise ValueError(f"unsupported 7z pack property 0x{sub:02x}")
        elif prop == 0x07:  # UnpackInfo
            if pos >= len(data) or data[pos] != 0x0B:
                raise ValueError("7z unpack info missing folder list")
            pos += 1
            num_folders, pos = _7z_read_number(data, pos)
            if num_folders > 256:
                raise ValueError("7z folder count exceeds bound")
            if pos >= len(data):
                raise ValueError("truncated 7z folder external flag")
            external = data[pos]
            pos += 1
            if external != 0:
                raise ValueError("external 7z folder data unsupported")
            output_counts: List[int] = []
            for _ in range(int(num_folders)):
                num_coders, pos = _7z_read_number(data, pos)
                if num_coders > 8:
                    raise ValueError("7z folder coder count exceeds bound")
                total_out = 0
                for _ in range(int(num_coders)):
                    if pos >= len(data):
                        raise ValueError("truncated 7z coder")
                    flags = data[pos]
                    pos += 1
                    id_size = flags & 0x0F
                    if id_size > 15 or pos + id_size > len(data):
                        raise ValueError("bad 7z coder id")
                    pos += id_size
                    if flags & 0x10:
                        in_streams, pos = _7z_read_number(data, pos)
                        out_streams, pos = _7z_read_number(data, pos)
                        if in_streams > 4 or out_streams > 4:
                            raise ValueError("complex 7z coder unsupported")
                        total_out += int(out_streams)
                    else:
                        total_out += 1
                    if flags & 0x20:
                        props_size, pos = _7z_read_number(data, pos)
                        if props_size > 4096 or pos + props_size > len(data):
                            raise ValueError("bad 7z coder properties")
                        pos += int(props_size)
                output_counts.append(total_out)
            while True:
                if pos >= len(data):
                    raise ValueError("truncated 7z unpack info")
                sub = data[pos]
                pos += 1
                if sub == 0x00:
                    break
                if sub == 0x0C:
                    for count in output_counts:
                        if count > 4:
                            raise ValueError("complex 7z unpack sizes unsupported")
                        for _ in range(count):
                            _, pos = _7z_read_number(data, pos)
                elif sub == 0x0A:
                    pos = _7z_skip_digests(data, pos, num_folders)
                else:
                    raise ValueError(f"unsupported 7z unpack property 0x{sub:02x}")
        elif prop == 0x08:  # SubStreamsInfo
            num_unpack = [1] * int(num_folders)
            while True:
                if pos >= len(data):
                    raise ValueError("truncated 7z substreams info")
                sub = data[pos]
                pos += 1
                if sub == 0x00:
                    break
                if sub == 0x0D:
                    for index in range(int(num_folders)):
                        value, pos = _7z_read_number(data, pos)
                        num_unpack[index] = int(value)
                elif sub == 0x09:
                    total = sum(max(0, value - 1) for value in num_unpack)
                    for _ in range(min(total, 1000)):
                        _, pos = _7z_read_number(data, pos)
                elif sub == 0x0A:
                    total = max(0, sum(num_unpack) - len(num_unpack))
                    pos = _7z_skip_digests(data, pos, total)
                else:
                    raise ValueError(f"unsupported 7z substreams property 0x{sub:02x}")
        else:
            raise ValueError(f"unsupported 7z streams property 0x{prop:02x}")


def _7z_parse_files_info(data: bytes, pos: int) -> List[Dict[str, Any]]:
    num_files, pos = _7z_read_number(data, pos)
    if num_files > 1000:
        raise ValueError("7z file count exceeds bound")
    names: List[str] = []
    empty_streams = b""
    empty_files = b""
    attribs_bits = b""
    attribs: List[int] = []
    while True:
        if pos >= len(data):
            raise ValueError("truncated 7z files info")
        prop = data[pos]
        pos += 1
        if prop == 0x00:
            break
        size, pos = _7z_read_number(data, pos)
        if pos + size > len(data):
            raise ValueError("truncated 7z files property")
        if prop == 0x0E:  # EmptyStream
            empty_streams = data[pos:pos + size]
        elif prop == 0x0F:  # EmptyFile
            empty_files = data[pos:pos + size]
        elif prop == 0x11:  # Name
            if size < 1:
                raise ValueError("empty 7z name property")
            external = data[pos]
            if external != 0:
                raise ValueError("external 7z names unsupported")
            raw_names = data[pos + 1:pos + size]
            text = raw_names.decode("utf-16-le", errors="replace")
            names = text.split("\x00")[:int(num_files)]
        elif prop == 0x15:  # WinAttrib
            if size < 2:
                raise ValueError("bad 7z attrib property")
            external = data[pos]
            if external != 0:
                raise ValueError("external 7z attributes unsupported")
            vector_len = (int(num_files) + 7) // 8
            defined_bits = data[pos + 1:pos + 1 + vector_len]
            raw_bits = data[pos + 1 + vector_len:pos + size]
            attribs_bits = defined_bits
            attribs = [
                int.from_bytes(raw_bits[index * 4:(index + 1) * 4], "little")
                for index in range(min(int(num_files), len(raw_bits) // 4))
            ]
        pos += int(size)
    entries: List[Dict[str, Any]] = []
    for index in range(int(num_files)):
        is_empty_stream = _7z_bit_is_set(empty_streams, index)
        is_empty_file = _7z_bit_is_set(empty_files, index)
        attr = attribs[index] if index < len(attribs) and _7z_bit_is_set(attribs_bits, index) else 0
        entries.append({
            "name": names[index] if index < len(names) else "",
            "is_dir": bool(is_empty_stream and not is_empty_file) or bool(attr & 0x10),
            "empty": bool(is_empty_stream or is_empty_file),
            "attributes": attr,
        })
    return entries


def _parse_7z_uncompressed_header(header: bytes) -> Dict[str, Any]:
    try:
        if not header:
            return {"ok": False, "encoded": False, "error": "empty 7z next header"}
        pos = 0
        marker = header[pos]
        pos += 1
        if marker == 0x17:  # EncodedHeader
            _7z_parse_streams_info(header, pos)
            return {
                "ok": False, "encoded": True,
                "error": "encoded 7z next header (compressed header streams) is not decoded in this build",
            }
        if marker != 0x01:  # Header
            return {
                "ok": False, "encoded": False,
                "error": f"unsupported 7z next header marker 0x{marker:02x}",
            }
        entries: List[Dict[str, Any]] = []
        while pos < len(header):
            prop = header[pos]
            pos += 1
            if prop == 0x00:
                break
            if prop == 0x02:  # ArchiveProperties
                while True:
                    if pos >= len(header):
                        raise ValueError("truncated 7z archive properties")
                    sub = header[pos]
                    pos += 1
                    if sub == 0x00:
                        break
                    size, pos = _7z_read_number(header, pos)
                    pos += int(size)
                    if pos > len(header):
                        raise ValueError("truncated 7z archive property")
            elif prop == 0x04:  # MainStreamsInfo
                pos = _7z_parse_streams_info(header, pos)
            elif prop == 0x05:  # FilesInfo
                entries = _7z_parse_files_info(header, pos)
                break
            elif prop == 0x03:  # AdditionalStreamsInfo
                return {
                    "ok": False, "encoded": False,
                    "error": "7z additional streams info is not decoded in this build",
                }
            else:
                return {
                    "ok": False, "encoded": False,
                    "error": f"unsupported 7z header property 0x{prop:02x}",
                }
        return {"ok": True, "encoded": False, "entries": entries}
    except (ValueError, IndexError, struct.error) as exc:
        return {"ok": False, "encoded": False, "error": f"7z header parse error: {exc}"}


def triage_7z(raw: bytes, filename: str) -> Dict[str, Any]:
    st = _st()
    started = time.monotonic()
    deadline = started + st.BINARY_MAX_SECONDS
    findings: List[Dict[str, Any]] = []
    reasons: List[str] = []
    malformed: List[str] = []
    entries: List[Dict[str, Any]] = []
    header_valid = False
    header_parsed = False
    header_encoded = False
    start_crc_ok = False
    version = ""
    next_offset = 0
    next_size = 0
    if len(raw) < 32:
        malformed.append("7z signature header truncated (<32 bytes)")
    else:
        version = f"{raw[6]}.{raw[7]}"
        start_crc, next_offset, next_size, _next_crc = struct.unpack_from("<IQQI", raw, 8)
        computed_crc = zlib.crc32(raw[12:32]) & 0xffffffff
        start_crc_ok = computed_crc == start_crc
        if not start_crc_ok:
            malformed.append("7z start header CRC mismatch")
        elif next_offset > len(raw) - 32 or next_size > len(raw) - 32 - next_offset:
            malformed.append("7z next header offset/size exceeds file bounds")
        else:
            header_valid = True
            header_bytes = raw[32 + int(next_offset):32 + int(next_offset) + int(next_size)]
            parsed = _parse_7z_uncompressed_header(header_bytes)
            if parsed.get("ok"):
                header_parsed = True
                raw_entries = [item for item in (parsed.get("entries") or []) if isinstance(item, dict)]
                if len(raw_entries) > st.ARCHIVE_MAX_ENTRIES:
                    reasons.append(f"7z entry list capped at {st.ARCHIVE_MAX_ENTRIES} of {len(raw_entries)}")
                for item in raw_entries[:st.ARCHIVE_MAX_ENTRIES]:
                    raw_name = str(item.get("name") or "")
                    name = st._sanitize_member_name(raw_name)
                    is_dir = bool(item.get("is_dir"))
                    entry: Dict[str, Any] = {
                        "name": name, "archive_path": "", "size": None,
                        "compressed_size": None,
                        "type": "dir" if is_dir else "file",
                    }
                    if st._is_unsafe_member_path(raw_name):
                        entry["unsafe"] = True
                        entry["traversal"] = True
                        if len(findings) < st.MAX_FINDINGS:
                            findings.append(st._finding(
                                "archive_path_traversal", "archive", "high",
                                "7z member path is absolute or contains parent-directory traversal",
                                evidence=name, source="archive_metadata", method="7z_member_path_check",
                                member=name,
                                provenance={"kind": "observed", "method": "7z_member_path_check", "member": name},
                            ))
                    entries.append(entry)
                reasons.append(
                    f"7z header parsed: {len(raw_entries)} entry/entries listed; member contents are not decompressed"
                )
            else:
                header_encoded = bool(parsed.get("encoded"))
                error_text = str(parsed.get("error") or "next header could not be parsed")
                reasons.append(f"7z entry table not decoded: {error_text}")
    scan = st._scan_printable_strings(
        raw, deadline=deadline, source_label="7z_string", max_bytes=st.BINARY_STRINGS_SCAN_BYTES
    )
    for finding in scan["findings"]:
        if len(findings) < st.MAX_FINDINGS:
            findings.append(finding)
    if scan.get("timed_out"):
        reasons.append("7z string scan exceeded time budget")
    if scan.get("truncated"):
        reasons.append("7z string scan truncated by bounded limits")
    for item in malformed:
        if item not in reasons:
            reasons.append(item)
    if not reasons and not malformed:
        reasons.append("7z entry table not decoded; partial coverage")
    status = "partial"
    iocs = {key: sorted(values) for key, values in scan["iocs"].items()}
    network_literals = scan["network_literals"]
    indicator_count = len(findings) + sum(len(values) for values in network_literals.values())
    if indicator_count:
        verdict = "indicators_observed"
        verdict_reason = f"{indicator_count} indicator(s) extracted by bounded 7z header/string checks"
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])
    confidence, confidence_reason = (
        ("low", "7z member contents are not decompressed; only header/entry metadata + strings/IOC ran")
        if not indicator_count else ("low", "observed strings/header facts; 7z member content is not decompressed")
    )
    next_step = "extract/inspect 7z entries only in an isolated environment; do not treat as benign"
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran", "detail": "7z signature magic check"},
        {"name": "7z_header_verify", "status": "ran" if header_valid else "limit",
         "detail": "signature, start-header CRC and next-header offset/size bounds"},
        {"name": "strings_ioc_extract", "status": "limit" if scan.get("timed_out") or scan.get("truncated") else "ran",
         "detail": "bounded printable-string token/IOC scan"},
        {"name": "7z_entry_table_parse", "status": "ran" if header_parsed else ("limit" if header_valid else "skipped"),
         "detail": "uncompressed 7z next-header entry names/flags parsed" if header_parsed else "uncompressed entry table not available in this build"},
        {"name": "7z_entry_decompression", "status": "skipped", "detail": "7z member contents are not decompressed in this build"},
        {"name": "extraction", "status": "skipped", "detail": "archive members are never extracted to disk"},
        {"name": "execution", "status": "skipped", "detail": "archive members are never executed"},
    ]
    if malformed:
        checks.append({"name": "syntax_consistency", "status": "limit", "detail": "; ".join(malformed[:4])[:240]})
    structure = {
        "format": "7z", "version": version, "header_valid": header_valid,
        "start_header_crc_valid": start_crc_ok, "next_header_offset": int(next_offset),
        "next_header_size": int(next_size), "header_parsed": header_parsed,
        "header_encoded": header_encoded, "entries_count": len(entries),
        "malformed": malformed[:8],
    }
    archive = {
        "format": "7z", "status": status, "extracted_to_disk": False,
        "entries": entries[:st.ARCHIVE_MAX_ENTRIES], "entries_seen": len(entries),
        "header_parsed": header_parsed, "header_encoded": header_encoded,
        "reasons": reasons[:12],
        "limits": {"max_archive_entries": st.ARCHIVE_MAX_ENTRIES, "max_strings": st.BINARY_MAX_STRINGS},
    }
    unknowns = [
        "7z member contents are not decompressed in this build; entry names/flags come from the uncompressed next header when available",
        "encoded or compressed 7z headers and member contents are not decoded",
        "only header CRC/bounds, optional uncompressed entry metadata and bounded printable strings/IOC were checked",
        "archive is never extracted to disk or executed",
    ]
    parser = st._parser_info(
        "7z", specific=True, name="kraken-7z-header-parser",
        note="bounded 7z signature/header CRC/bounds, optional uncompressed entry-table metadata and printable-string/IOC scan; no member decompression",
    )
    limits = {
        **st._limits(),
        "max_archive_entries": st.ARCHIVE_MAX_ENTRIES,
        "max_strings": st.BINARY_MAX_STRINGS,
        "ioc_scan_bytes": st.BINARY_STRINGS_SCAN_BYTES,
        "max_archive_seconds": st.ARCHIVE_MAX_SECONDS,
    }
    return st._build_result(
        file_type="7z", language="7z", parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=findings, unknowns=unknowns, next_step=next_step,
        provenance_method="bounded_7z_header_parser", reasons=reasons,
        network_literals=network_literals, network_references=scan["network_references"],
        structure=structure, iocs=iocs, archive=archive,
    )


def triage_rar(raw: bytes, filename: str) -> Dict[str, Any]:
    st = _st()
    started = time.monotonic()
    deadline = started + st.BINARY_MAX_SECONDS
    findings: List[Dict[str, Any]] = []
    reasons: List[str] = []
    malformed: List[str] = []
    entries: List[Dict[str, Any]] = []
    encrypted = 0
    header_ok = False
    scan = st._scan_printable_strings(
        raw, deadline=deadline, source_label="rar_string", max_bytes=st.BINARY_STRINGS_SCAN_BYTES
    )
    for finding in scan["findings"]:
        if len(findings) < st.MAX_FINDINGS:
            findings.append(finding)
    if scan.get("timed_out"):
        reasons.append("RAR string scan exceeded time budget")
    try:
        import rarfile  # type: ignore

        try:
            with rarfile.RarFile(io.BytesIO(raw)) as archive:
                infos = archive.infolist()
                if len(infos) > st.RAR_MAX_ENTRIES:
                    reasons.append(f"RAR entry list capped at {st.RAR_MAX_ENTRIES} of {len(infos)}")
                for info in infos[:st.RAR_MAX_ENTRIES]:
                    raw_name = str(info.filename or "")
                    name = st._sanitize_member_name(raw_name)
                    unsafe = st._is_unsafe_member_path(raw_name)
                    is_encrypted = False
                    try:
                        is_encrypted = bool(info.needs_password())
                    except Exception:
                        is_encrypted = False
                    entry: Dict[str, Any] = {
                        "name": name, "size": max(0, int(getattr(info, "file_size", 0) or 0)),
                        "compressed_size": max(0, int(getattr(info, "compress_size", 0) or 0)),
                        "type": "dir" if bool(getattr(info, "is_dir", lambda: False)()) else "file",
                        "encrypted": is_encrypted,
                    }
                    if unsafe:
                        entry["unsafe"] = True
                        entry["traversal"] = True
                        findings.append(st._finding(
                            "archive_path_traversal", "archive", "high",
                            "RAR member path is absolute or contains parent-directory traversal",
                            evidence=name, source="archive_metadata", method="rar_member_path_check",
                            member=name,
                            provenance={"kind": "observed", "method": "rar_member_path_check", "member": name},
                        ))
                    if is_encrypted:
                        encrypted += 1
                    entries.append(entry)
                if infos and not entries:
                    entries = []
                header_ok = True
        except Exception as exc:
            malformed.append(f"RAR parse error: {type(exc).__name__}: {str(exc)[:180]}")
    except ImportError:
        reasons.append("rarfile is not available; RAR header parser did not run")
    if encrypted:
        reasons.append(f"encrypted RAR entries present ({encrypted}); content not inspectable")
    reasons.append("RAR member contents are not decompressed/extracted; only header/metadata/name and string checks ran")
    for item in malformed:
        if item not in reasons:
            reasons.append(item)
    status = "partial"
    iocs = {key: sorted(values) for key, values in scan["iocs"].items()}
    network_literals = scan["network_literals"]
    indicator_count = len(findings) + sum(len(values) for values in network_literals.values())
    if indicator_count:
        verdict = "indicators_observed"
        verdict_reason = f"{indicator_count} indicator(s) found in declared bounded RAR header checks"
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])
    confidence, confidence_reason = (
        "low", "RAR member contents are not decompressed; only header/names and strings/IOC ran"
    )
    next_step = "inspect RAR contents only in an isolated environment with a controlled unpacker; do not treat as benign"
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran", "detail": "RAR signature magic check"},
        {"name": "rar_header_parse", "status": "limit" if malformed or not header_ok else "ran",
         "detail": "rarfile bounded archive header/entry listing" if header_ok else "RAR header parse did not complete"},
        {"name": "archive_safety_checks", "status": "limit" if encrypted or any("capped" in item for item in reasons) else "ran",
         "detail": "member path traversal, entry count and encryption metadata checks"},
        {"name": "strings_ioc_extract", "status": "limit" if scan.get("timed_out") or scan.get("truncated") else "ran",
         "detail": "bounded printable-string token/IOC scan"},
        {"name": "rar_entry_decompression", "status": "skipped", "detail": "RAR member contents are not decompressed or extracted"},
        {"name": "execution", "status": "skipped", "detail": "archive members are never executed"},
    ]
    if malformed:
        checks.append({"name": "syntax_consistency", "status": "limit", "detail": "; ".join(malformed[:4])[:240]})
    archive = {
        "format": "rar", "status": status, "extracted_to_disk": False,
        "entries": entries[:st.RAR_MAX_ENTRIES], "entries_seen": len(entries),
        "encrypted_entries": encrypted, "reasons": reasons[:12],
        "limits": {"max_rar_entries": st.RAR_MAX_ENTRIES, "max_strings": st.BINARY_MAX_STRINGS},
    }
    structure = {
        "format": "rar", "header_ok": header_ok, "entries_count": len(entries),
        "encrypted_entries": encrypted, "malformed": malformed[:8],
        "archive": {"entries": entries[:50], "reasons": reasons[:8]},
    }
    unknowns = [
        "RAR member contents are never decompressed, extracted or executed in the Kraken process",
        "only archive header metadata, member names and bounded printable strings/IOC are inspected",
        "encrypted, malformed or over-limit RAR archives may not be fully inspected",
    ]
    parser = st._parser_info(
        "rar", specific=True, name="kraken-rar-header-parser",
        note="bounded rarfile header/name/encryption metadata scan; no member decompression or extraction",
    )
    limits = {
        **st._limits(),
        "max_rar_entries": st.RAR_MAX_ENTRIES,
        "max_strings": st.BINARY_MAX_STRINGS,
        "ioc_scan_bytes": st.BINARY_STRINGS_SCAN_BYTES,
    }
    return st._build_result(
        file_type="rar", language="rar", parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=findings, unknowns=unknowns, next_step=next_step,
        provenance_method="bounded_rar_header_parser", reasons=reasons,
        network_literals=network_literals, network_references=scan["network_references"],
        structure=structure, iocs=iocs, archive=archive,
    )


_MACHO_CPUS = {
    7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64",
    18: "ppc", 0x01000012: "ppc64",
}
_MACHO_FILETYPES = {
    1: "object", 2: "execute", 6: "dylib", 8: "bundle", 10: "dSYM", 11: "kext",
}
_SUSPICIOUS_MACHO_PATH = re.compile(
    r"(?i)^(?:/tmp/|/private/tmp/|/Users/Shared/|/var/tmp/|\.\./|"
    r"@(?:executable_path|loader_path|rpath)/[^\n]*\.\./)"
)


def triage_macho(raw: bytes, filename: str) -> Dict[str, Any]:
    st = _st()
    started = time.monotonic()
    deadline = started + st.BINARY_MAX_SECONDS
    findings: List[Dict[str, Any]] = []
    reasons: List[str] = []
    malformed: List[str] = []
    libraries: List[str] = []
    rpaths: List[str] = []
    segments: List[Dict[str, Any]] = []
    interpreter = ""
    code_signature = False
    entrypoint = ""
    metadata: Dict[str, Any] = {}
    fat_slices: List[Dict[str, Any]] = []
    magic = raw[:4]
    if magic == b"\xca\xfe\xba\xbe":
        if len(raw) < 8:
            malformed.append("fat Mach-O header truncated")
        else:
            count = struct.unpack_from(">I", raw, 4)[0]
            if not (1 <= count <= 16):
                malformed.append("fat Mach-O architecture count out of bounds")
            else:
                for index in range(count):
                    if 8 + (index + 1) * 20 > len(raw):
                        malformed.append("fat Mach-O slice table truncated")
                        break
                    cputype, cpusubtype, offset, size, align = struct.unpack_from(">IIIII", raw, 8 + index * 20)
                    fat_slices.append({
                        "cputype": cputype, "cpusubtype": cpusubtype, "offset": offset,
                        "size": size, "align": align, "cpu_name": _MACHO_CPUS.get(cputype, hex(cputype)),
                    })
                    if offset < 8 or size <= 0 or offset + size > len(raw):
                        malformed.append(f"fat Mach-O slice {index} out of file bounds")
        reasons.append("fat Mach-O wrapper: slices are listed but not individually parsed")
        metadata = {"format": "fat-macho", "slices": len(fat_slices), "slice_details": fat_slices[:16]}
    else:
        endian = "<" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
        is64 = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
        header_size = 32 if is64 else 28
        if len(raw) < header_size:
            malformed.append("Mach-O header truncated")
        else:
            if is64:
                _magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from(
                    endian + "IiiIIIII", raw, 0
                )
            else:
                _magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
                    endian + "IiiIIII", raw, 0
                )
            metadata = {
                "format": "Mach-O", "class": "Mach-O 64" if is64 else "Mach-O 32",
                "endianness": "little" if endian == "<" else "big",
                "cputype": cputype, "cpusubtype": cpusubtype,
                "cpu_name": _MACHO_CPUS.get(cputype, hex(cputype & 0xFFFFFFFF)),
                "filetype": filetype, "file_type_name": _MACHO_FILETYPES.get(filetype, str(filetype)),
                "ncmds": ncmds, "sizeofcmds": sizeofcmds, "flags": flags,
            }
            if ncmds > st.MACHO_MAX_COMMANDS:
                reasons.append(f"Mach-O load command count capped at {st.MACHO_MAX_COMMANDS} of {ncmds}")
            if sizeofcmds > len(raw) - header_size:
                malformed.append("Mach-O sizeofcmds exceeds file bounds")
            else:
                offset = header_size
                command_limit = min(ncmds, st.MACHO_MAX_COMMANDS)
                seen_libraries: set[str] = set()
                for command_index in range(command_limit):
                    if time.monotonic() > deadline:
                        reasons.append("Mach-O load command scan exceeded time budget")
                        break
                    if offset + 8 > len(raw):
                        malformed.append(f"Mach-O load command {command_index} header truncated")
                        break
                    cmd, cmdsize = struct.unpack_from(endian + "II", raw, offset)
                    if cmdsize < 8 or offset + cmdsize > len(raw):
                        malformed.append(f"Mach-O load command {command_index} size {cmdsize} out of bounds")
                        break
                    command_end = offset + cmdsize

                    def _lc_string(string_offset: int) -> str:
                        if string_offset < 8 or offset + string_offset >= command_end:
                            return ""
                        end = raw.find(b"\x00", offset + string_offset, command_end)
                        if end < 0:
                            end = command_end
                        return raw[offset + string_offset:end].decode("utf-8", errors="replace")[:512]

                    if cmd in (0x1, 0x19) and cmdsize >= (72 if cmd == 0x19 else 56):
                        segname = raw[offset + 8:offset + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")[:64]
                        if cmd == 0x19:
                            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(endian + "QQQQ", raw, offset + 24)
                            initprot = struct.unpack_from(endian + "I", raw, offset + 60)[0]
                            seg_flags = struct.unpack_from(endian + "I", raw, offset + 68)[0] if cmdsize >= 72 else 0
                        else:
                            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(endian + "IIII", raw, offset + 24)
                            initprot = struct.unpack_from(endian + "I", raw, offset + 44)[0]
                            seg_flags = struct.unpack_from(endian + "I", raw, offset + 52)[0]
                        if len(segments) < st.MACHO_MAX_SEGMENTS:
                            segments.append({
                                "name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                                "fileoff": fileoff, "filesize": filesize,
                                "initprot": initprot, "flags": seg_flags,
                            })
                        if (initprot & 0x4) and (initprot & 0x2) and len(segments) <= st.MACHO_MAX_SEGMENTS:
                            findings.append(st._finding(
                                "macho_wx_segment", "defense_evasion", "high",
                                "Mach-O segment is both writable and executable (W^X violation)",
                                evidence=f"segment={segname} initprot={initprot}", source="macho_content",
                                method="macho_segment_command",
                                provenance={"kind": "observed", "method": "macho_segment_command",
                                            "rule": "macho_wx_segment", "segment": segname, "initprot": initprot},
                            ))
                    elif cmd in (0xC, 0xD, 0x20, 0x80000018, 0x8000001F, 0x80000023) and cmdsize >= 24:
                        name_offset = struct.unpack_from(endian + "I", raw, offset + 8)[0]
                        library = _lc_string(name_offset)
                        if library and cmd != 0xD and library not in seen_libraries and len(libraries) < st.MACHO_MAX_LIBRARIES:
                            seen_libraries.add(library)
                            libraries.append(library)
                            if _SUSPICIOUS_MACHO_PATH.search(library):
                                findings.append(st._finding(
                                    "macho_suspicious_dylib_path", "loading", "medium",
                                    "Mach-O loads a dylib from a suspicious path",
                                    evidence=library, source="macho_content", method="macho_load_command",
                                    provenance={"kind": "observed", "method": "macho_load_command",
                                                "rule": "macho_suspicious_dylib_path", "library": library},
                                ))
                    elif cmd in (0xE, 0xF) and cmdsize >= 12:
                        name_offset = struct.unpack_from(endian + "I", raw, offset + 8)[0]
                        value = _lc_string(name_offset)
                        if value and not interpreter:
                            interpreter = value
                            if _SUSPICIOUS_MACHO_PATH.search(value):
                                findings.append(st._finding(
                                    "macho_suspicious_dylib_path", "loading", "medium",
                                    "Mach-O dynamic linker is in a suspicious path",
                                    evidence=value, source="macho_content", method="macho_load_command",
                                    provenance={"kind": "observed", "method": "macho_load_command",
                                                "rule": "macho_suspicious_dylib_path", "interpreter": value},
                                ))
                    elif cmd == 0x8000001C and cmdsize >= 12:
                        name_offset = struct.unpack_from(endian + "I", raw, offset + 8)[0]
                        value = _lc_string(name_offset)
                        if value and value not in rpaths and len(rpaths) < st.MACHO_MAX_LIBRARIES:
                            rpaths.append(value)
                            if _SUSPICIOUS_MACHO_PATH.search(value) or "/../" in value:
                                findings.append(st._finding(
                                    "macho_suspicious_rpath", "loading", "medium",
                                    "Mach-O runtime search path points to a suspicious location",
                                    evidence=value, source="macho_content", method="macho_load_command",
                                    provenance={"kind": "observed", "method": "macho_load_command",
                                                "rule": "macho_suspicious_rpath", "rpath": value},
                                ))
                    elif cmd == 0x1D and cmdsize >= 16:
                        dataoff, datasize = struct.unpack_from(endian + "II", raw, offset + 8)
                        code_signature = True
                        if dataoff + datasize > len(raw):
                            reasons.append("Mach-O LC_CODE_SIGNATURE points outside file bounds")
                    elif cmd == 0x80000028 and cmdsize >= 24:
                        entryoff = struct.unpack_from(endian + "Q", raw, offset + 8)[0]
                        entrypoint = f"offset:{entryoff}"
                    elif cmd in (0x4, 0x5) and not entrypoint:
                        entrypoint = "thread_state"
                    offset += cmdsize
                if len(segments) >= st.MACHO_MAX_SEGMENTS:
                    reasons.append(f"Mach-O segment count capped at {st.MACHO_MAX_SEGMENTS}")
    scan = st._scan_printable_strings(
        raw, deadline=deadline, source_label="macho_string", max_bytes=st.BINARY_STRINGS_SCAN_BYTES
    )
    for finding in scan["findings"]:
        if len(findings) < st.MAX_FINDINGS:
            findings.append(finding)
    if scan.get("timed_out"):
        reasons.append("Mach-O string scan exceeded time budget")
    if scan.get("truncated"):
        reasons.append("Mach-O string scan truncated by bounded limits")
    if len(findings) > st.MAX_FINDINGS:
        findings = findings[:st.MAX_FINDINGS]
        reasons.append(f"finding output capped at {st.MAX_FINDINGS}")
    for item in malformed:
        if item not in reasons:
            reasons.append(item)
    status = "partial" if reasons or malformed else "complete"
    iocs = {key: sorted(values) for key, values in scan["iocs"].items()}
    network_literals = scan["network_literals"]
    indicator_count = len(findings) + sum(len(values) for values in network_literals.values())
    if indicator_count:
        verdict = "indicators_observed"
        verdict_reason = f"{indicator_count} indicator(s) found in declared bounded Mach-O checks"
    elif status == "complete":
        verdict = "no_indicators_in_declared_checks"
        verdict_reason = (
            "declared bounded Mach-O header/load-command/string checks found no suspicious dylib/rpath, "
            "W^X segment, literal or network indicator; this is not a benign verdict"
        )
    else:
        verdict = "inconclusive"
        verdict_reason = "analysis partial: " + "; ".join(reasons[:4])
    if verdict == "indicators_observed":
        confidence, confidence_reason = (
            ("medium" if status == "complete" else "low"),
            "observed Mach-O header/string facts; binary is never executed or disassembled",
        )
    elif status == "complete":
        confidence, confidence_reason = ("medium", "bounded Mach-O header/load-command/string checks completed; binary is never executed")
    else:
        confidence, confidence_reason = ("low", "analysis partial: Mach-O parser limit, malformed data or string scan limit")
    if status == "partial" and verdict != "indicators_observed":
        next_step = "review Mach-O parse/limit reasons manually; do not treat as benign; run only in an isolated macOS environment"
    elif verdict == "indicators_observed":
        next_step = "review Mach-O findings and libraries/rpaths; use Aegis deep static or an isolated detonator for behaviour"
    else:
        next_step = "no indicators in declared bounded Mach-O checks only; do not treat as benign; behaviour requires dynamic confirmation"
    checks: List[Dict[str, str]] = [
        {"name": "format_detection", "status": "ran", "detail": "Mach-O magic/content check"},
        {"name": "macho_header_parse", "status": "limit" if malformed or (len(raw) < (32 if magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf") else 28)) else "ran",
         "detail": "Mach-O header fields and load-command bounds"},
        {"name": "macho_load_command_scan", "status": "limit" if any("command" in item for item in reasons) else "ran",
         "detail": "bounded load commands: dylibs, rpaths, interpreter, code signature, entrypoint"},
        {"name": "macho_segment_scan", "status": "limit" if any("segment count" in item for item in reasons) else "ran",
         "detail": "bounded segment names/protections and W^X check"},
        {"name": "strings_ioc_extract", "status": "limit" if scan.get("timed_out") or scan.get("truncated") else "ran",
         "detail": "bounded printable-string token/IOC scan"},
        {"name": "disassembly", "status": "skipped", "detail": "Mach-O code is never disassembled"},
        {"name": "execution", "status": "skipped", "detail": "Mach-O binary is never executed"},
    ]
    if malformed:
        checks.append({"name": "syntax_consistency", "status": "limit", "detail": "; ".join(malformed[:4])[:240]})
    if any("time budget" in item for item in reasons):
        checks.append({"name": "time_budget", "status": "limit", "detail": f"Mach-O scan stopped at {st.BINARY_MAX_SECONDS} s budget"})
    structure = {
        "format": "macho", "magic": magic.hex(), "metadata": metadata,
        "segments": segments[:st.MACHO_MAX_SEGMENTS], "libraries": libraries[:st.MACHO_MAX_LIBRARIES],
        "rpaths": rpaths[:st.MACHO_MAX_LIBRARIES], "interpreter": interpreter,
        "code_signature": code_signature, "entrypoint": entrypoint,
        "fat_slices": fat_slices[:16] if fat_slices else [],
        "malformed": malformed[:8], "truncated": bool(reasons),
    }
    unknowns = [
        "Mach-O binary is never executed, loaded or disassembled",
        "code signature presence is recorded but not cryptographically verified; no entitlements/notarization check",
        "fat Mach-O slices are listed but not individually parsed; only printable strings/IOC are scanned",
        "obfuscated or dynamically loaded libraries may hide indicators",
    ]
    parser = st._parser_info(
        "macho", specific=True, name="kraken-macho-parser",
        note="bounded Mach-O header/load-command/segment parser plus printable-string/IOC checks; no disassembly",
    )
    limits = {
        **st._limits(),
        "max_macho_commands": st.MACHO_MAX_COMMANDS,
        "max_macho_libraries": st.MACHO_MAX_LIBRARIES,
        "max_macho_segments": st.MACHO_MAX_SEGMENTS,
        "max_binary_seconds": st.BINARY_MAX_SECONDS,
        "max_strings": st.BINARY_MAX_STRINGS,
        "ioc_scan_bytes": st.BINARY_STRINGS_SCAN_BYTES,
    }
    return st._build_result(
        file_type="macho", language="macho", parser=parser, status=status,
        verdict=verdict, verdict_reason=verdict_reason, confidence=confidence,
        confidence_reason=confidence_reason, checks=checks, limits=limits,
        findings=findings, unknowns=unknowns, next_step=next_step,
        provenance_method="bounded_macho_parser", reasons=reasons,
        network_literals=network_literals, network_references=scan["network_references"],
        structure=structure, iocs=iocs,
    )
