"""Best-effort redaction of secret values in captured command text (K3).

Keeps the command structure useful as evidence and masks only the literal
secret value with ``***``.  The removed value is never returned or logged.
This is a defence layer, not a guarantee: an unusual encoding or an
unrecognised tool option can still carry a secret.
"""
from __future__ import annotations

import re
from typing import Iterable

MAX_TEXT = 4096
MAX_CONSOLE_TEXT = 8192
CONSOLE_REDACTION_NOTE = (
    "best-effort redaction of literal secrets in console lines; "
    "ANSI control sequences are stripped before masking; "
    "kernel/userland output is untrusted and may use unrecognised formats"
)

# Strip terminal control sequences before matching so coloured or cursor-
# addressed output cannot split a secret keyword (for example pass<esc>[0mword=).
_ANSI_ESCAPE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07]*\x07"
    r"|\x1b[0-~]"
)
# Authorization schemes: Basic/Bearer etc. must be handled before key=value
# so the token after the scheme is never left in clear.
_AUTH_SCHEME = re.compile(
    r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token|digest))\s+[^\s\"']+"
)
_COOKIE_HEADER = re.compile(
    r"(?i)\b((?:set-)?cookie\s*:\s*)(\"[^\"]*\"?|'[^']*'?|[^'\"\r\n]+)(['\"]?)"
)
_URL_USERINFO = re.compile(r"(?i)(https?://[^/\s:@]+:)([^@\s/]+)(@)")
_JSON_KEY_VALUE = re.compile(
    r"(?i)([\"'])(password|passwd|pwd|userpass|pass(?:code|phrase)?|secret|token|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|sessionid|"
    r"session[_-]?id|csrf(?:token)?)\1(\s*:\s*)"
    r"(\"(?:\\.|[^\"\\])*\"?|'(?:\\.|[^'\\])*'?|[^,}\]\s]+)"
)
_KEY_VALUE = re.compile(
    r"(?i)\b(password|passwd|pwd|userpass|pass(?:code|phrase)?|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|sessionid|session[_-]?id|csrf(?:token)?)\s*([=:])\s*(\"[^\"]*\"?|'[^']*'?|[^\s\"';|&]+)"
)
_CURL_USER = re.compile(
    r"(?i)((?:^|\s)(?:curl|wget|http)\b[^|;&]*?\s(?:-u|--user|--http-user)\s+)([^\s:]+):([^\s\"';|&]+)"
)
_SSHPASS = re.compile(r"(?i)\b(sshpass\s+-p)\s*(\"[^\"]*\"?|'[^']*'?|\S+)")
_WGET_PASSWORD = re.compile(r"(?i)(--(?:http-)?password[=\s]+)(\"[^\"]*\"?|'[^']*'?|\S+)")
_EXPORT_SECRET = re.compile(
    r"(?i)\b(export\s+[A-Z0-9_]*(?:PASS|TOKEN|KEY|SECRET|CRED)[A-Z0-9_]*\s*=\s*)"
    r"(\"[^\"]*\"?|'[^']*'?|[^\s;|&]+)"
)
_ENV_SECRET = re.compile(
    r"(?i)\b([A-Z][A-Z0-9_]*(?:PASS|PASSWORD|PASSWD|TOKEN|SECRET|API_?KEY|"
    r"ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL)[A-Z0-9_]*\s*=\s*)"
    r"(\"[^\"]*\"?|'[^']*'?|[^\s;|&]+)"
)
_MYSQL_PASSWORD = re.compile(
    r"(?i)(\bmysql(?:dump|admin|sh)?\b[^\r\n|;&]*?\s-p)([^\s\"';|&]+)"
)
_REDIS_PASSWORD = re.compile(
    r"(?i)(\bredis-cli\b[^\r\n|;&]*?\s(?:-a|--pass)\s+)"
    r"(\"[^\"]*\"?|'[^']*'?|[^\s\"';|&]+)"
)
_BEARER_TOKEN = re.compile(
    r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})"
)


def _mask_secrets(value: str) -> str:
    value = _ANSI_ESCAPE.sub("", value)
    value = _AUTH_SCHEME.sub(lambda m: f"{m.group(1)} ***", value)
    value = _COOKIE_HEADER.sub(lambda m: f"{m.group(1)}***{m.group(3)}", value)
    value = _JSON_KEY_VALUE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(1)}{m.group(3)}***", value
    )
    value = _URL_USERINFO.sub(lambda m: f"{m.group(1)}***{m.group(3)}", value)
    value = _KEY_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}***", value)
    value = _CURL_USER.sub(lambda m: f"{m.group(1)}{m.group(2)}:***", value)
    value = _SSHPASS.sub(lambda m: f"{m.group(1)} ***", value)
    value = _WGET_PASSWORD.sub(lambda m: f"{m.group(1)}***", value)
    value = _EXPORT_SECRET.sub(lambda m: f"{m.group(1)}***", value)
    value = _ENV_SECRET.sub(lambda m: f"{m.group(1)}***", value)
    value = _MYSQL_PASSWORD.sub(lambda m: f"{m.group(1)}***", value)
    value = _REDIS_PASSWORD.sub(lambda m: f"{m.group(1)}***", value)
    value = _BEARER_TOKEN.sub(lambda m: f"{m.group(1)}***", value)
    return value


def redact_command(text: object) -> str:
    """Mask literal secret values in one captured command string."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    return _mask_secrets(text[:MAX_TEXT])


def redact_console(text: object, max_chars: int = MAX_CONSOLE_TEXT) -> str:
    """Redact and bound a multi-line console excerpt, keeping line structure.

    Each line goes through :func:`redact_command` so the same secret shapes
    used for captured commands are masked. ANSI control sequences are stripped
    before masking. The tail is bounded to ``max_chars`` characters; masking
    replaces a value with ``***`` so the output never grows. This is
    best-effort redaction, not a guarantee.
    """
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    limit = max(0, int(max_chars))
    if limit == 0:
        return ""
    value = text[-limit:] if len(text) > limit else text
    out: list[str] = []
    remaining = limit
    for line in value.splitlines(keepends=True):
        if remaining <= 0:
            break
        ending = ""
        body = line
        for suffix in ("\r\n", "\n", "\r"):
            if body.endswith(suffix):
                ending = suffix
                body = body[: -len(suffix)]
                break
        piece = _mask_secrets(body) + ending
        out.append(piece[:remaining])
        remaining -= len(piece)
    return "".join(out)[:limit]


def redact_commands(commands: Iterable[object] | None, limit: int = 512) -> list[str]:
    """Redact and bound a command list, preserving order and duplicates."""
    if not commands:
        return []
    result: list[str] = []
    for item in commands:
        text = item if isinstance(item, str) else ("" if item is None else str(item))
        result.append(redact_command(text)[:limit])
    return result
