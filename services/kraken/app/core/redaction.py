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

# Authorization schemes: Basic/Bearer etc. must be handled before key=value
# so the token after the scheme is never left in clear.
_AUTH_SCHEME = re.compile(
    r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token|digest))\s+[^\s\"']+"
)
_COOKIE_HEADER = re.compile(
    r"(?i)\b((?:set-)?cookie\s*:\s*)(\"[^\"]*\"|'[^']*'|[^'\"\r\n]+)(['\"]?)"
)
_URL_USERINFO = re.compile(r"(?i)(https?://[^/\s:@]+:)([^@\s/]+)(@)")
_KEY_VALUE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|sessionid|session[_-]?id|csrf(?:token)?)\s*([=:])\s*(\"[^\"]*\"|'[^']*'|[^\s\"';|&]+)"
)
_CURL_USER = re.compile(
    r"(?i)((?:^|\s)(?:curl|wget|http)\b[^|;&]*?\s(?:-u|--user|--http-user)\s+)([^\s:]+):([^\s\"';|&]+)"
)
_SSHPASS = re.compile(r"(?i)\b(sshpass\s+-p)\s*(\"[^\"]*\"|'[^']*'|\S+)")
_WGET_PASSWORD = re.compile(r"(?i)(--(?:http-)?password[=\s]+)(\"[^\"]*\"|'[^']*'|\S+)")
_EXPORT_SECRET = re.compile(
    r"(?i)\b(export\s+[A-Z0-9_]*(?:PASS|TOKEN|KEY|SECRET|CRED)[A-Z0-9_]*\s*=\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s;|&]+)"
)


def redact_command(text: object) -> str:
    """Mask literal secret values in one captured command string."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    value = text[:MAX_TEXT]
    value = _AUTH_SCHEME.sub(lambda m: f"{m.group(1)} ***", value)
    value = _COOKIE_HEADER.sub(lambda m: f"{m.group(1)}***{m.group(3)}", value)
    value = _URL_USERINFO.sub(lambda m: f"{m.group(1)}***{m.group(3)}", value)
    value = _KEY_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}***", value)
    value = _CURL_USER.sub(lambda m: f"{m.group(1)}{m.group(2)}:***", value)
    value = _SSHPASS.sub(lambda m: f"{m.group(1)} ***", value)
    value = _WGET_PASSWORD.sub(lambda m: f"{m.group(1)}***", value)
    value = _EXPORT_SECRET.sub(lambda m: f"{m.group(1)}***", value)
    return value


def redact_commands(commands: Iterable[object] | None, limit: int = 512) -> list[str]:
    """Redact and bound a command list, preserving order and duplicates."""
    if not commands:
        return []
    result: list[str] = []
    for item in commands:
        text = item if isinstance(item, str) else ("" if item is None else str(item))
        result.append(redact_command(text)[:limit])
    return result
