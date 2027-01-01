"""Policy di rischio e triage: quando creare alert vs log-only, muting post-resolve."""
from __future__ import annotations

from typing import Any, Optional

from app.services.detection_context import is_signed_verified

# Regole rumorose su binari Authenticode validi: log-only, niente alert SOC.
TRUSTED_SUPPRESS_RULE_IDS = frozenset({
    "AEGIS-S004",  # user-writable path (VS Code portable, installer in Downloads)
    "AEGIS-S009",
    "AEGIS-S010",
    "AEGIS-S012",
    "AEGIS-S014",
})

# Basename noti: path user-writable + firmati = rumore dev workstation (non alert).
_KNOWN_SIGNED_APP_NAMES = frozenset({
    "code.exe", "code - insiders.exe", "cursor.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "slack.exe", "discord.exe", "teams.exe", "zoom.exe",
    "devenv.exe", "idea64.exe", "pycharm64.exe", "webstorm64.exe",
    "spotify.exe", "steam.exe", "discordptb.exe",
})


def _basename(name: Optional[str]) -> str:
    if not name:
        return ""
    n = name.replace("\\", "/").lower().strip()
    return n.rsplit("/", 1)[-1]


def should_skip_trusted_noisy_rule(rule_id: str, rule_result: Any, event: Any) -> bool:
    """True => regola ha matchato ma non deve contribuire a un alert."""
    if rule_id not in TRUSTED_SUPPRESS_RULE_IDS:
        return False
    if not is_signed_verified(event):
        return False
    conf = getattr(rule_result, "confidence", None) or "medium"
    return conf == "low"


def apply_rule_evidence_caps(rules: list[Any]) -> list[str]:
    """Cap di evidenza sul set di regole che compone un alert.

    Un match solo sul path (S004) non puo' restare HIGH senza un secondo
    indicatore comportamentale: viene declassato a MEDIUM nel risultato
    dell'alert (la regola resta nel catalogo col suo peso base).
    """
    from app.core.severity import normalize as normalize_severity

    path_only_ids = {"AEGIS-S004"}
    ids = {str(getattr(r, "rule_id", "") or "") for r in rules}
    if not ids or not ids <= path_only_ids:
        return []
    notes: list[str] = []
    for rule in rules:
        sev = normalize_severity(getattr(rule, "severity", None))
        if sev in {"HIGH", "CRITICAL"}:
            rule.severity = "MEDIUM"
            if str(getattr(rule, "confidence", "") or "").lower() == "high":
                rule.confidence = "medium"
            notes.append(f"path_only_severity_capped:{sev}->MEDIUM")
    return notes


def should_skip_known_signed_app_path(event: Any, rule_id: str) -> bool:
    """IDE/browser firmati da Downloads/AppData: S004/S014 path-only."""
    if rule_id not in ("AEGIS-S004", "AEGIS-S014"):
        return False
    if not is_signed_verified(event):
        return False
    base = _basename(getattr(event, "process_name", None) or getattr(event, "process_path", None))
    return base in _KNOWN_SIGNED_APP_NAMES


HIGH_PREVALENCE_CONTEXT_MIN_SEEN = 5


def should_skip_high_prevalence_context(
    rule_id: str, rule_result: Any, event: Any, ctx: Any,
) -> bool:
    """Context layer per processi firmati e ad alta prevalenza.

    Non e' una allowlist per nome: richiede firma verificata, regola di
    contesto (path/lineage/interprete/LOLBin/beacon), nessun marcatore di
    abuso e almeno ``HIGH_PREVALENCE_CONTEXT_MIN_SEEN`` avvistamenti
    precedenti. Un binario non firmato o con abuso non viene mai escluso.
    """
    from app.services.execution_trust import CONTEXT_RULE_IDS, has_abuse_marker

    if rule_id not in CONTEXT_RULE_IDS:
        return False
    if has_abuse_marker(event):
        return False
    if not is_signed_verified(event):
        return False
    prevalence = ctx.get("prevalence") if isinstance(ctx, dict) else None
    if not isinstance(prevalence, dict):
        return False
    try:
        seen = int(prevalence.get("seen_count") or 0)
    except (TypeError, ValueError):
        return False
    if seen < HIGH_PREVALENCE_CONTEXT_MIN_SEEN:
        return False
    confidence = str(getattr(rule_result, "confidence", "") or "").lower()
    return confidence in {"low", "medium"}
