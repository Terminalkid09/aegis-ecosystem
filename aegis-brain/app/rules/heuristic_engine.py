from app.core.severity import SEV_LOW
from typing import Optional, Any, Dict
import re
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update
from app.database.models import CustomRule
from app.rules.rule_definitions import ALL_RULES, RuleResult, stamp_result
from app.core.logging import get_logger

logger = get_logger(__name__)

# Process names that should NEVER trigger alerts (legitimate system/third-party processes)
ALWAYS_ALLOW_PROCESS_NAMES = {
    "updater.exe", "update.exe", "chrome_updater.exe", "firefox_updater.exe",
    "msedge_updater.exe", "brave_updater.exe", "opera_autoupdate.exe",
    "sophosupdate.exe", "sophosupdater.exe",
}

# Directory standard da cui un updater legittimo puo' girare. L'allowlist NON
# si applica fuori da qui (audit: updater.exe in %TEMP% con mimikatz in
# command_line passava inosservato).
_ALLOW_SAFE_PATH_PREFIXES = (
    "c:/program files/", "c:/program files (x86)/",
    "c:/windows/system32/", "c:/windows/syswow64/",
    "/usr/bin/", "/bin/", "/opt/",
)


def _allowlisted_and_safe(event: Any) -> bool:
    """True solo se nome in allowlist E path in directory standard.

    Il solo nome non basta mai: il malware si rinomina updater.exe.
    """
    proc_name = (getattr(event, "process_name", None) or getattr(event, "name", None) or "")
    if proc_name.lower().strip() not in ALWAYS_ALLOW_PROCESS_NAMES:
        return False
    path = (getattr(event, "process_path", None) or "").replace("\\", "/").lower()
    return path.startswith(_ALLOW_SAFE_PATH_PREFIXES)

from app.core.severity import SEVERITY_WEIGHT  # noqa: E402  (single source, C2)

class AnalysisResult:
    def __init__(self):
        self.is_threat: bool = False
        self.severity: str = SEV_LOW
        self.description: str = ""
        self.rule_count: int = 0
        self.evidence_quality: Optional[dict] = None
        self.mitre_tactic: Optional[str] = None
        self.mitre_technique: Optional[str] = None
        self.mitre_technique_id: Optional[str] = None
        self.triggered_rules: list = []
        self.auto_remediation: Optional[str] = None
        self.auto_remediation_blocked_by_profile: bool = False

def _check_whitelist(rule: CustomRule, hostname: Optional[str], ip: Optional[str]) -> bool:
    if not rule.whitelist:
        return True
    whitelist = rule.whitelist
    if isinstance(whitelist, dict):
        excluded_hostnames = whitelist.get("hostnames", [])
        excluded_ips = whitelist.get("ips", [])
        if hostname and hostname in excluded_hostnames:
            return False
        if ip and ip in excluded_ips:
            return False
    return True


def custom_rule_matches(crule: Any, event: Any) -> bool:
    """Evaluate a custom rule against an event object or plain dict.

    Shared by the Redis engine and the HTTP telemetry path so that a rule
    with multi-field ``conditions`` behaves the same on both.
    """
    hostname = _match_event_field(event, "hostname")
    ip = _match_event_field(event, "ip_address") or _match_event_field(event, "ipAddress")
    if not _check_whitelist(crule, hostname, ip):
        return False
    conditions = getattr(crule, "conditions", None)
    if conditions and isinstance(conditions, dict):
        logic = conditions.get("logic", "and")
        items = conditions.get("conditions", [])
        if not isinstance(items, list) or not items:
            return False
        if logic == "or":
            return any(_eval_condition(event, c) for c in items if isinstance(c, dict))
        return all(_eval_condition(event, c) for c in items if isinstance(c, dict))
    field_val = _match_event_field(event, getattr(crule, "target_field", ""))
    if not field_val or not isinstance(field_val, str):
        return False
    try:
        return bool(re.search(crule.pattern, field_val, re.IGNORECASE))
    except re.error:
        return False

def _match_event_field(event: Any, field: str) -> Optional[str]:
    """Risoluzione campo con alias camelCase/snake_case (audit: "commandLine"
    non matchava mai perche' `field.lower()` produce "commandline")."""
    snake = re.sub(r"(?<!^)(?=[A-Z])", "_", field).lower()
    if isinstance(event, dict):
        for key in (field, snake, field.lower()):
            value = event.get(key)
            if isinstance(value, str):
                return value
        return None
    value = getattr(event, field, None)
    if isinstance(value, str):
        return value
    value = getattr(event, snake, None)
    if isinstance(value, str):
        return value
    return getattr(event, field.lower(), None)

def _eval_condition(event: Any, cond: Dict) -> bool:
    field = cond.get("target_field", "")
    pattern = cond.get("pattern", "")
    operator = cond.get("operator", "regex")
    value = _match_event_field(event, field)
    if value is None or not isinstance(value, str):
        return False
    if operator == "regex":
        try:
            return bool(re.search(pattern, value, re.IGNORECASE))
        except re.error:
            return False
    elif operator == "equals":
        return value.lower() == pattern.lower()
    elif operator == "contains":
        return pattern.lower() in value.lower()
    elif operator == "not_equals":
        return value.lower() != pattern.lower()
    return False

def is_regex_safe(pattern: str) -> Optional[str]:
    """Rifiuta regex custom pericolose (audit ReDoS): ritorna il motivo del
    rifiuto oppure None se accettabile. Controlli statici (niente timing
    flaky): lunghezza, compilabilita', quantificatori annidati."""
    if not isinstance(pattern, str) or not pattern:
        return "empty pattern"
    if len(pattern) > 200:
        return "pattern too long (max 200)"
    try:
        re.compile(pattern, re.IGNORECASE)
    except re.error as e:
        return f"invalid regex: {e}"
    # Quantificatore dentro gruppo quantificato (o alternanza dentro gruppo
    # ripetuto in modo illimitato): (a+)+, (x*)*, (a|b)+ — classici ReDoS.
    # Le ripetizioni limitate ((a|b){2,4}) restano ammesse.
    depth = 0
    inner_complex = [False]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "(":
            depth += 1
            inner_complex.append(False)
        elif ch == ")":
            if depth <= 0:
                return "unbalanced parenthesis"
            inner = inner_complex.pop()
            depth -= 1
            nxt = pattern[i + 1] if i + 1 < n else ""
            unbounded = nxt in "+*" or (
                nxt == "{" and not _bounded_repeat(pattern[i + 1:])
            )
            if inner and unbounded:
                return "nested quantifier (ReDoS risk)"
        elif (ch in "+*{" or ch == "|") and depth > 0:
            inner_complex[depth] = True
        i += 1
    if depth != 0:
        return "unbalanced parenthesis"
    return None


def _bounded_repeat(tail: str) -> bool:
    """True per {m,n} con entrambi numerici (ripetizione limitata)."""
    return bool(re.match(r"\{\d+,\d+\}", tail))


class HeuristicEngine:
    async def analyze(
        self,
        event: Any,
        db: Optional[AsyncSession] = None,
        detection_profile: str = "standard",
    ) -> AnalysisResult:
        result = AnalysisResult()
        triggered_rules: list[RuleResult] = []
        auto_remediation: Optional[str] = None
        from app.services.detection_profile import is_dev
        dev_profile = is_dev(detection_profile)

        # Skip analysis for known legitimate processes SOLO da path sicuri
        # (il solo nome e' aggirabile rinominando il malware).
        if _allowlisted_and_safe(event):
            return result
        from app.services.system_processes import is_protected_event
        if is_protected_event(event):
            return result

        # 1. Evaluate Static Definitions
        from app.rules.rule_definitions import is_canary_rule
        from app.services.alert_policy import (
            TRUSTED_SUPPRESS_RULE_IDS,
            apply_rule_evidence_caps,
            should_skip_known_signed_app_path,
            should_skip_trusted_noisy_rule,
        )
        from app.services.detection_context import is_signed_verified
        from app.services.detection_quality import (
            apply_evidence_penalty,
            assess_event_evidence,
        )
        from app.services.execution_trust import (
            should_skip_agent_helper,
            should_skip_dev_host_activity,
            should_skip_dev_runtime,
        )
        trusted_signed = is_signed_verified(event)
        for rule_fn in ALL_RULES:
            try:
                rule_result = rule_fn(event)
                if rule_result.triggered:
                    stamp_result(rule_fn, rule_result)
                    rule_id = getattr(rule_result, "rule_id", "")
                    if trusted_signed and rule_id in TRUSTED_SUPPRESS_RULE_IDS:
                        rule_result.confidence = "low"
                    if is_canary_rule(rule_id):
                        logger.warning(
                            "CANARY %s v%s would alert on %s",
                            rule_id, getattr(rule_result, "version", "?"),
                            getattr(event, "process_name", None),
                        )
                    elif should_skip_known_signed_app_path(event, rule_id):
                        logger.info("Known-app suppressed %s on %s (signed)", rule_id, getattr(event, "process_name", None))
                    elif should_skip_trusted_noisy_rule(rule_id, rule_result, event):
                        logger.info("Trusted-suppressed %s on %s (signed)", rule_id, getattr(event, "process_name", None))
                    elif should_skip_agent_helper(rule_id, event):
                        logger.debug("Agent-helper suppressed %s on %s", rule_id, getattr(event, "process_name", None))
                    elif should_skip_dev_host_activity(rule_id, event):
                        logger.debug("Dev-host suppressed %s on %s", rule_id, getattr(event, "process_name", None))
                    elif should_skip_dev_runtime(rule_id, event):
                        logger.debug("Dev-runtime suppressed %s on %s", rule_id, getattr(event, "process_name", None))
                    else:
                        triggered_rules.append(rule_result)
            except Exception as e:
                try:
                    from app.core.metrics import inc, fmt_labels
                    inc("aegis_rule_errors_total", 1, fmt_labels(
                        rule=getattr(rule_fn, "__name__", "unknown")))
                except Exception:
                    pass
                logger.error("Error in static rule: %s", str(e))

        # 2. Evaluate Dynamic Database Rules (skip if no db session)
        if db is not None:
            try:
                custom_rules_result = await db.execute(select(CustomRule).where(CustomRule.is_active == True))
                custom_rules = custom_rules_result.scalars().all()

                for crule in custom_rules:
                    try:
                        if not custom_rule_matches(crule, event):
                            continue
                        triggered_rules.append(RuleResult(
                            triggered=True,
                            severity=crule.severity,
                            description=f"[CUSTOM RULE: {crule.name}] Match on {crule.target_field}='{getattr(event, crule.target_field, '')}'",
                            mitre_tactic=crule.mitre_tactic,
                            mitre_technique=crule.mitre_technique,
                            mitre_technique_id=crule.mitre_technique_id,
                        ))

                        # Update counter
                        now = datetime.now(timezone.utc)
                        await db.execute(
                            update(CustomRule)
                            .where(CustomRule.id == crule.id)
                            .values(trigger_count=CustomRule.trigger_count + 1, last_triggered=now)
                        )

                        if crule.auto_remediation:
                            if dev_profile:
                                # Dev profile keeps the alert, never authorizes
                                # automatic remediation.
                                result.auto_remediation_blocked_by_profile = True
                            else:
                                auto_remediation = crule.auto_remediation

                    except Exception as e:
                        logger.error("Error evaluating custom rule '%s': %s", crule.name, str(e))

            except Exception as e:
                logger.error("Error fetching custom rules: %s", str(e))

        if not triggered_rules:
            return result

        apply_rule_evidence_caps(triggered_rules)
        # Qualita' esplicita (degraded/polling): cap prudente su severita' e
        # confidenza. I campi mancanti sono gia' gestiti nel percorso di ingest.
        assessment = assess_event_evidence(event)
        explicit_issues = [
            item for item in assessment.get("issues", [])
            if not str(item).startswith("missing_")
        ]
        worst = max(triggered_rules, key=lambda r: SEVERITY_WEIGHT.get(r.severity, 0))
        if explicit_issues:
            capped, capped_conf, _ = apply_evidence_penalty(
                worst.severity, worst.confidence,
                {"degraded": True, "issues": explicit_issues, "missing": []},
            )
            worst.severity = capped
            worst.confidence = capped_conf
            result.evidence_quality = {
                "issues": explicit_issues, "degraded": True,
            }
        result.is_threat = True
        result.severity = worst.severity
        result.description = worst.description
        result.rule_count = len(triggered_rules)
        result.mitre_tactic = worst.mitre_tactic
        result.mitre_technique = worst.mitre_technique
        result.mitre_technique_id = worst.mitre_technique_id
        result.triggered_rules = triggered_rules
        result.auto_remediation = auto_remediation

        logger.info("THREAT DETECTED: %s | severity=%s | mitre=%s",
                     getattr(event, "process_name", "unknown"), result.severity, result.mitre_technique_id)
        return result
