"""Correlazione multi-evento: threshold e sequence.

Perché esiste: la maggior parte degli attacchi reali non è un singolo evento
straordinario ma una **sequenza** di eventi normali. Cinque logon falliti di
fila non sono cinque incidenti: sono un brute force. Un successo dopo cinque
fallimenti è un accesso riuscito dopo un brute force — e quello è un incidente
vero. Nessuna regola su singolo evento può vederlo.

Implementazione:
- `threshold`: N eventi che soddisfano un match, nello stesso gruppo, in una
  finestra temporale;
- `sequence`: lo step A deve raggiungere `count` volte, poi lo step B deve
  verificarsi entro la finestra.

Lo stato vive in Redis (contatori con TTL = finestra): niente tabelle di stato,
niente job di pulizia, e il costo è O(1) per evento. Se Redis è giù il motore
non emette falsi positivi e non blocca l'ingestione: salta la valutazione e lo
registra.
"""
from __future__ import annotations
from app.core.severity import SEV_MEDIUM

import hashlib
import os
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

import redis.asyncio as redis_lib
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from app.core.config import settings
from app.core.logging import get_logger
from app.ingest.base import UnifiedEvent
from app.rules.sigma.fields import get_values, has_field
from app.rules.sigma.matcher import compile_field_match

logger = get_logger(__name__)
rc = redis_lib.from_url(settings.REDIS_URL, decode_responses=True)

DEFAULT_RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                                 "rules", "correlation")

SUPPORTED_TYPES = ("threshold", "sequence")


@dataclass
class CorrelationRule:
    id: str
    title: str
    type: str
    group_by: List[str] = field(default_factory=list)
    # Se impostato, la soglia conta valori distinti (es. sensori diversi)
    # invece di eventi. Serve a `multi_sensor_same_ip`: due eventi dallo stesso
    # sensore non sono due sensori.
    distinct_by: List[str] = field(default_factory=list)
    threshold: int = 5
    window_seconds: int = 300
    severity: str = SEV_MEDIUM
    description: str = ""
    mitre: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    source_types: List[str] = field(default_factory=list)
    match: Dict[str, Any] = field(default_factory=dict)
    steps: List[Dict[str, Any]] = field(default_factory=list)
    _matchers: List[Callable[[Any], bool]] = field(default_factory=list, repr=False)
    unsupported: List[str] = field(default_factory=list)

    @property
    def executable(self) -> bool:
        return not self.unsupported and bool(self._matchers)

    def to_summary(self) -> Dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "type": self.type,
            "group_by": self.group_by, "distinct_by": self.distinct_by,
            "threshold": self.threshold,
            "window_seconds": self.window_seconds, "severity": self.severity,
            "mitre": self.mitre, "steps": len(self.steps),
            "source_types": self.source_types, "description": self.description,
            "executable": self.executable, "unsupported": self.unsupported,
        }


@dataclass
class CorrelationMatch:
    rule_id: str
    title: str
    severity: str
    description: str
    mitre: List[str]
    group_key: str
    group_label: str
    observed: int
    window_seconds: int
    # Tag della regola: servono a chi costruisce l'alert per ricavare la
    # tattica MITRE (`attack.credential_access` → TA0006). Senza, l'alert di
    # correlazione perdeva la tattica che l'alert Sigma invece riportava.
    tags: List[str] = field(default_factory=list)
    event: Optional[UnifiedEvent] = None
    # Riferimenti agli eventi che hanno contribuito alla soglia/sequenza
    # (additivi, bounded): l'alert può essere ricondotto agli eventi originali.
    source_event_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id, "title": self.title, "severity": self.severity,
            "description": self.description, "mitre_techniques": self.mitre,
            "group_key": self.group_key, "group": self.group_label,
            "observed": self.observed, "window_seconds": self.window_seconds,
            "engine": "correlation", "type": "sequence" if self.group_label else "threshold",
            "source_event_ids": list(self.source_event_ids),
        }


_MAX_SOURCE_EVENTS = 50


def _events_key(rule_id: str, group_key: str, step_index: int) -> str:
    return f"corr-events:{rule_id}:{group_key}:{step_index}"


async def _remember_event(rule: CorrelationRule, group_key: str,
                          step_index: int, event: UnifiedEvent) -> None:
    """Ricorda l'event_id nella lista bounded della finestra (fail-open)."""
    event_id = str(getattr(event, "event_id", None) or "").strip()
    if not event_id:
        return
    key = _events_key(rule.id, group_key, step_index)
    try:
        length = await rc.rpush(key, event_id[:128])
        await rc.ltrim(key, -_MAX_SOURCE_EVENTS, -1)
        # Stessa finestra fissa del contatore: il TTL parte col primo evento.
        if int(length or 0) == 1:
            await rc.expire(key, rule.window_seconds)
    except Exception:
        pass


async def _read_event_ids(keys: Sequence[str], current_event: Any = None) -> List[str]:
    ids: List[str] = []
    for key in keys:
        try:
            values = await rc.lrange(key, 0, -1)
        except Exception:
            values = []
        for value in values or []:
            text = str(value)
            if text and text not in ids:
                ids.append(text)
    current_id = str(getattr(current_event, "event_id", None) or "").strip()
    if current_id and current_id not in ids:
        ids.append(current_id)
    return ids[:_MAX_SOURCE_EVENTS]


def _compile_match(spec: Dict[str, Any]) -> tuple[Optional[Callable[[Any], bool]], List[str]]:
    """Compila un blocco `match` (stessa sintassi di una selection Sigma)."""
    if not isinstance(spec, dict) or not spec:
        return None, ["empty match block"]
    predicates: List[Callable[[Any], bool]] = []
    problems: List[str] = []
    for raw_field, patterns in spec.items():
        field_name = str(raw_field)
        if "|" in field_name:
            name, *modifiers = field_name.split("|")
        else:
            name, modifiers = field_name, []
        predicate, issues = compile_field_match(name.strip(), modifiers, patterns,
                                                get_values, has_field)
        if issues:
            problems.extend(f"{raw_field}: {i}" for i in issues)
            continue
        if predicate is not None:
            predicates.append(predicate)
    if problems:
        return None, problems
    if not predicates:
        return None, ["match without usable fields"]

    def combined(event: Any) -> bool:
        return all(p(event) for p in predicates)

    return combined, []


def load_correlation_rules(directory: Optional[str] = None) -> List[CorrelationRule]:
    rules: List[CorrelationRule] = []
    base = directory or DEFAULT_RULES_DIR
    if not os.path.isdir(base):
        return rules
    yaml = YAML(typ="safe")
    for name in sorted(os.listdir(base)):
        if not name.lower().endswith((".yml", ".yaml")):
            continue
        try:
            with open(os.path.join(base, name), encoding="utf-8") as fh:
                documents = list(yaml.load_all(fh))
        except (OSError, YAMLError) as exc:
            logger.warning(f"Regola di correlazione non leggibile ({name}): {exc}")
            continue
        for doc in documents:
            items = doc if isinstance(doc, list) else [doc]
            for item in items:
                # Una singola regola corrotta non deve impedire il caricamento
                # delle altre (ne' far fallire la detection SIEM a ogni evento).
                try:
                    rule = _build_rule(item, name)
                except Exception as exc:
                    logger.warning(
                        f"Regola di correlazione scartata ({name}): "
                        f"{type(exc).__name__}: {exc}"
                    )
                    continue
                if rule is not None:
                    rules.append(rule)
    return rules


def _string_list(value: Any, *, limit: int, lower: bool = False,
                 upper: bool = False) -> Optional[List[str]]:
    """Normalizza una lista YAML senza iterare caratteri di una stringa.

    Un campo scritto come scalare (`group_by: src_ip`) vale come lista di un
    elemento; un tipo non testuale (dict, numero) e' un errore dichiarato, non
    una lista vuota silenziosa.
    """
    if value is None:
        return []
    if isinstance(value, str):
        items = [value] if value.strip() else []
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        return None
    out: List[str] = []
    for item in items:
        if isinstance(item, (dict, list, tuple, bool)) or item is None:
            return None
        text = str(item).strip()
        if not text:
            continue
        if lower:
            text = text.lower()
        if upper:
            text = text.upper()
        out.append(text)
    return out[:limit]


def _positive_int(value: Any, default: int, label: str,
                  unsupported: List[str]) -> int:
    """Intero positivo da YAML; un valore corrotto esclude la regola, non il motore."""
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        unsupported.append(f"invalid {label}: expected positive integer")
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        unsupported.append(f"invalid {label}: expected positive integer")
        return default
    if parsed < 1:
        unsupported.append(f"invalid {label}: must be >= 1")
        return default
    return parsed


def _build_rule(doc: Any, filename: str) -> Optional[CorrelationRule]:
    if not isinstance(doc, dict) or not doc.get("title"):
        return None
    rtype = str(doc.get("type", "")).strip().lower()
    unsupported: List[str] = []
    if rtype not in SUPPORTED_TYPES:
        unsupported.append(f"unsupported correlation type: {rtype or 'missing'}")
    matchers: List[Callable[[Any], bool]] = []
    normalized_steps: List[Dict[str, Any]] = []
    if rtype == "threshold":
        matcher, problems = _compile_match(doc.get("match") or {})
        unsupported.extend(problems)
        if matcher:
            matchers.append(matcher)
    elif rtype == "sequence":
        steps = doc.get("steps") or []
        if not isinstance(steps, list) or len(steps) < 2:
            unsupported.append("sequence requires at least 2 steps")
        for index, step in enumerate(steps if isinstance(steps, list) else []):
            if not isinstance(step, dict):
                unsupported.append(f"step {index}: expected mapping")
                matcher, problems = None, ["step is not a mapping"]
                normalized_steps.append({"count": 1})
            else:
                matcher, problems = _compile_match(step.get("match") or {})
                normalized_steps.append({
                    **step,
                    "count": _positive_int(
                        step.get("count", 1), 1, f"step {index} count", unsupported
                    ),
                })
            unsupported.extend(problems)
            matchers.append(matcher if matcher else (lambda _e: False))
    group_by = _string_list(doc.get("group_by"), limit=4)
    if group_by is None:
        unsupported.append("invalid group_by: expected a list of field names")
        group_by = []
    distinct_by = _string_list(doc.get("distinct_by"), limit=2)
    if distinct_by is None:
        unsupported.append("invalid distinct_by: expected a list of field names")
        distinct_by = []
    mitre = _string_list(doc.get("mitre"), limit=6, upper=True)
    if mitre is None:
        unsupported.append("invalid mitre: expected a list of technique ids")
        mitre = []
    tags = _string_list(doc.get("tags"), limit=20)
    if tags is None:
        unsupported.append("invalid tags: expected a list of strings")
        tags = []
    source_types = _string_list(doc.get("source_types"), limit=50, lower=True)
    if source_types is None:
        unsupported.append("invalid source_types: expected a list of strings")
        source_types = []
    threshold = _positive_int(doc.get("threshold", 5), 5, "threshold", unsupported)
    window_seconds = _positive_int(
        doc.get("window_seconds", 300), 300, "window_seconds", unsupported
    )
    rule_id = str(doc.get("id") or "")
    if not rule_id:
        rule_id = "corr-" + hashlib.sha256(str(doc.get("title")).encode()).hexdigest()[:12]
    return CorrelationRule(
        id=rule_id,
        title=str(doc["title"]),
        type=rtype,
        group_by=group_by,
        distinct_by=distinct_by,
        threshold=threshold,
        window_seconds=window_seconds,
        severity=str(doc.get("severity", SEV_MEDIUM)).upper(),
        description=str(doc.get("description", "") or ""),
        mitre=mitre,
        tags=tags,
        source_types=source_types,
        match=doc.get("match") or {},
        steps=normalized_steps if rtype == "sequence" else (doc.get("steps") or []),
        _matchers=matchers,
        unsupported=unsupported,
    )


class CorrelationEngine:
    def __init__(self, directory: Optional[str] = None):
        self.directory = directory or DEFAULT_RULES_DIR
        self._rules: List[CorrelationRule] = []
        self.reload()

    def reload(self) -> int:
        self._rules = load_correlation_rules(self.directory)
        return len(self._rules)

    def rules(self) -> List[CorrelationRule]:
        return list(self._rules)

    def executable_rules(self) -> List[CorrelationRule]:
        return [r for r in self._rules if r.executable]

    def get_rule(self, rule_id: str) -> Optional[CorrelationRule]:
        for rule in self._rules:
            if rule.id == rule_id:
                return rule
        return None

    @staticmethod
    def _group_key(rule: CorrelationRule, event: UnifiedEvent) -> tuple:
        """Chiave di raggruppamento (es. src_ip). Vuoto → regola non applicabile."""
        parts = []
        for field_name in rule.group_by:
            values = get_values(event, field_name)
            if not values:
                return ("", False)
            parts.append(str(values[0])[:128])
        if not parts:
            return ("global", True)
        return ("|".join(parts), True)

    def _source_matches(self, rule: CorrelationRule, event: UnifiedEvent) -> bool:
        if not rule.source_types:
            return True
        return (event.source_type or "").lower() in rule.source_types

    async def evaluate(self, events: Sequence[UnifiedEvent]) -> List[CorrelationMatch]:
        """Valuta gli eventi contro le regole. Non solleva mai."""
        matches: List[CorrelationMatch] = []
        rules = self.executable_rules()
        if not rules:
            return matches
        for event in events:
            for rule in rules:
                if not self._source_matches(rule, event):
                    continue
                try:
                    if rule.type == "threshold":
                        match = await self._eval_threshold(rule, event, 0)
                    else:
                        match = await self._eval_sequence(rule, event)
                except Exception as exc:
                    logger.warning(f"Correlazione {rule.id} non valutata: {exc}")
                    continue
                if match is not None:
                    matches.append(match)
        return matches

    async def _eval_threshold(self, rule: CorrelationRule, event: UnifiedEvent,
                              step_index: int) -> Optional[CorrelationMatch]:
        matcher = rule._matchers[step_index]
        if not matcher(event):
            return None
        group_key, ok = self._group_key(rule, event)
        if not ok:
            return None
        await _remember_event(rule, group_key, step_index, event)
        if rule.distinct_by:
            distinct_key = f"corr-distinct:{rule.id}:{group_key}:{step_index}"
            for field_name in rule.distinct_by:
                for value in get_values(event, field_name)[:8]:
                    await rc.sadd(distinct_key, str(value)[:128])
            await rc.expire(distinct_key, rule.window_seconds)
            count = int(await rc.scard(distinct_key) or 0)
        else:
            counter_key = f"corr:{rule.id}:{group_key}:{step_index}"
            count = await rc.incr(counter_key)
            if count == 1:
                await rc.expire(counter_key, rule.window_seconds)
        if count < rule.threshold:
            return None
        # Fire-once per finestra: senza questa chiave un attacco lungo
        # genererebbe un alert a ogni evento oltre la soglia.
        claimed = await rc.set(f"corr-fired:{rule.id}:{group_key}:{step_index}",
                               "1", ex=rule.window_seconds, nx=True)
        if not claimed:
            return None
        source_ids = await _read_event_ids(
            [_events_key(rule.id, group_key, step_index)], event
        )
        return CorrelationMatch(
            rule_id=rule.id, title=rule.title, severity=rule.severity,
            description=rule.description, mitre=rule.mitre, tags=rule.tags,
            group_key=group_key, group_label=self._label(rule, event),
            observed=count, window_seconds=rule.window_seconds, event=event,
            source_event_ids=source_ids,
        )

    async def _eval_sequence(self, rule: CorrelationRule, event: UnifiedEvent) -> Optional[CorrelationMatch]:
        """Ogni step accumula i propri conteggi; il trigger è l'ultimo step."""
        group_key, ok = self._group_key(rule, event)
        if not ok:
            return None
        last_index = len(rule._matchers) - 1
        for index, matcher in enumerate(rule._matchers):
            if not matcher(event):
                continue
            if index == last_index:
                # L'ultimo step scatta solo se il precedente è "armato".
                armed_key = f"corr-armed:{rule.id}:{group_key}:{index - 1}"
                if await rc.get(armed_key):
                    claimed = await rc.set(f"corr-fired:{rule.id}:{group_key}:seq",
                                           "1", ex=rule.window_seconds, nx=True)
                    if not claimed:
                        return None
                    source_ids = await _read_event_ids(
                        [_events_key(rule.id, group_key, step)
                         for step in range(last_index)],
                        event,
                    )
                    return CorrelationMatch(
                        rule_id=rule.id, title=rule.title, severity=rule.severity,
                        description=rule.description, mitre=rule.mitre, tags=rule.tags,
                        group_key=group_key, group_label=self._label(rule, event),
                        observed=len(rule._matchers), window_seconds=rule.window_seconds,
                        event=event, source_event_ids=source_ids,
                    )
                continue
            await _remember_event(rule, group_key, index, event)
            try:
                step = rule.steps[index] if index < len(rule.steps) else {}
                needed = max(1, int((step or {}).get("count", 1) or 1))
            except (AttributeError, TypeError, ValueError):
                needed = 1
            counter_key = f"corr:{rule.id}:{group_key}:{index}"
            count = await rc.incr(counter_key)
            if count == 1:
                await rc.expire(counter_key, rule.window_seconds)
            if count >= needed:
                await rc.set(f"corr-armed:{rule.id}:{group_key}:{index}", "1",
                             ex=rule.window_seconds)
        return None

    @staticmethod
    def _label(rule: CorrelationRule, event: UnifiedEvent) -> str:
        """Descrizione leggibile del gruppo che ha scatenato la regola."""
        try:
            parts = []
            for field_name in rule.group_by:
                values = get_values(event, field_name)
                if values:
                    parts.append(str(values[0]))
            return "|".join(parts)
        except Exception:
            return ""

    def coverage(self) -> Dict[str, Any]:
        rules = self.rules()
        executable = [r for r in rules if r.executable]
        techniques: set = set()
        for rule in executable:
            techniques.update(rule.mitre)
        return {
            "engine": "correlation",
            "directory": os.path.basename(self.directory),
            "rules_total": len(rules),
            "rules_executable": len(executable),
            "by_type": {t: sum(1 for r in executable if r.type == t)
                        for t in SUPPORTED_TYPES},
            "mitre_techniques": sorted(techniques),
            "excluded": [{"id": r.id, "title": r.title, "reason": r.unsupported}
                         for r in rules if not r.executable],
        }


_engine: Optional[CorrelationEngine] = None


def get_correlation_engine(directory: Optional[str] = None) -> CorrelationEngine:
    global _engine
    if _engine is None:
        _engine = CorrelationEngine(directory)
    return _engine
