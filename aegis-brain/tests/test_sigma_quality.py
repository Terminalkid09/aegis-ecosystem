"""Sigma loader/engine quality: duplicate IDs, unsupported fields and isolation."""
from app.ingest import default_registry as registry
from app.rules.sigma.engine import SigmaEngine


def _rule(rule_id: str, title: str, field: str = "CommandLine|contains", value: str = "evil") -> str:
    return f"""
title: {title}
id: {rule_id}
status: test
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    {field}: "{value}"
  condition: selection
""".lstrip()


def _win(event_dict):
    result = registry.parse("windows_event", event_dict, {"source": "test"})
    assert result.events, result.errors
    return result.events[0]


def test_loader_deduplicates_rule_ids_and_ignores_broken_files(tmp_path):
    (tmp_path / "a_first.yml").write_text(_rule("dup-1", "First"), encoding="utf-8")
    (tmp_path / "b_second.yml").write_text(_rule("dup-1", "Second"), encoding="utf-8")
    (tmp_path / "c_broken.yml").write_text("title: [unclosed\n", encoding="utf-8")
    (tmp_path / "d_not_rule.yml").write_text("just: data\n", encoding="utf-8")
    (tmp_path / "e_unsupported.yml").write_text(
        _rule("unsupported-1", "Uses Expand", "CommandLine|expand", "%TEMP%"), encoding="utf-8",
    )
    engine = SigmaEngine(str(tmp_path))
    rules = engine.rules()
    assert sorted(r.id for r in rules) == ["dup-1", "unsupported-1"]
    assert engine.get_rule("dup-1").title == "First"
    coverage = engine.coverage()
    assert coverage["rules_total"] == 2
    assert coverage["rules_executable"] == 1
    assert coverage["rules_excluded"] == 1
    assert "unsupported" in coverage["excluded"][0]["reason"][0].lower()
    # An unsupported rule must never be evaluated or emit a match.
    event = _win({"Id": 4688, "Channel": "Security", "Computer": "W",
                  "EventData": {"NewProcessName": r"C:\Users\bob\evil.exe",
                                "CommandLine": "evil.exe %TEMP%"}})
    assert [m.rule_id for m in engine.evaluate(event)] == ["dup-1"]
    benign = _win({"Id": 4688, "Channel": "Security", "Computer": "W",
                   "EventData": {"NewProcessName": r"C:\Windows\System32\notepad.exe",
                                 "CommandLine": "notepad.exe readme.txt"}})
    assert engine.evaluate(benign) == []
