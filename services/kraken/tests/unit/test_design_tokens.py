import json
import re
from pathlib import Path

import pytest

from app.main import (
    DESIGN_TOKENS,
    DESIGN_TOKENS_CSS,
    _load_design_tokens,
    _source_checkout_token_candidates,
)


def test_tokens_come_from_frontend_export():
    repo_tokens = json.loads((Path(__file__).resolve().parents[4] / "frontend" / "src" / "lib" / "design-tokens.json").read_text(encoding="utf-8"))
    assert DESIGN_TOKENS == repo_tokens
    assert DESIGN_TOKENS["version"] == 1
    assert set(DESIGN_TOKENS["severities"]) == {"critical", "high", "medium", "low", "info"}


def test_css_exposes_severity_and_surface_tokens():
    assert "--k-severity-critical: hsl(0 90% 65%);" in DESIGN_TOKENS_CSS
    assert "--k-severity-high: hsl(25 95% 55%);" in DESIGN_TOKENS_CSS
    assert "--k-primary: hsl(199 89% 48%);" in DESIGN_TOKENS_CSS
    assert "--k-chart-axis: hsl(215 20% 65%);" in DESIGN_TOKENS_CSS
    assert "--k-chart-1: hsl(188 86% 53%);" in DESIGN_TOKENS_CSS
    assert "--k-focus-ring-width: 2px;" in DESIGN_TOKENS_CSS


def test_templates_and_js_have_no_local_hex_palette():
    root = Path(__file__).resolve().parents[2] / "app"
    for path in list((root / "templates").glob("*.html")) + list((root / "static" / "js").glob("*.js")):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"#[0-9a-fA-F]{3,6}\b", text), f"raw hex colour in {path}"
        assert "rgba(" not in text, f"raw rgba colour in {path}"


def test_design_tokens_path_override_is_honoured(tmp_path, monkeypatch):
    bad = tmp_path / "design-tokens.json"
    bad.write_text(json.dumps({"version": 99, "severities": {}}), encoding="utf-8")
    monkeypatch.setenv("DESIGN_TOKENS_PATH", str(bad))
    with pytest.raises(RuntimeError):
        _load_design_tokens()


def test_source_checkout_candidates_handle_shallow_container_path():
    candidates = _source_checkout_token_candidates(Path("/app/app/main.py"))
    assert candidates
    assert all(path.name == "design-tokens.json" for path in candidates)
