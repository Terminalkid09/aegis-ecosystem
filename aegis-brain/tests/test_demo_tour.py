"""Contratto dell'endpoint del release tour (nessun tour inventato)."""
import asyncio
import json

import pytest
from fastapi import HTTPException

from app.api.v1 import demo


def run_tour():
    # The dependency is irrelevant to the contract under test: the handler only
    # reads the file and validates the schema.
    return asyncio.run(demo.release_tour(user=None))


def test_missing_tour_is_an_explicit_state(monkeypatch, tmp_path):
    monkeypatch.setattr(demo, "TOUR_PATH", str(tmp_path / "absent.json"))
    data = run_tour()
    assert data["available"] is False
    assert data["schema"] == demo.TOUR_SCHEMA
    assert "generated from a tag" in data["detail"]


def test_tour_is_served_verbatim(monkeypatch, tmp_path):
    tour = {
        "schema": demo.TOUR_SCHEMA,
        "release": {"tag": "v5.0.0", "version": "5.0.0", "commit": "abc1234"},
        "summary": {"stored": 6, "alerts": 2},
        "steps": [{"id": "bruteforce", "page": "alerts"}],
    }
    path = tmp_path / "release-tour.json"
    path.write_text(json.dumps(tour), encoding="utf-8")
    monkeypatch.setattr(demo, "TOUR_PATH", str(path))
    data = run_tour()
    assert data["available"] is True
    assert data["release"]["tag"] == "v5.0.0"
    assert data["steps"][0]["page"] == "alerts"


def test_unknown_schema_is_refused(monkeypatch, tmp_path):
    path = tmp_path / "release-tour.json"
    path.write_text(json.dumps({"schema": "something-else", "steps": []}), encoding="utf-8")
    monkeypatch.setattr(demo, "TOUR_PATH", str(path))
    with pytest.raises(HTTPException) as excinfo:
        run_tour()
    assert excinfo.value.status_code == 503
