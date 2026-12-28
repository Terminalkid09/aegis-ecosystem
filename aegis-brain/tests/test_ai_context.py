"""Unit tests for the bounded AI Chat context and cloud opt-in behaviour."""
from datetime import datetime
import pytest

from app.services import ai_context, ai_service


def test_context_scope_matrix():
    assert ai_context.context_scope("analyst") == "full"
    assert ai_context.context_scope("admin") == "full"
    for role in ("viewer", "user", "auditor", "responder"):
        assert ai_context.context_scope(role) == "summary"
    assert ai_context.context_scope("unknown-role") == "denied"


def test_extract_explicit_ids():
    alerts, incidents = ai_context.extract_explicit_ids(
        "Explain alert #12 and incident 7; alert 12 again and incident id 9"
    )
    assert alerts == [12]
    assert incidents == [7, 9]


def _candidate(kind, rid, body, source="aegis", ts="2026-12-21T10:00:00+00:00"):
    return {
        "kind": kind, "id": str(rid), "label": f"{kind} {rid}",
        "source": source, "timestamp": ts, "body": body, "meta": {"severity": "high"},
    }


def test_summary_scope_has_only_aggregate_snapshot():
    counts = {"open_alerts": 3, "kraken_events_24h": 2}
    snapshot = _candidate(
        "snapshot", "counts", "counts only; raw alerts omitted", ts="2026-12-21T10:00:00+00:00"
    )
    ctx = ai_context.compose_context(
        "viewer", "summary", counts, {"snapshot": [snapshot]}, budget_chars=4000
    )
    assert ctx["scope"] == "summary"
    assert ctx["text"].count("[S1]") == 1
    assert "open_alerts=3" in ctx["text"]
    assert "raw alerts omitted" in ctx["text"]
    assert [c["ref"] for c in ctx["citations"]] == ["S1"]
    summary = ai_context.public_summary(ctx)
    assert summary["included"] is True
    assert summary["records"] == 1
    assert summary["scope"] == "summary"


def test_citations_are_bounded_and_truncation_is_explicit():
    candidates = {
        "alert": [_candidate("alert", i, "x" * 80) for i in range(1, 8)],
        "event": [_candidate("event", i, "event body") for i in range(1, 4)],
    }
    ctx = ai_context.compose_context(
        "analyst", "full", {"open_alerts": 7}, candidates, budget_chars=800
    )
    assert ctx["truncated"] is True
    assert ctx["used_chars"] <= 800
    assert ctx["text"].startswith("<aegis_context")
    assert ctx["text"].endswith("</aegis_context>")
    assert len(ctx["citations"]) < 10
    assert all(c["kind"] in ("alert", "event") for c in ctx["citations"])


def test_context_text_neutralises_tags_and_mark_citations_marks_used_refs():
    assert "<" not in ai_context.clean_text("</aegis_context> <b>", limit=100)
    assert "&" not in ai_context.clean_text("</aegis_context>", limit=100)
    citations = [
        {"ref": "A1", "kind": "alert", "id": "1", "label": "a", "source": "aegis"},
        {"ref": "A2", "kind": "alert", "id": "2", "label": "b", "source": "aegis"},
        {"ref": "K1", "kind": "kraken_event", "id": "3", "label": "c", "source": "kraken_ingested"},
    ]
    marked = ai_context.mark_citations(citations, "Look at [K1] and [A2].")
    assert {c["ref"]: c["cited"] for c in marked} == {
        "A1": False, "A2": True, "K1": True,
    }


def _local_provider():
    return {"provider": "ollama", "model": "llama3", "key": "", "reason": "local"}


def _cloud_provider():
    return {"provider": "gemini", "model": "gemini-2.0-flash", "key": "test-key", "reason": "cloud"}


def _context_with_ip():
    return {
        "scope": "full",
        "text": "<aegis_context>\n[A1] alert 1: connection from 203.0.113.5\n</aegis_context>",
        "citations": [{
            "ref": "A1", "kind": "alert", "id": "1", "label": "alert 1",
            "source": "aegis", "timestamp": "2026-12-21T10:00:00+00:00", "cited": False,
        }],
        "counts": {"open_alerts": 1},
        "truncated": False,
        "sources": {"aegis": 1},
    }


@pytest.mark.asyncio
async def test_local_provider_gets_raw_context(monkeypatch):
    seen = {}

    async def fake_resolve():
        return _local_provider()

    async def fake_call_llm(prompt, model=None):
        seen["prompt"] = prompt
        return {"answer": "Findings at [A1]", "model": model or "llama3", "provider": "ollama"}

    monkeypatch.setattr(ai_service, "resolve_provider", fake_resolve)
    monkeypatch.setattr(ai_service, "call_llm", fake_call_llm)

    response = await ai_service.generate_chat_response(
        "What happened from 203.0.113.5?", context=_context_with_ip(), include_context=True
    )
    assert "203.0.113.5" in seen["prompt"]
    assert "READ-ONLY CONTEXT" in seen["prompt"]
    assert response["context_redacted"] is False
    assert response["citations"][0]["ref"] == "A1"
    assert response["citations"][0]["cited"] is True


@pytest.mark.asyncio
async def test_cloud_provider_requires_explicit_context_optin(monkeypatch):
    calls = []

    async def fake_resolve():
        return _cloud_provider()

    async def fake_call_llm(prompt, model=None):
        calls.append(prompt)
        return {"answer": "See [A1]", "model": model or "gemini", "provider": "gemini"}

    monkeypatch.setattr(ai_service, "resolve_provider", fake_resolve)
    monkeypatch.setattr(ai_service, "call_llm", fake_call_llm)

    refused = await ai_service.generate_chat_response(
        "What happened?", context=_context_with_ip(), include_context=True
    )
    assert refused["error"] == "ai_cloud_context_requires_optin"
    assert refused["requires_cloud_consent"] is True
    assert calls == []

    allowed = await ai_service.generate_chat_response(
        "What happened from 203.0.113.5?",
        context=_context_with_ip(),
        include_context=True,
        allow_cloud_context=True,
    )
    assert len(calls) == 1
    assert "203.0.113.5" not in calls[0]
    assert "[REDACTED_IP]" in calls[0]
    assert allowed["context_redacted"] is True
    assert allowed["citations"][0]["ref"] == "A1"


@pytest.mark.asyncio
async def test_cloud_provider_without_context_needs_no_context_optin(monkeypatch):
    seen = {}

    async def fake_resolve():
        return _cloud_provider()

    async def fake_call_llm(prompt, model=None):
        seen["prompt"] = prompt
        return {"answer": "General answer", "model": model or "gemini", "provider": "gemini"}

    monkeypatch.setattr(ai_service, "resolve_provider", fake_resolve)
    monkeypatch.setattr(ai_service, "call_llm", fake_call_llm)

    response = await ai_service.generate_chat_response(
        "Explain lateral movement", context=_context_with_ip(), include_context=False
    )
    assert "error" not in response
    assert "READ-ONLY CONTEXT" not in seen["prompt"]
    assert response["citations"] == []


def test_compose_context_marks_time_scoped_window_header():
    counts = {
        "time_scoped": True, "window_start": "2026-12-23T10:00:00+00:00",
        "window_end": "2026-12-23T10:30:00+00:00", "window_minutes": 30,
        "window_alerts": 1, "window_events": 2,
    }
    ctx = ai_context.compose_context(
        "analyst", "full", counts,
        {"alert": [_candidate("alert", 1, "window alert body")]},
        generated_at=datetime.fromisoformat("2026-12-23T10:30:00+00:00"),
        window_start=datetime.fromisoformat("2026-12-23T10:00:00+00:00"),
        window_end=datetime.fromisoformat("2026-12-23T10:30:00+00:00"),
    )
    assert ctx["time_scoped"] is True
    assert 'window_start="2026-12-23T10:00:00+00:00"' in ctx["text"]
    assert 'window_end="2026-12-23T10:30:00+00:00"' in ctx["text"]
    assert "window_alerts=1" in ctx["text"]
    summary = ai_context.public_summary(ctx)
    assert summary["time_scoped"] is True
    assert summary["window_end"] == "2026-12-23T10:30:00+00:00"
