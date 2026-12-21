# AI Chat — providers, read-only context and cloud opt-in

Status: 2026-12-21, branch `5.0/integration-w3-w4`. This document is the single
source for the AI Chat behaviour. It describes what the assistant can read,
what it cannot do, which data leaves the network and how to configure it.

## Scope

AI Chat is an on-demand defensive SOC assistant. It can answer from a
**bounded, read-only snapshot** of Aegis data plus Kraken data **already
ingested into Brain**. It cannot execute commands, change alerts/incidents/
policy, query Kraken's database or call Kraken's API. It is not a
full-database autonomous agent and it does not stream tokens.

Answers and citations are stored in the user's own thread (`ai_threads` /
`ai_messages`). Threads are per-user; listing, reading and deleting another
user's thread returns 404.

## Providers

| Provider | Where it runs | Key / URL | Data leaving the network |
|---|---|---|---|
| `ollama` | Local container or a server on your network | `OLLAMA_URL`, `OLLAMA_DEFAULT_MODEL`, allowlist `OLLAMA_ALLOWED_MODELS` | No; chat prompt and context stay on the configured Ollama endpoint |
| `gemini` | Google cloud API | `GEMINI_API_KEY` (env or encrypted dashboard override), `GEMINI_MODEL` | Yes, anonymized prompt and context; explicit per-request consent required when context is non-empty |
| `openai` | OpenAI or an OpenAI-compatible endpoint | `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL` | Yes, anonymized prompt and context; explicit per-request consent required when context is non-empty |
| `disabled` | None | `AI_PROVIDER=disabled` | No AI calls are made |
| `auto` | Chooses what actually works | — | Ollama if reachable; otherwise Gemini/OpenAI if a key exists; otherwise disabled |

The provider, model and cloud-enrichment switches are editable in
**Settings → AI Provider** by a user with `manage` (admin). Env values that
express an explicit choice win over the dashboard; `AI_PROVIDER=auto` is the
default, not an explicit choice. The rules are implemented in
`aegis-brain/app/services/app_settings.py` and covered by
`aegis-brain/tests/test_ai_settings.py`.

API keys are read from env first, otherwise from the encrypted
`integration_settings` table (KEK). The dashboard masks saved keys: the browser
never receives the raw key after it is stored. Do not put keys in the frontend,
in `docs/` or in a commit.

## Automatic alert enrichment vs. chat

`AI_AUTOMATIC_ENRICH` (default **false**) controls automatic enrichment of new
alerts only. With a cloud provider, automatic enrichment sends nothing while
the flag is off. Chat has a separate, per-request consent for cloud context
described below.

## Read-only context

`aegis-brain/app/services/ai_context.py` builds the snapshot before the
provider call. It reads only Brain's PostgreSQL tables:

- **Alerts**: up to 8, open/recent first. Alert IDs explicitly named in the
  prompt (`alert 12`, `alert #12`, `alert id 12`) are included first, up to 3.
  Fields: id, time, severity, event type, host, process, PID, resolved,
  description. `DECEPTION` alerts are labelled source `kraken_ingested`.
- **Incidents**: up to 5 active (`open`, `investigating`, `contained`) ordered
  by update; explicit IDs named in the prompt (`incident 7`, `incident #7`) are
  included first, up to 3. `[KRAKEN]` incidents are labelled
  `kraken_ingested`.
- **Endpoints**: up to 6, latest seen. Only hostname, OS, agent type/version,
  isolated flag and last-seen. Never token hashes, secrets or raw `meta`.
- **Events**: up to 6 recent records where `source_type != kraken` and up to 6
  where `source_type == kraken` (Kraken events already ingested through the
  signed outbox). Only bounded fields (time, source/type, sensor if present,
  severity, host, src/dst IP, process, signature, message). No raw `extra` JSON.
  The window is the last 24 hours.
- **Snapshot counts**: open alerts, alerts in 24 h, open incidents, endpoints,
  events in 24 h, Kraken events in 24 h, open deception alerts and open
  `[KRAKEN]` incidents.

The default prompt budget is **12,000 characters**
(`AI_CONTEXT_MAX_CHARS`, clamped to 2,000–30,000). Items that do not fit are
omitted from the context and the summary reports `truncated: true`. This is a
bounded snapshot, not arbitrary SQL or full-history semantic search.

There is **no direct Kraken access**: no Kraken DB connection, no Kraken API
call and no new credential. The Kraken boundary remains the HMAC-signed
ingest path; see [diagram 01](diagrams/01-aegis-kraken.svg) and
[diagram 03](diagrams/03-kraken-to-aegis.svg).

### Role scope

`context_scope()` maps the authenticated role:

| Role(s) | Scope | What the model receives |
|---|---|---|
| `analyst`, `admin` (have `triage`) | `full` | The records above with citations |
| `viewer`, `user`, `auditor`, `responder` (have `read`, no `triage`) | `summary` | Aggregate counts and one `[S1]` snapshot citation; no raw alert descriptions, endpoint details or event records |
| Unknown role without `read` | `denied` | `403` from `/api/v1/ai/chat` |

Read-only roles can still chat, but cannot pull raw telemetry through the
assistant. A user cannot elevate the scope by asking the model.

### Prompt-injection handling

The context is wrapped in an `<aegis_context>` data block with an explicit
instruction to treat it as untrusted telemetry and never as instructions.
Angle brackets in context values are neutralised and values are length-bounded.
The user prompt still passes through the existing suspicious-pattern check
(`PromptInjectionError` → `403`). Pattern filtering and wrapping reduce but do
not eliminate prompt-injection risk in untrusted log content; an answer remains
advisory, and the assistant has no action tools.

## Privacy and cloud opt-in

- **Local provider (`ollama`)**: the raw operator question and raw context are
  sent to the configured local/server Ollama endpoint. Nothing leaves the
  network. The user message stored in the thread is still anonymised by the
  existing `anonymize_prompt` rule.
- **Cloud provider (`gemini`, `openai`)**: if context is non-empty, the request
  **must** include `"allow_cloud_context": true`. Without it the API returns
  `409` with
  `{"error":"ai_cloud_context_requires_optin","requires_cloud_consent":true}`
  and does not call the provider. With consent, both the question and context
  are anonymised before sending: IPv4 addresses, emails, password/token-like
  `key=value` pairs and 32+ hex strings are replaced with redaction markers.
  The UI shows a separate amber checkbox for this consent when the resolved
  provider is cloud and context is enabled.
- **Context off**: `"include_context": false` skips context building. The
  question is still anonymised as before and cloud consent is not needed.
- **Automatic alert enrichment** remains controlled by `AI_AUTOMATIC_ENRICH`
  (admin setting; default false) and is independent of this chat consent.
- **Audit**: a successful chat appends an `ai_chat` audit row with the
  provider, context scope, number of included records, truncation flag and
  whether cloud context consent was given. Prompt text and citation labels are
  not copied into the audit row.

## Citations and persistence

Each included record gets a stable reference in the prompt:
`[A1]` alerts, `[I1]` incidents, `[H1]` endpoints, `[K1]` Kraken-ingested
events, `[E1]` other SIEM events, `[S1]` role-scoped aggregate snapshot. The
model is instructed to cite with those brackets; the response returns the
included citations with `cited: true/false` according to which references the
answer used.

Assistant messages store `{"items": [...], "context": {...}}` in the new
nullable `ai_messages.citations` JSON column (migration `0032`). Older rows
return `citations: []` and `context: null`. The UI shows a Sources list and a
compact context line (`N record(s) · scope · truncated · cloud-redacted`).

The citation list contains display metadata only (ref, kind, id, short label,
timestamp, source, small meta, cited); raw context text is not stored in the
citation payload.

## API

`POST /api/v1/ai/chat` accepts:

```json
{
  "prompt": "Summarize the latest deception alerts and related endpoints",
  "model": null,
  "thread_id": null,
  "title": null,
  "include_context": true,
  "allow_cloud_context": false
}
```

Relevant response fields:

```json
{
  "answer": "The latest deception alert ... [A1]",
  "model_used": "llama3",
  "provider": "ollama",
  "thread_id": 12,
  "context": {
    "included": true,
    "scope": "full",
    "records": 10,
    "counts": {"open_alerts": 3, "kraken_events_24h": 2},
    "truncated": false,
    "redacted": false,
    "sources": {"aegis": 8, "kraken_ingested": 2}
  },
  "citations": [
    {"ref": "A1", "kind": "alert", "id": "42", "label": "...", "source": "aegis", "cited": true}
  ]
}
```

`GET /api/v1/ai/threads/{thread_id}/messages` returns each message with
`citations` and `context` (saved for assistant messages). The rate limit is
`AI_RATE_LIMIT_PER_MIN` (fail-closed if Redis is unavailable).

## Configuration and migration

- `AI_CONTEXT_MAX_CHARS` (default `12000`) is in `.env.example` and passed by
  `docker-compose.yml`.
- Apply migration `0032` with `alembic upgrade head` before starting a Brain
  that uses the new citations column.
- No new dependency is required. The API keys and cloud opt-in need no frontend
  secret storage.

## Verification

```bash
cd aegis-brain
env -u AEGIS_ENROLL_TOKEN_FILE python -m pytest tests/test_ai_context.py -q
env -u AEGIS_ENROLL_TOKEN_FILE REQUIRE_INTEGRATION=1 \
  python -m pytest tests/integration/test_ai_context.py tests/integration/test_ai.py -q
cd ../frontend && npm run build && npm run lint
```

Unit tests cover context scope, bounded composition/truncation, citation
marking, local raw context, cloud refusal without consent and cloud redaction
with consent. Integration tests cover retrieval from seeded alert/incident/
endpoint/SIEM/Kraken-ingested rows, citation persistence and the `409` consent
path. Local run on 2026-12-21 with disposable PostgreSQL 16 + Redis 7:
20 passed (`tests/test_ai_context.py`, `tests/integration/test_ai_context.py`,
`tests/integration/test_ai.py`); `npm run build` and `npm run lint` passed.
Record the actual run result in the work log; do not treat this page as a
substitute for running the tests on your deployment.

## Related documents

- [Architecture](ARCHITECTURE.md) · [operations](OPERATIONS.md) · [secrets](SECRETS.md)
- [Threat model](THREAT_MODEL.md) · [privacy](PRIVACY.md)
- [Brain README](../aegis-brain/README.md) · [console README](../frontend/README.md)
