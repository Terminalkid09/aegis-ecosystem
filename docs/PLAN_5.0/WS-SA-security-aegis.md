# WS-SA — Security appraisal, Aegis

Role: security reviewer. Wave 3. **Read-only until the feature freeze**, fixes by
appointment in Wave 3 — this ordering is deliberate: an audit performed while the
code is moving audits a version that will not ship.

Owns: the report. Fixes only in files the gatekeeper assigns, after the owning
workstream has merged.

---

## Method

1. **Scope statement first.** What is in scope, what is not, and why. An audit
   with no scope line is a wish list.
2. **Read the whole surface, not the diff.**   `aegis-brain/app/` (including the
   new UDP syslog listener from A7), `aegis-agent/` — including
   `internal/{flow,capture,policyapply}/` from WS-R —, `.github/workflows/`,
   `scripts/`, `docker-compose*.yml`,
   `deploy/`, `infra/`, `Caddyfile*`. The most expensive failures live in the
   glue between those, not inside one file.
3. **Severity rubric, applied consistently:**
   - Critical: remote, unauthenticated, leads to code execution or full data
     disclosure, or breaks the containment promise.
   - High: authenticated privilege escalation, secret disclosure, auth bypass,
     or a control that silently does nothing.
   - Medium: requires local access or a specific configuration; or degrades a
     security property without removing it.
   - Low: hardening, defence in depth, information leak of low value.
   - Info: observation without a direct security effect.
4. **Every finding carries**: file:line, a concrete exploitation path, the
   preconditions, the fix, and how to verify the fix. "Consider reviewing X" is
   not a finding.

## Targets specific to this product

- **The enrollment path**: token lifecycle, single use, replay, binding to host
  identity, and whether the 10/min limit can be sidestepped by header or proxy
  games (`X-Forwarded-For` handling is the classic).
- **Authentication and session**: JWT/OIDC validation, algorithm confusion, key
  rotation, cookie flags at the Caddy edge, CSRF on state-changing endpoints.
- **Authorization**: every route that takes an id — is the object checked against
  the caller, or only the caller's role?
- **Secrets**: in `argv` (`AEGIS-SEC-011` is one instance, find the class), in
  logs, in error responses, in compose env dumps, in CI logs.
- **The syslog listener (A7)**: UDP source addresses are spoofable by
  definition. Check the per-IP rate limit, the bounded queue, what a flood does
  to ingest latency for the agents that matter, the parse-error path, and that
  no payload reaches a log line.
- **The flow source and the capture session (WS-R R2–R5)**: unprivileged users
  must not be able to start a capture, exhaust the table or read a pcap; the
  session must stop at its caps, refuse above the storage watermark, and expire.
  A capture upload is attacker-relevant content reaching the Brain: size limits,
  authentication, and where the file is written are findings if unexamined.
- **The policy command path (C11, N7/N8, R7/R8)**: the device trusts a command to
  change its firewall. Verify authentication of the command, validation against
  the closed schema, idempotency on `(policy_id, nonce)`, that a replayed
  command cannot duplicate a rule, that the applier never flushes a foreign
  table, and that `ruleset_hash` cannot be reported without an actual apply.
- **Ingest trust boundary**: telemetry is attacker-influenced by definition when
  an endpoint is compromised. Size limits, schema validation, rule-engine input
  sanitisation, and what a malformed event can do to memory and to the queue.
- **Command execution path**: the at-least-once queue is remote code execution by
  design. Verify the authorization, the allowlist of command types, the audit
  trail, and that a replayed command is not silently re-executed beyond the
  documented at-least-once.
- **Container and host**: compose privileges, mounted docker socket, read-only
  filesystems, capabilities, network exposure of the base overlay.
- **Supply chain**: action pinning in workflows, dependency pins, SBOM coverage,
  cosign usage, and whether a fork PR can reach a secret.
- **The AI service**: prompt injection from event data into
  `generate_threat_report`, and whether model output is ever trusted as a
  decision.

## Deliverable

`docs/SECURITY_REVIEW_5.0.md`: scope, method, rubric, the findings table, and one
section per Critical/High with the exploitation path and the verification. Plus a
one-page executive summary that a non-engineer can read without being misled.

The findings also become YouTrack issues through the existing export path, so
they are tracked, assigned and closable — not buried in a markdown file.

## Fixes in Wave 3

Only after the gatekeeper assigns files. Rules:

- Fix the cause, and add the test that fails without the fix.
- No fix that changes a frozen contract (C1–C11) without its own PR.
- A finding you cannot fix now is accepted **explicitly**: owner, reason, date.
  An unowned open High is not accepted, it is forgotten.

## Verify

`scripts/ws_check.sh sa`, plus the specific test per fix.

## Out of scope

Penetration testing against a live deployment you do not own, modifying branch
protection, and re-auditing `docs/` (WS-D owns doc accuracy).
