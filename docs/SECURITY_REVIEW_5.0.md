# Security review 5.0 — Aegis

Status: **complete for the 5.0.0 Wave 3 gate (2026-12-18, branch
`5.0/w3-closure`)**. Reviewed against `dev` at `b04d798` plus the Wave 3
changes in PR #50. No frozen contract C1–C11 was changed.

## 1. Scope

In scope: `aegis-brain/app/` (HTTP API, auth/enrollment, ingest, syslog A7,
flow/capture, policy C11 and providers, honeytoken, AI service, retention),
`aegis-agent/` Go non-test source (`internal/flow`, `internal/capture`,
`internal/policyapply`, `internal/guard/honeytoken`), `.github/workflows/`,
`scripts/`, `docker-compose*.yml`, `Caddyfile*`, `deploy/`, `infra/`.

Out of scope: live penetration tests on systems not owned by the operator;
Kraken's own surface (`docs/SECURITY_REVIEW_KRAKEN_5.0.md`); branch-protection
changes; operator-supplied production signing keys (P4).

## 2. Method and rubric

Reviewed the shipped surface with targeted reads of every checklist area,
automated searches for command execution, secret handling and unsafe
deserialisation, and the existing regression suite. Severity:

- **Critical** — remote, unauthenticated code execution, full data disclosure
  or broken containment.
- **High** — authenticated privilege escalation, secret disclosure, auth
  bypass, control silently doing nothing.
- **Medium** — local access, specific configuration or a degraded security
  property.
- **Low** — hardening or defence in depth.
- **Info** — observation without a direct security effect.

Every finding carries `file:line`, exploitation path, preconditions, fix and
verification. Accepted risks carry owner, reason and date.

## 3. Checklist and dispositions

| Area | Disposition |
|---|---|
| Enrollment: token lifecycle, single use, replay, host binding, 10/min limit and `X-Forwarded-For` | **No finding.** `deploy.py` stores only SHA-256 token hashes, enforces TTL/revocation and consumes single-use tokens in `enroll`; `rate_limit.py` takes the client IP from Caddy. Caddy ignores incoming `X-Forwarded-*` by default and `Caddyfile` sets no `trusted_proxies`, so the first-IP parsing is not spoofable in the shipped topology. |
| Authentication/session: JWT/OIDC validation, algorithm confusion, key rotation, cookie flags, CSRF | **No Critical/High finding.** JWT algorithms are allowlisted, `none` is rejected, cookies are HttpOnly/SameSite/secure outside debug, and state-changing routes rely on the same-site cookie or bearer token. Existing OIDC tests cover `none`, HMAC and unknown-kid rejection. |
| Authorization: object-level checks on id routes | **No Critical/High finding in the reviewed routes.** Deploy, telemetry and API-key management enforce admin/analyst/responder role checks; id lookups are parameterised. Residual risk: route-by-route negative tests are not exhaustive. |
| Secrets: argv, URLs, logs, error responses, compose env dumps, CI logs | **No finding.** Signing preflight prints variable names only; `PfsenseProvider.dry_run` redacts API keys; workflows expose signing secrets only in the guarded `production-signing` environment. |
| Syslog listener A7: UDP source spoofing, per-IP rate limit, bounded queue, ingest latency after flood, parse errors, no payload in logs | **SA-01 fixed.** The queue is bounded globally; a per-source token bucket now prevents one UDP source from filling it. Payload is not logged by the listener. |
| Flow source and capture R2–R5: unprivileged start, table exhaustion, pcap read, caps, storage watermark, expiry, upload size/auth/location | **No new finding.** Capture sessions enforce first-cap expiry/size; metadata-only flow schema is guarded by `scripts/ws_check.sh` (`flow-guard`) and Go tests. |
| Policy command path C11, N7/N8, R7/R8: command auth, closed-schema validation, idempotency on `(policy_id, nonce)`, replay, foreign table, `ruleset_hash` after real apply | **SA-02 Low accepted.** Nftables scripts are written to a predictable name in the private Brain container's temp directory. No untrusted local user shares that directory; the script is removed in `finally` and arguments are literal argv. Accepted 2026-12-18 (gatekeeper), reason: container isolation; recheck if Brain runs with a shared host `/tmp`. |
| Ingest trust boundary: size/schema limits, malformed event memory/queue impact, rule-engine sanitisation | **No finding.** Request size and event-count limits exist; payload validation uses the schema and the bounded Redis queue. |
| Command execution path: authorization, allowlist, audit trail, replay beyond at-least-once | **No finding.** Commands are validated against the allowed command set, queued with an audit record and signed/verifiable where offline delivery is used. |
| Container/host: compose privileges, Docker socket, read-only FS, capabilities, base overlay exposure | **No Critical/High finding.** The base compose binds management surfaces to loopback; the Docker socket is mounted only in the isolated Kraken/sandbox broker profile, not in Brain. |
| Supply chain: SHA-pinned actions, dependency pins, SBOM, cosign, fork-PR secret reachability | **No finding.** `grep` found no `uses:` pinned by mutable tag; CI produces SBOM and cosign keyless signature; `production-signing` jobs are tag/`workflow_dispatch` guarded and the packaging jobs for fork PRs do not receive those secrets. |
| AI service: prompt injection from event data into `generate_threat_report`; model output never trusted as a decision | **No finding.** Telemetry text can influence generated narrative only; output is advisory text and is not executed or used as an allow/deny decision. |

## 4. Findings

| ID | Severity | Location | Exploitation path / preconditions | Fix | Verification |
|---|---|---|---|---|---|
| **SA-01** | Medium | `aegis-brain/app/services/syslog_server.py:32,47-147` | A7 accepted syslog from any UDP peer with only a global `MAX_QUEUE`; a single spoofable UDP source could flood the queue and drop events from all other senders. Precondition: syslog listener enabled and reachable by an attacker. | Added a bounded per-source token bucket (`SYSLOG_RATE_LIMIT_PER_MIN`, default 600/min, 0 disables; max 4,096 buckets), `rate_limited` counter, compose/env wiring and tests. | Unit tests: 19 passed, 1 skipped. Live loopback UDP check: 10 datagrams, limit 3 → 3 queued, 7 `rate_limited`/dropped. Ephemeral compose stack (`SYSLOG_RATE_LIMIT_PER_MIN=5`, UDP 127.0.0.1:15514): 20 datagrams → 5 stored, 15 dropped/rate-limited (`raw/w3-live-redteam-2026-12-18.txt`). Full Brain integration suite: **1003 passed, 7 skipped**. |
| **SA-02** | Low | `aegis-brain/app/services/policy/providers.py:145-190` | Nftables apply writes a script to a predictable temp path in the Brain container. Precondition: a local process in the same container with write access to that path before the apply completes. | Accepted risk (owner: gatekeeper, date: 2026-12-18): private single-purpose container, no untrusted local users, `finally` removes the file, no shell expansion. Revisit if `/tmp` is shared with a host or a second local user. | Code inspection; policy provider tests pass. |

No Critical or High finding remains open. The `X-Forwarded-For` hypothesis was
checked and rejected: see the disposition above.

## 5. Executive summary

Aegis 5.0's reviewed attack surface has no known open Critical or High finding.
The one Medium problem found in Wave 3 — a syslog flood from one source could
starve all other senders — is fixed and verified with both unit and live UDP
loopback tests. The remaining note is a Low, accepted container-local temp-path
risk. Production signing keys remain an operator input for the tag, not a code
finding.
