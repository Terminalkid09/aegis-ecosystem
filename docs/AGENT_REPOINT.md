# Agent Brain re-point — signed, two-person, audited

Status: 2026-12-21, branch `5.0/integration-w3-w4`. This page is the single
source for how Go endpoints learn their Brain URL, why a config change alone is
refused, and how to move an enrolled agent to a different Brain without handing
an attacker a silent redirect. It covers the endpoint MSI/deb/RPM/ipk lifecycle,
not `aegisctl` (which manages servers only).

## Short answer

- The endpoint binary has **no service discovery**. Its Brain URL comes from
  the endpoint bundle/installer: MSI property `BRAIN_URL=...`, installer
  machine env `AEGIS_BRAIN_URL`, or `AEGIS_SERVER_URL`/`config.json`. The value
  is recorded in the agent identity (`secret.json`/`token.json` as
  `server_url`) and is therefore **pinned**.
- Changing only `AEGIS_BRAIN_URL` or `config.json` does not move an enrolled
  agent: startup fails closed with “server cambiato … re-enroll richiesto”.
  This blocks the trivial redirect where someone edits one env var or a DNS
  override and the endpoint starts sending telemetry/secrets to another host.
- `aegisctl` **cannot move endpoints** (`aegisctl` is server-side only). The Go
  agent also has no local “switch Brain” subcommand. The supported move is a
  **signed `REPOINT_BRAIN` command** approved by a second admin on the old
  Brain, verified by the agent's pinned Ed25519 manifest key, followed by a
  restart and a host-bound re-enrollment on the new Brain. The alternative
  manual/MDM re-image path is described at the end for break-glass only.
- In a large enterprise, the first answer should be **stable DNS and a load
  balancer**: endpoints talk to `https://aegis.example.com` through the
  enterprise LB; Brain upgrades/HA/backends change behind that name without
  re-pointing any endpoint. Re-point is for a real URL/tenant change (new
  domain, cloud region, M&A tenant, on-prem to cloud), not for routine HA.

## How easy is changing Brain?

Short answer: **routine Brain changes should not use re-point at all**; use a
stable DNS name/load balancer in front of Brain. With that, pointing endpoints
to a new Brain deployment is an infrastructure/DNS change, not an agent change.

When the endpoint's Brain URL really must change, the signed flow is
**mechanical but not one-click**: per host you need a second admin, a host-bound
single-use enrollment token created on the target Brain and delivered through
MDM/secret manager, an API request plus approval, and a service restart within
the 60-minute command window. There is no fleet batch UI or `aegisctl` endpoint
command in this release; the API is per-agent (`POST /api/v1/deploy/repoint/requests`)
and MDM does the token/restart part. This is deliberate: it is a high-impact,
four-eyes operation, not an env-var edit. For a large migration, pilot one ring,
then automate the same API calls per agent with your existing fleet tooling and
track staged/failed status through `GET /api/v1/deploy/repoint/requests`.
A bulk operator wrapper/UI remains possible future work; it does not change the
signature/four-eyes/token/restart requirements.

## Why pinning works

`aegis-agent/internal/identity/token.go` stores `server_url` in the identity
file; `CheckServerPin`/`CheckServerPinBase` compare the stored API base (host,
port, API prefix) with the configured endpoint. A mismatch fails the identity
load before any telemetry, command poll or enrollment request. Configuration
via MDM alone can update a host only when the agent has no pinned identity
(first install) or after an operator explicitly removes the identity and
re-enrolls.

The OTA manifest public key is pinned separately as `AEGIS_MANIFEST_PUBKEY`.
`REPOINT_BRAIN` is signed with the same Ed25519 manifest key, with a distinct
domain-separated canonical message (`aegis-repoint-v1`), so an OTA manifest
signature can never be replayed as a re-point command. The signature covers the
target URL, agent id, current URL, new manifest key (optional), issue/expiry
times and nonce. The agent verifies all of them with the pinned key before it
writes anything.

## Enterprise topology before re-pointing

| Topic | Recommended practice |
|---|---|
| Endpoint URL | Use one stable FQDN behind an enterprise LB, e.g. `https://aegis.example.com` (API base `https://aegis.example.com/api/v1`). Put the LB/DNS in front of Brain; HA replicas stay behind it. |
| TLS | Use a publicly trusted or enterprise-trusted certificate on the LB/new Brain. The agent verifies the new Brain's TLS on re-enrollment; if you use an internal CA, distribute its root by MDM/GPO/OS trust store or `AEGIS_CA_BUNDLE`. The re-point command never ships a CA bundle. |
| Manifest key | If old and new Brain share the same PKI/manifest key (same suite, HA, key backup), leave `new_manifest_pubkey` empty. If the new Brain has its own key, pass its base64 Ed25519 public key (`AEGIS_MANIFEST_PUBKEY` from the new Brain PKI bootstrap). |
| Approval | Four-eyes: one admin creates the request, a **different** admin approves it with an explicit target URL confirmation. The request expires after 30 minutes; the signed command expires after 60 minutes. |
| Enrollment token | Create a short-lived **host-bound** token on the new Brain (`target_hostname` = existing hostname). Deliver it through your secret manager/MDM to the same `AEGIS_ENROLL_TOKEN_FILE` path. The token is never placed in the request, signed payload, command queue or audit. |
| Rollout | Pilot one ring first, then use MDM/automation to drive requests per agent. The API is per-agent; a fleet-wide UI button does not exist yet. |
| Maintenance window | Stage the new token, queue/approve the re-point, restart the agent within 60 minutes. If enrollment fails, the agent restores the old identity and keeps the pending file for retry; fix the token/network and restart again. |
| Cleanup | After the agent enrolls on the new Brain, revoke/retire the old agent record on the old Brain (the new Brain creates a new agent record for the same hostname). Keep both audit trails. |

## Signed flow

```text
Admin A (old Brain)      Admin B (old Brain)              Agent (Go)                 New Brain
  POST request  ────────▶ pending (30 min)
                           POST approve + confirm URL
                           Ed25519 sign REPOINT_BRAIN ──▶ queue /telemetry/commands
                                                          verify pinned pubkey
                                                          stage repoint.pending.json
                           ack "repoint staged" ◀────────  restart (within 60 min)
                                                          verify pending again
                                                          archive old identity
                                                          POST /enroll/enroll ──────▶ host-bound token
                                                          save new identity ◀──────── agent_id + secret
                                                          write repoint.state.json
```

### 1. Prepare the target Brain (B)

1. Distribute `AEGIS_CA_BUNDLE`/OS trust for B if its TLS certificate is not
   publicly trusted.
2. Create the host-bound enrollment token on B:

```bash
curl -fsS -X POST "https://new.example.com/api/v1/deploy/token" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"label":"repoint project-x","agent_mode":"full","ttl_minutes":60,"target_hostname":"host-01.corp.example"}'
```

3. Deliver the returned `token` to the endpoint's existing
   `AEGIS_ENROLL_TOKEN_FILE` path (Windows `C:\ProgramData\Aegis\enroll.token`,
   Linux `/etc/aegis-agent/enroll.token`) with a `0600` ACL limited to
   SYSTEM/Administrators or root. Use MDM/secret manager, not a chat or ticket.
   If the token is consumed in a failed attempt, issue a fresh one on B.
4. If B has its own manifest key, copy its `pubkey_b64` printed by
   `python -m app.services.pki --dir /app/pki` (this is public material).

### 2. Request on the old Brain (A)

The old Brain must have `PUBLIC_BASE_URL` set to the URL agents actually use
(or the LB URL), because the signed command binds `current_brain_url` to the
agent's pin. `PUBLIC_BASE_URL` and `new_brain_url` are normalized to an HTTPS
API base: an origin becomes `https://host/api/v1`; a custom deployment prefix
is accepted only if its path ends with `/api/v1` (for example
`https://host/edge/api/v1`). HTTP, arbitrary non-API paths, query strings,
credentials in the URL and fragments are rejected.

```bash
curl -fsS -X POST "https://old.example.com/api/v1/deploy/repoint/requests" \
  -H "Authorization: Bearer $ADMIN_A_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "agent_id":"<uuid>",
    "new_brain_url":"https://new.example.com",
    "new_manifest_pubkey":"<optional-base64-pubkey>",
    "reason":"CHG-1234 datacenter migration"
  }'
```

This returns a `pending` request (`id`, normalized URLs, expiry). Only one
active pending/approved/queued request per agent is allowed; HTTP, query
strings, credentials in URLs and invalid public keys are rejected. A revoked
agent is refused.

### 3. Approve by a different admin (A)

```bash
curl -fsS -X POST "https://old.example.com/api/v1/deploy/repoint/requests/<id>/approve" \
  -H "Authorization: Bearer $ADMIN_B_TOKEN" -H "Content-Type: application/json" \
  -d '{"confirm_new_brain_url":"https://new.example.com"}'
```

The approver must be an admin different from the requester. Approval re-checks
the agent (exists, not revoked, current Brain URL unchanged), signs the
canonical payload with the manifest Ed25519 key and queues a `REPOINT_BRAIN`
command. If Redis/queue is unavailable the API returns `202` with `queued:false`,
the signed command and `command_expires_at`; retry with
`POST /api/v1/deploy/repoint/requests/<id>/queue` or deliver the signed command
through the normal command channel. Cancel is allowed while the request is
`pending` or `approved`; once it is `queued` the command may already have been
delivered and cannot be recalled remotely — wait for its 60-minute expiry or
use the new Brain's request flow after a successful move.

The canonical signed text (trailing newline included; Go and Python must match
byte for byte):

```text
aegis-repoint-v1
action=REPOINT_BRAIN
request_id=<id>
agent_id=<uuid>
hostname=<hostname>
current_brain_url=https://old.example.com/api/v1
new_brain_url=https://new.example.com/api/v1
new_manifest_pubkey=<base64-or-empty>
issued_at=2026-12-21T12:00:00Z
expires_at=2026-12-21T13:00:00Z
nonce=<32-hex>
```

The command envelope delivered to the agent is:

```json
{
  "command": "REPOINT_BRAIN",
  "request_id": 12,
  "repoint_payload": "<canonical text>",
  "repoint_sig": "<hex ed25519 signature>"
}
```

The command queue is at-least-once; staging is idempotent for the same signed
payload and a payload with a strictly newer `issued_at` can replace an older
pending one (a different payload with the same `issued_at` is rejected).
Creation locks the agent row and approve/queue/cancel/ack lock the request row,
so concurrent admins cannot create duplicate active requests or double-approve.
The signed payload contains no enrollment token or credential.

### 4. Agent verifies and stages

`aegis-agent` on the next `/telemetry/commands/batch` poll:

1. verifies the Ed25519 signature over the exact payload with the pinned
   `AEGIS_MANIFEST_PUBKEY`;
2. validates canonical format, HTTPS URLs (no downgrade, credentials, query or
   fragment), `action`, `agent_id` binding, current Brain pin match, nonce and
   the 60-minute time window;
3. writes `repoint.pending.json` (`0600`) under the agent home
   (`C:\ProgramData\Aegis` / `/var/lib/aegis-agent` or the configured
   `AEGIS_IDENTITY_DIR`);
4. acknowledges `ok` with `"repoint staged; restart required"`. The old Brain
   records the request as `staged` (or `failed` if the agent rejected it),
   stores a small `meta.repoint` status and writes `agent_repoint_ack` audit.

`aegis-agent -check` also reports `repoint_pending=true|false` and refuses an
invalid or expired pending file, so an MDM pre-flight can gate the restart.

### 5. Restart and host-bound re-enrollment

Restart the service inside the 60-minute command window
(`systemctl restart aegis-agent` or `Restart-Service AegisAgent`). On startup:

1. The agent re-verifies the pending signature/time window and its existing
   identity binding (same agent id and current URL pin).
2. It moves the old identity files (`secret.json`/`token.json` and device
   key/certificate) into a private `repoint.backup/` directory, switches the
   in-memory endpoint set to the new Brain API base and optional new manifest
   pubkey, and calls the new Brain's `/enroll/enroll` with the token from
   `AEGIS_ENROLL_TOKEN_FILE`.
3. On success it saves the new identity (`server_url` = new Brain), writes
   `repoint.state.json` (`0600`) with the signed payload/signature and old key,
   removes `repoint.pending.json` and the backup, and resumes normal telemetry
   and command polling against the new Brain.
4. On failure (missing/expired token, new Brain unreachable/TLS failure) it
   restores the old identity and old configuration, keeps the pending file for
   a retry, restores the old client credentials, logs the error and exits with
   a visible failure. Fix the token/network and restart; the old Brain remains
   the active Brain until a re-point actually succeeds.

On later boots `repoint.state.json` overrides the old env/config Brain URL and
manifest key, so the host stays on the new Brain even if MDM still has the old
`AEGIS_BRAIN_URL`; if your deployment changes `AEGIS_MANIFEST_PUBKEY` to the
new key later, the state record's `signed_by` continuity key still verifies.
The state and pending files are root/SYSTEM-only; a local administrator can
edit service config, so protect the service account/ACL as usual.

## API summary

| Method/path | Role | Purpose |
|---|---|---|
| `POST /api/v1/deploy/repoint/requests` | admin | Create pending request `{agent_id,new_brain_url,new_manifest_pubkey?,reason?}` |
| `GET /api/v1/deploy/repoint/requests?agent_id=&status=&limit=` | admin | List requests/status/ack details; `expired` is computed for pending rows |
| `POST /api/v1/deploy/repoint/requests/{id}/approve` | admin (different from requester) | Confirm URL, sign, queue `REPOINT_BRAIN` |
| `POST /api/v1/deploy/repoint/requests/{id}/queue` | admin | Retry queueing an approved signed command before expiry |
| `POST /api/v1/deploy/repoint/requests/{id}/cancel` | admin | Cancel a pending/approved request (queued commands cannot be recalled) |

Statuses: `pending` → `approved` → `queued` → `staged` (agent ack ok) or
`failed` (agent ack failure); also `cancelled`. The old Brain does not receive
a final “applied on new Brain” ack after the agent switches; check the agent's
enrollment/telemetry on the new Brain and retire the old record on the old
Brain. Audit actions: `agent_repoint_request`, `agent_repoint_approve`,
`agent_repoint_queue`, `agent_repoint_ack`, `agent_repoint_cancel`. Audit rows
never include enrollment tokens.

## Break-glass manual move (no signed command)

If the old Brain is already unreachable/lost and you must re-enroll by MDM:
stop the service; provision a host-bound single-use token from the new Brain at
`AEGIS_ENROLL_TOKEN_FILE`; update `BRAIN_URL`/`AEGIS_BRAIN_URL` to the new
origin/API base and `AEGIS_MANIFEST_PUBKEY` to the new Brain public key;
remove/quarantine the old identity files (`secret.json`, `token.json`,
`device.key`, `device.crt`) and any old `repoint.state.json`/`repoint.pending.json`;
start the service and verify enrollment. This bypasses the signed approval/audit
flow and is an MDM/OS change-control event; use it only for recovery.

## Limits and verification

- Implemented and locally tested: Brain API/signing/audit/ack and Go
  signature/stage/apply/rollback/state persistence. Local run on 2026-12-22:
  `go test ./...` and `go build ./cmd/aegis-agent` passed, including the
  same-`issued_at` replacement rejection; `tests/integration/test_repoint.py`
  plus `tests/test_repoint_locking.py` passed (6 tests) against disposable
  PostgreSQL 16 + Redis 7, including URL path validation and row-lock
  assertions for create/approve/queue/cancel/ack. Not yet exercised on a live
  multi-host tenant or through Intune/GPO in this pass; fleet rollout and
  exclusion handling stay operator evidence.
- Verification commands:

```bash
cd aegis-agent
go test ./... && go build ./cmd/aegis-agent

cd ../aegis-brain
env -u AEGIS_ENROLL_TOKEN_FILE REQUIRE_INTEGRATION=1 \
  python -m pytest tests/integration/test_repoint.py tests/test_repoint_locking.py -q
```

- Apply migration `0033` on the old Brain before using the endpoints
  (`alembic upgrade head`).
- Diagram: [08 — signed Brain re-point](diagrams/08-agent-repoint.svg).
- Related: [OPERATIONS §1b](OPERATIONS.md#1b-enrollment-token-and-host-services),
  [PACKAGING](PACKAGING.md), [MDM contract](../deploy/mdm/README.md),
  [AEGISCTL_CLI](AEGISCTL_CLI.md), [ARCHITECTURE](ARCHITECTURE.md).
