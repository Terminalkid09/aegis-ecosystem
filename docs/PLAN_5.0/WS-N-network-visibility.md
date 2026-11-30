# WS-N — Network visibility: firewall and DNS policy

Role: infrastructure agent. Branch prefix `5.0/ws-n-`. Wave 2, **design first**
(N0). This workstream can lock an operator out of their own server, so the design
half is not a formality — and it is not done in Wave 1, where the four slots are
already taken.

Owns (new files only): `aegis-brain/app/services/policy/**`,
`aegis-brain/app/api/v1/policy.py`, `aegis-brain/app/models/policy*.py`,
`aegis-brain/tests/test_policy*.py`, `infra/**`.
Must not touch: existing route registration in `main.py` / `router.py`, existing
services, compose files, workflows — the gatekeeper makes those edits per C9. Add
your module and request the one-line wiring in the PR description.

Read `docs/PLAN_5.0/CONTRACTS.md` — C1, C4, C8, C9, C11.

---

## The model (build this, not a vendor API wrapper)

A rule is data, and the store is the source of truth. Providers are derived.

```
PolicyRule:
  id, created_by, created_at
  action:       block | allow | sinkhole
  selector:     ip | cidr | asn | domain | domain_suffix
  value
  match:        optional - the applied form of the rule:
                src_cidr, dst_cidr, proto, dst_ports, src_ports,
                process (endpoints only; a router has no owning process)
  ttl_s:        required, bounded (60 .. 604800)
  scope:        ingress | egress | both
  reason, incident_id, ticket_ref
  state:        proposed -> approved -> delivering -> applied
                -> expired | rolled_back | failed | pending_rollback
  provider:     nftables | pfsense | aws_sg | dns_sinkhole | aegis_agent
  applied_at, expires_at, rollback_token
```

Invariants that make this safe:

1. **Nothing applies without an approval step and a TTL.** No permanent rule by
   accident; a rule without an expiry is a config error.
2. **Dry-run is the default.** `apply` is an explicit, separate call that names
   the rule ids. The dry-run output is the exact command or API call that will
   be executed, shown before it runs.
3. **Every apply has a rollback token**, and `rollback` is one call that does not
   require reconstructing state by hand.
4. **An allowlist protects the control plane.** The Brain's own management
   address and the operator's source ranges cannot be blocked by a rule; a rule
   that would do so is rejected at validation, not at apply.
5. **Shared infrastructure is never blocked.** CDN and cloud ranges (a bare
   `asn` selector that covers a CDN, a CIDR that contains major resolvers or
   public mail) must be refused unless the caller sets an explicit
   `force_shared_ip=true` that is logged as such. Blocking a shared CDN address
   is how a SOC takes down unrelated customers.
6. **Every state transition is audited** with actor, before, after and the
   provider response.
7. **The device that owns the traffic applies it.** A rule is enforced where the
   packets pass — a router, a laptop, a server — not on whichever host happens to
   run the Brain. The Brain decides, approves, expires, audits and verifies; the
   device applies and reports the ruleset it actually has (decision 7, N7/N8).
8. **A decided rule the device did not apply is a state, not a log line.**
   `pending`, `failed` and `pending_rollback` are visible per device, because an
   operator who believes a block is live when it is not is worse off than one
   who knows it is not.

## N0 — Design before code

Write the design into `docs/benchmarks/5.0/network-policy.md` (this one file is
yours per C9), section `design`: the rule model, the state machine, the approval
step, the TTL bound, the allowlist that protects the control plane, the
shared-infrastructure refusal, and the exact dry-run output for each provider.
No code in this task — N1 cannot be reviewed without it, and a wrong `nft` rule
is applied once.

Acceptance: the section names every state transition and every rejection with
its error message; the dry-run format is shown as literal text, not described.

## N1 — Store, validation, TTL expiry (first code task)

Model, migration (one, per C4), validation against the invariants above, and the
expiry job that moves rules to `expired` and calls the provider rollback.
Emit metrics per C3.

Acceptance: a rule with `ttl_s` out of bounds is rejected; an expired rule is
rolled back by the job and the provider state confirmed; the audit row exists for
every transition.

## N2 — Provider: `nftables` / `ipset` (the Brain's own host)

Linux only, executed on the host that runs the Brain, through a small, audited
command builder — never a shell string (C8). Table and chain names are fixed;
Aegis never flushes a table it does not own. This remains the simplest provider
and the only one that needs no device, but it is **one** provider: a router's
traffic and a laptop's traffic do not pass through the Brain's host, which is
what N7 and N8 exist for.

Acceptance: on a real Linux host, a dry-run prints the exact `nft` invocation; an
apply blocks a test address and is verified by an actual connection attempt from
a second host; a rollback restores the previous ruleset byte for byte.

## N3 — Provider: `pfsense` and `aws_sg`

The two connectors an operator is most likely to have. Both are HTTP APIs, both
need credentials kept out of `argv` and out of logs, and both must handle a
provider that is unreachable without leaving a rule half-applied: on timeout the
rule goes to `failed` and the rollback token stays valid.

Acceptance: contract tests against a recorded/replayed API fixture; a deliberate
timeout path leaves `failed` and is retryable.

## N4 — DNS sinkhole

Only where the resolver is managed: `dnsmasq` or `Unbound` snippet written to a
fixed include path, one file per rule so removals are surgical, `A`/`AAAA` to a
sinkhole address, and a `domain_suffix` form for wildcards. RPZ is documented as
the enterprise alternative, not implemented blind.

Acceptance: a domain rule resolves to the sinkhole from a client on the network;
a rollback restores the previous answer; the resolver's syntax check runs before
the reload and a failed check leaves the resolver untouched.

## N5 — API and UI contract

`/api/v1/policy/rules` (list, create, propose/approve, dry-run, apply, rollback)
following C1, plus `GET /api/v1/policy/rules/{id}/devices` returning, per device,
`pending | applied | failed | pending_rollback | expired` with the applied
ruleset hash and when it was confirmed. Publish the shape to WS-U early in Wave 2
so the triage screen can offer "contain this address" as a real action with the
approval step visible — and can show that the rule reached device A and not
device B.

Acceptance: every endpoint has a test for the success path and the rejected path
(validation, unauthorised, shared-IP refusal).

## N6 — The evidence that makes the claim honest

`docs/benchmarks/5.0/network-policy.md`: for each provider, what was actually
executed and against what. `nftables` on a real host is evidence; a mocked
`pfsense` is a contract test and must be labelled as such. No "tested" without
the word "mocked" where it applies. One subsection per **device** provider too:
which device, which OS version, and the applied ruleset hash — a rule applied on
a router without the device model and the OpenWrt version is not evidence.

## N7 — Provider: `aegis_agent`, delivered to the device (Linux)

The brain-side half of decision 7. A rule that has to stop traffic on a router or
a laptop cannot be applied on the host that runs the Brain.

- Deliver over the existing authenticated command channel (C5 claim/ack), with
the payload defined in **C11** — never by opening a port on the device and never
by holding SSH credentials for it.
- Target: the rule names a device (agent id) or a group; an unknown target is a
validation error, not a silent skip.
- `approved → delivering → applied | failed`, and a timeout leaves `failed` with
a retryable token. `pending_rollback` exists: a device offline at TTL expiry is
visible, not forgotten.
- The device replies with the applied ruleset hash and the literal rule; the
brain stores it and compares it against what it asked for. A mismatch is
`failed`, not "probably fine".
- Dry-run prints the exact `nft` invocation the device will run (C8: arguments,
  never a shell string).

Acceptance: a rule created, approved and delivered from the brain is applied on
a Linux host and verified by a real blocked connection from a second host;
rollback restores the previous ruleset; an offline device shows `failed` or
`pending_rollback` and is never counted as applied.

## N8 — Provider: `aegis_agent` on Windows

- One rule per policy id inside the `Aegis` group; `remoteip`, `localport`,
`protocol` and direction come from `scope` and `match`; `process` is honoured
where the platform allows it and refused with a clear error where it does not.
- No input concatenated into a shell string (C8), no credential in `argv`.
- Verified with `Get-NetFirewallRule`; the report carries the rule identity, and
removal by policy id leaves the operator's other Aegis rules intact.
- WFP is documented as the better API and **not** implemented in 5.0: a callout
  driver is a different release with a different threat model.

Acceptance: a contract test against a recorded `netsh` / `Get-NetFirewallRule`
transcript labelled as such, plus one live Windows run where a rule blocks a test
address and is removed by policy id only.

## Report

One block per task in `docs/PLAN_5.0/STATUS.md`, then `scripts/ws_check.sh n`.

## Out of scope

UniFi, FortiGate, Azure NSG, GCP firewall (add a connector when someone actually
runs it), kernel-level DPI, and any rule type that is not block/allow/sinkhole.

Also out of scope: producing flow data. The source addresses a rule matches come
from **WS-R**'s flow events (`NETWORK_FLOW`); this stream consumes them and must
not grow a second collector. The device applier itself is WS-R's R7/R8 — this
stream owns the store, the approval, the provider connector and the verification,
not the code that runs `nft` on the device.
