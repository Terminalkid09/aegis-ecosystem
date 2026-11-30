# 5.0 — status ledger

Append-only. A worker writes its block **before** saying it is done, and the
gatekeeper re-runs the command in the `check` field. A block whose check does not
exit 0 is not done, whatever the prose says.

Rules:

- One block per completed task, newest at the bottom of the workstream section.
- `check` is the exact command, with its exit status, as it was actually run.
- Numbers are copied from output, never estimated. No "approximately".
- A blocker is a block with `state: blocked` and the missing input named —
  "waiting on X from the operator", not "needs more time".

## Summary

| Workstream | Tasks done | Tasks open | Blocked | Last update |
|---|---|---|---|---|
| W0 | 0 | 8 | — | — |
| WS-S | 0 | 6 | — | — |
| WS-A | 0 | 7 | — | — |
| WS-G | 0 | 8 | — | — |
| WS-K | 0 | 7 | — | — |
| WS-R | 0 | 9 | — | — |
| WS-L | 0 | 7 | — | — |
| WS-U | 0 | 6 | — | — |
| WS-DT | 0 | 6 | — | — |
| WS-SA | 0 | — | — | — |
| WS-SK | 0 | — | — | — |
| WS-N | 0 | 9 | — | — |
| WS-P | 0 | 7 | — | — |
| WS-D | 0 | 7 | — | — |
| WS-C | 0 | 5 | — | — |
| WS-Q | 0 | 7 | — | — |
| WS-GK | 0 | — | — | — |

Counts are the numbered tasks in each brief; `—` means the stream has no numbered
task list (appraisal-only or continuous). Recount with
`grep -cE '^## [A-Z]+[0-9]+ —' docs/PLAN_5.0/WS-*.md docs/PLAN_5.0/W0-*.md`
before trusting this table.

## Block template

```md
### [WS-x] <task> — <state: done|blocked|partial>
date: YYYY-MM-DD
branch: 5.0/ws-x-<slug>
pr: #NNN (or none)
changed: path/a.py, path/b.ts
check: `<command>` -> exit 0
evidence: docs/benchmarks/5.0/<file>.md (or "none: no measurable output")
notes: one or two lines — what was surprising, what the next reader must know
```

## W0 — evidence foundation

<!-- blocks here -->

## Decision log

### Decision 5 — `aegis-link` removed (2026-11-28)

state: taken, not executed. `aegis-link/` is deleted in Wave 1 by WS-L L3b; the
UDP syslog receiver moves into the Brain as WS-A A7; **Redis is unchanged**
(rate limiter, JWT blacklist, AI limit, alert policy, `aegis:events`); the
`syslog_events` table keeps its migration and gains its first writer in A7.
Evidence for the claim "nothing writes `syslog_events` today":
`grep -rn SyslogEvent aegis-brain/` returns five files, all readers/models.
Reference count in the deliverable set: **44 paths / 94 lines** (tracked files plus
this plan; `docs/archive/`, `docs-private/` and `aegis-link/` itself excluded).
Of those, 6 are this plan's prose, 1 the counter in `scripts/ws_check.sh`, 5 sit
inside `aegis-guard/` (L7 deletes them) and 1 is the 4.3 benchmark citing the
load driver: **31 are the burn-down targets.** Measured 2026-11-28. The `aegis-link/`
tree itself is 20 files, 16 of them Java, 1,744 lines.
Burn-down command: `scripts/ws_check.sh l` → `link-refs`.

### Decision 6 — metadata always, packets only on request (2026-11-28)

state: taken, not executed. Continuous flow capture is metadata only (5-tuple,
direction, counters, state, optional DNS qname, optional owner). Full packets
exist solely as a bounded session: ≤300 s, ≤64 MB, ≤100 000 packets, first cap
wins, audited, expiring, never decrypted. Replaces the flat "no packet capture"
line of revision 3, which could not answer "which address do I block" either.
Owner: WS-R (R0–R8). Consequence for the router: G7 now has a data source, and
without it the router profile reported CPU and uptime only.

### Decision 7 — the brain decides, the device enforces (2026-11-28)

state: taken, not executed. WS-N keeps the rule store, approval, TTL, dry-run,
rollback and the control-plane allowlist; **N7/N8** deliver the rule to the
device over the authenticated command channel (wire: **C11**), and **R7/R8** apply
it there (`inet aegis` on Linux, a named `Aegis` group on Windows) and report the
applied ruleset hash. Endpoints are devices too, which is what makes firewall
rules on individual PCs true. WFP is documented, not implemented: a callout
driver is a different threat model.

### Decision 8 — one binary, four OS families, an honest matrix (2026-11-28)

state: taken, not executed. linux amd64/arm64 (flows + enforcement), linux
armv7/mipsle (built; executed only where a device exists), windows amd64 (ETW
flows + advfirewall), darwin build-only. "Cross-platform" means one build per
target from one commit plus one install and one uninstall path per platform — not
that every OS has every feature. macOS as a supported endpoint is **OQ5** (~10 PD
plus an Apple identity).

## WS-S — Sensors

<!-- blocks here -->

Schema freeze (block written by WS-S at the end of Wave 1):

<!-- `schema: frozen` + commit hash here. Nothing in Wave 2 may add a field. -->

## WS-A — Aegis backend

<!-- blocks here -->

## WS-G — Aegis agent

<!-- blocks here -->

## WS-K — Kraken backend

<!-- blocks here -->

## WS-L — Legacy removal

<!-- blocks here -->

## WS-U — Frontend

<!-- blocks here -->

## WS-DT — Detection quality

<!-- blocks here -->

## WS-SA — Security, Aegis

<!-- blocks here -->

## WS-SK — Security, Kraken

<!-- blocks here -->

## WS-N — Network visibility

<!-- blocks here -->

## WS-R — Flow visibility and on-device enforcement

<!-- blocks here -->

## WS-P — Packaging

<!-- blocks here -->

## WS-D — Docs

<!-- blocks here -->

## WS-C — Cleanup

<!-- blocks here -->

## WS-Q — Evidence

<!-- blocks here -->

## WS-GK — Gatekeeper

<!-- merges, contract freezes, changelog entries, route registration, wave gates -->
