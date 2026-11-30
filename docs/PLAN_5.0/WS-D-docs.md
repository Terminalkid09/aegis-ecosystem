# WS-D — Documents

Role: technical writer with engineering judgement. Branch prefix `5.0/ws-d-`.
Waves 0–3, **continuous**: docs are not a wave, they are a tax paid as code
lands. The value of this stream is negative-defect: bad docs create bad
deployments, and 4.x carried three months of them.

Start in Wave 0 with D1 (the map), because it tells you which documents the
other streams will invalidate. Then update each topic as its owner merges, and
do the final pass in Wave 3 before the freeze. A document that describes a
module that no longer exists is a defect on the same list as a failing test.

Owns: `docs/**` except `docs/PLAN_5.0/**` and the briefs, plus `README.md`,
`UPGRADING.md`, `SECURITY.md`.
Must not touch: `CHANGELOG.md` (gatekeeper writes entries as work lands), code.

---

## D1 — Build the map first

List every file in `docs/` with: audience (operator / developer / auditor /
release engineer), the question it answers, and the last time it was verified
against the code. Anything nobody reads and nobody verifies is a candidate for
merging into its neighbour, not for rewriting.

Deliverable: `docs/DOCS_MAP.md`, published, so the next person does not rebuild
this inventory.

## D2 — One source of truth per topic

Known duplication to resolve, with the decision recorded in `DOCS_MAP.md`:

- `docs/ROADMAP_LIVE_VALIDATION.md` (4.3 validation, phases) versus
  `docs/PLAN_5.0.md` (this cycle): the roadmap points at the plan, it does not
  restate it.
- `docs/PRODUCTION_VALIDATION.md` versus the benchmark reports: numbers live in
  `docs/benchmarks/5.0/`, the validation doc links to them and states what is
  proven.
- `docs/PACKAGING.md` versus `docs/RELEASES.md`: the first explains how to
  build, the second what was published and why each asset exists.
- `docs/HA.md`: after WS-A, it must state what is proven and on which topology,
  per component.
- `docs/ARCH_REVIEW.md` is a review, not a reference, and there is no
  `docs/ARCHITECTURE.md` at all — yet WS-DT (DQ5) and WS-L (L6) both point at one.
  Promote the stable parts of the review into `docs/ARCHITECTURE.md`, keep
  `ARCH_REVIEW.md` as dated history, and link one from the other.

## D3 — Every command runs

Take each command block in `docs/` and run it, or mark it as not runnable in the
environment and say why. Fix the ones that fail; delete the ones that cannot be
made true. A command that has never been run is a guess with a code fence.

Deliverable: the list of commands verified, appended to `docs/DOCS_MAP.md`.

## D4 — Honest claims

Rewrite the claims sections of `README.md` and `docs/PRODUCTION_VALIDATION.md` so
each claim has the evidence file it comes from. Use the not-allowed list in
`docs/RELEASE_POLICY.md` and in `docs/PLAN_5.0.md` as the constraint: no
"exactly-once", no production detection rate without the corpus checksum, no "HA
proven" beyond the drilled topology, no "network containment certified".

Acceptance: every number in the docs appears with a path to its evidence, or is
removed.

## D5 — Diagrams that are maintained, not decorated

The sources are `docs/diagrams/*.drawio` with exported `.png` and `.svg`. That
is the wrong shape and it shows: a `.png` cannot be diffed, cannot be searched,
and is unreadable when embedded at page width, so the diagram and the text drift
apart silently.

- The `.drawio` source is the only place a diagram is edited. Never patch an
  export.
- Export **`.svg`** and embed the `.svg` in the document that needs it. Keep the
  `.png` only where a third-party renderer requires it, and say why.
- Every diagram carries a caption stating the **one** question it answers, and a
  list of what it deliberately does not show. A diagram that answers nothing is
  removed.
- Re-export after the wave that changes its subject: WS-L changes the agent
  topology (two agents disappear), WS-S changes the sensor flow, **WS-R adds the
  flow-capture path and the device applier**, WS-N adds the policy path, WS-K
  adds the lab. Those five are mandatory re-exports.
- Numbers inside a diagram are evidence: either they come from a file in
  `docs/benchmarks/5.0/`, or the diagram carries no number.

Acceptance: `docs/DOCS_MAP.md` lists each diagram, its question, its source file
and the document that embeds it; no document embeds a `.png` without a reason.

## D6 — Operator runbook

`docs/OPERATIONS.md` and `docs/PILOT_RUNBOOK.md` must cover what 5.0 adds:
scenario profiles, the policy approval flow with its dry-run and TTL, the new
metrics, and the two soak modes. Add an incident path for "a firewall rule was
applied to the wrong scope" — because it will happen — including how to see which
devices hold which rule and how to roll one back on a device the Brain cannot
reach. Also document the packet-capture session from the operator's side: how to
start one, what the three caps are, where the file goes, and what expires it, so
nobody discovers the retention by losing evidence.

## D7 — Release notes

Draft `5.0.0` notes from `CHANGELOG.md` with the same structure as 4.3: what is
proven, what is not, what needs an operator input. The gatekeeper approves the
final wording.

## Verify

`scripts/ws_check.sh d` (relative links) plus the executed-command list and the
diagram inventory.

## Out of scope

Writing code, changing changelog entries, translating Italian code comments, and
any claim that is stronger than the evidence file it links to.
