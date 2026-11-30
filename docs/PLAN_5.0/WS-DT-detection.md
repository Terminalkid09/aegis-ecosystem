# WS-DT — Detection quality (false positives and false negatives)

Role: detection engineer with statistical honesty. Branch prefix `5.0/ws-dt-`.
Wave 2, after the schema freeze. The output of this stream is a **number people
will quote**, so the order of work is: baseline, then tuning, then claims.

Owns: `aegis-brain/app/rules/**` (including `sigma/`, `correlation/`),
`aegis-brain/app/services/{heuristic_engine,anomaly_engine,correlation,incident_grouping,suppressions,detection_context}.py`.

Must not touch: the rest of `aegis-brain/**` (WS-A), `aegis-brain/tests/**`
without the gatekeeper (tests are the contract for everyone), `docs/benchmarks/5.0/**`
except `detection-baseline.md` — that one file is yours and WS-Q reviews it — and
anything in `aegis-agent/**`.

---

## DQ1 — Baseline before tuning

Record in `docs/benchmarks/5.0/detection-baseline.md` — yours per C9, reviewed by
WS-Q, which publishes evidence it did not author only after checking the numbers:

- per rule (or rule family): how many alerts it produced on the regression
  corpus, how many were true, how many false;
- aggregate TP / FN / FP, precision, recall, F1 — with the **method** stated:
  what counts as a hit, what counts as a miss, what the severity threshold is;
- the corpus identity: name, size, label distribution, checksum.

**If the corpus contains no false positives, say so and stop tuning FP.** The
4.3 number is TP 38 / FN 1 / FP 0 on 70 assets, F1 0.987: a set with zero
negatives cannot demonstrate a reduction in false positives, only a change in
the count of zero. A stream that reports "FP reduced" from that baseline is
lying with arithmetic.

Acceptance: the baseline is reproducible by re-running one documented command,
and the document names the corpus checksum.

## DQ2 — Rule quality, one rule at a time

For every rule in `app/rules/`:

- Does it fire at all on the corpus? A rule with zero hits across the whole
  corpus is dead weight: justify it (rare but critical), make it testable, or
  delete it. Silence is not quality.
- Is it specific? A rule that fires on more than a declared fraction of the
  corpus is a detector of normality: narrow it or lower its severity.
- Does it depend on a field the sensor stream does not reliably provide? Cross
  against WS-S's inventory and note the dependency rather than guessing.

Acceptance: the table covers every rule file; deletions are listed with their
rationale, and `aegis-brain/tests/` still passes.

## DQ3 — Suppressions and dedupe must not hide a critical

- A suppression has a scope, an expiry and an author. An expired suppression is
  inert, asserted by test.
- **A suppression must never mask a `critical`.** This is an assertion, not a
  convention: a test creates a critical event inside a matching suppression and
  expects it to still alert.
- Dedupe window is bounded and declared; two distinct assets are never merged
  into one alert. Fan-out is capped.

Acceptance: the test above exists, fails if the guarantee is removed, and
passes.

## DQ4 — One severity, computed once

Severity is `info | low | medium | high | critical` (C2) and must be produced by
one function, consumed by rules, API and UI. No second mapping table in the
frontend, no per-rule ad-hoc strings.

Acceptance: a grep for the five literal values finds exactly one authoritative
source; changing a rule's severity changes the API response in a test.

## DQ5 — Correlation and incident grouping, deterministically

- The same batch of events, fed twice in different order, produces the same
  incidents. A test proves it.
- Grouping windows and thresholds are declared, not implied by a `sleep`.
- An incident that spans a restart of the consumer is either reconstructed or
  its loss is documented.

Acceptance: the order-independence test exists and passes; the thresholds are in
one place and named in `docs/ARCHITECTURE.md` — which does not exist yet and
which WS-D creates in D2.

## DQ6 — Tell WS-Q what corpus you need

Write the requirement, not a wish: rows/columns, label vocabulary, how many
negatives per positive, the OS and telemetry mix, and what a "false positive"
means operationally. WS-Q turns it into a request; the operator supplies it or
the claim stays synthetic and is labelled as such.

Acceptance: the requirement is a section in the baseline document, precise
enough that someone else can assemble the set without asking a question.

## Verify

`scripts/ws_check.sh dt` — lint plus the brain test suite, with the failing files
attributed to their owning stream. The baseline document is yours; WS-Q's job is
that it is citable, yours is that its numbers reproduce.

## Report

One block per task in `STATUS.md`. Every number carries the command that
produced it. Never write "improved" without the before/after pair and the same
method on both sides.

## Out of scope

New detection content for its own sake, ML models, changing what the corpus
counts as a hit mid-stream, and any claim about production detection rates.
