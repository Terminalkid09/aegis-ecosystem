# WS-C — Code cleanup

Role: cheap, fast, obedient. Branch prefix `5.0/ws-c-`. Wave 3 only, after every
feature stream has merged. Running this earlier means resolving the same conflict
in every other branch.

Owns: anything, with one absolute rule — **no behaviour change**. A cleanup PR
that changes behaviour is a feature PR that skipped review.

Must not touch: package names, public function signatures used across modules,
frozen contracts (C1–C11), and any test assertion (deleting or weakening an
assertion to make lint pass is the failure mode this stream exists to avoid).

Task ids are `CL1`–`CL5` on purpose: `C1` means a contract in this repository, and
this brief is not allowed to mean two things by one identifier.

---

## CL1 — Lint at the real level, not the emergency level

CI runs `ruff check app tests --select E9,F63,F7,F82` (syntax and undefined
names only). That is a fuse, not a standard. Bring the code to a defensible
baseline:

- Fix the 25 warnings tracked as `AEGIS-OPS-004`.
- Enable a wider selector per directory, starting with unused imports and
  unreachable code, and record the chosen level in `pyproject.toml` with a
  comment saying why that level and not the next one.
- Do not enable rules that would require touching behaviour in this wave.

Verify: `ruff check` with the new selector exits 0; the selector is in the repo,
not in a CI argument that drifts.

## CL2 — Dead code and duplicated helpers

- Find functions with no caller: `aegis-brain/app/`, `services/kraken/app/`.
  Delete only what is provably unreachable; anything referenced by a script, a
  doc or a packaging file is not dead.
- Duplicated helpers (time formatting, sha256 prefixing, severity mapping) get one
  home. The severity mapping in particular must match C2 exactly — a second
  mapping is how two screens disagree.
- Unused dependencies: verify before removing. `prometheus-client` was already
  pinned by Kraken before Brain used it; the reverse mistake is easy.

## CL3 — Repository hygiene, inventory only

`dist/`, `release/`, `.tmp/`, the two stray files `Caddyfile;C` and
`Caddyfile.mtls;C` (yes, with the semicolon in the name — a shell redirect that
went wrong) and the `*.bak` environment files at the root. Produce an inventory
with, for each: what created it, whether anything references it, and the
recommendation.

`aegis-guard/` and `NodeTrace/` are **not yours**: WS-L deletes them in Wave 1,
with their CI jobs, packaging references and API routes. If you still find a
reference when you run in Wave 3, that is a WS-L bug — report it, do not delete
around it.

## CL4 — Frontend cleanup

`oxlint` at its current level, unused components, and the `any` types introduced
outside the feature streams. No styling changes here — WS-U owns the visuals, and
a cleanup PR that shifts spacing will be reverted.

## CL5 — Comments and naming

Read every comment you touch. Leave existing Italian comments alone (decision of
2026-11-24). New comments are English and explain why, not what. Rename only
local variables and private functions.

## Report

One block per task in `docs/PLAN_5.0/STATUS.md`, then `scripts/ws_check.sh c`.
The block names every file touched — this stream's diff is wide, and the
gatekeeper reviews it by file list, not by line count.

## Out of scope

Refactoring architecture, changing module boundaries, moving files between
packages, and anything that needs a test change to pass.
