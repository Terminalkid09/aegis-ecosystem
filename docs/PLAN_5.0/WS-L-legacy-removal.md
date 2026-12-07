# WS-L — Legacy agent removal (`aegis-guard/`, `NodeTrace/`)

Role: careful surgeon. Branch prefix `5.0/ws-l-`. Wave 1, and first inside the
wave, because everything else is cheaper once it is gone.

Owns: the deletion of `aegis-guard/**`, `NodeTrace/**` and **`aegis-link/**`**,
every reference to them outside their own directories,
`aegis-brain/app/api/v1/nodetrace.py`, and the CI jobs that build or test them.

Must not touch: `aegis-agent/**` behaviour (WS-G — but you *may* delete dead
config branches in `internal/config/config.go` after the gatekeeper approves the
file), `packaging/**` script *logic* beyond reference removal (WS-P owns the
build), `docs/**` (WS-D writes the prose; you hand it the list), the database
(the tables stay).

Facts measured on 2026-11-28, so you do not have to rediscover them:
`aegis-guard/` is **64 tracked files, 8,971 lines of Java**; `NodeTrace/` is
**30 tracked files, 3,807 lines of Python**. (This working copy also carries an
ignored `aegis-guard/target/` with 130,500 generated lines: build output, not in
the repository, not work.) **321 reference lines in 67 files outside those
directories** reference them
(scripts/ws_check.sh l prints the live number; the prose in `.md` is WS-D's). The
worst offenders:
`.github/workflows/ci.yml` (25 lines), root `aegis.bat` (49) and `build.bat`
(24), `scripts/pack-artifacts.py` (23), `scripts/pilot.py` (19),
`scripts/install-agents-autostart.ps1` (18),
`aegis-brain/app/api/v1/discovery.py` (16), `scripts/setup.py` (14),
`aegis-brain/tests/test_deploy_security.py` (11),
`aegis-brain/app/api/v1/nodetrace.py` (11),
`aegis-brain/app/services/telemetry_service.py` (9), plus the SBOMs.

---

## L1 — Inventory and burn-down

Produce `docs/benchmarks/5.0/legacy-references.md`: one row per referencing file
with what the reference does (build step, import, route, string, doc link), the
decision (delete reference / keep with a warning / rewrite), and the owner.

`scripts/ws_check.sh l` prints the current reference count. **That number is the
burn-down**: it starts at 321 lines in 67 files and the task is done when both
are 0. Do not
delete the directories first — a half-removed tree does not build, and a PR that
breaks `dev` blocks four other streams.

Acceptance: every row has a decision; the count decreases monotonically across
your commits.

## L2 — CI: remove jobs, in the right order

There are NodeTrace and `aegis-guard` jobs in `ci.yml` (unit tests, surefire
reports, and at least three `cd aegis-guard` steps).

- **Before deleting a job, confirm it is not a required status check** in the
  branch protection of `dev`/`main`. If it is required, removing the job blocks
  every merge until the operator removes it from the required list, and that is
  the operator's action, not ours. Report it as `state: blocked` with the exact
  check name — do not work around it and do not touch branch protection.
- Delete the job definitions, their path filters, and any artefact upload that
  pointed at `aegis-guard/target/`.
- **`nodetrace_windows` is named in `needs:` of the `release` job** (line 583 as
  of 2026-11-26). Deleting the job without deleting that entry produces an
  invalid workflow that fails at parse time — no tag at all. Grep for the job
  name before you save, and check every other `needs:` list that mentions it.
- One legacy item is **a step, not a job**: "NodeTrace unit tests" inside the
  `contract` job (around line 111). Remove the step and leave `contract` alone —
  it also runs the schema contract check and the secret scan, and it is very
  likely a required status check.

Acceptance: `ci.yml` contains no reference, the workflow still parses
(`docker compose config` and a YAML parse are not enough — run the jobs that
remain), and the removed check names are listed in the report.

## L3 — Brain: routes and imports

- Remove `nodetrace` from `app/api/v1/router.py` and delete
  `app/api/v1/nodetrace.py`. The 5.0 default is removal; **if the operator chose
  the `410 Gone` variant (OQ4), return 410 from a stub instead** —
  ask before choosing, it is a contract decision.
- Remove `nodetrace` branches from `discovery.py`, `telemetry_service.py`,
  `deploy.py`, `schemas/common.py`, `playbook_engine.py`,
  `telegram_notifier.py`, `alert_policy.py`, `enrollment.py` — each is a
  different kind of coupling, so read before deleting.
- Delete `tests/integration/test_nodetrace.py` and adjust
  `test_deploy_security.py`, `test_enroll_security.py` and `conftest.py`
  assertions that expect the legacy agent types. (`tests/test_policy.py` does not
  exist yet — WS-N creates it in Wave 2, so it is not yours.) **Do not weaken an assertion to
  make a test pass**: if a test asserted that a legacy type is rejected, the
  replacement assertion is that the type is unknown.
- Migrations are history: `0003_discovery_agent_status` and friends stay. No new
  migration to drop tables.
- Add a `Removed` entry to `CHANGELOG.md` via the gatekeeper, naming what an
  operator loses: the legacy agent packages, the NodeTrace routes, and the
  `guard`/`nodetrace` enrolment modes.

Acceptance: `pytest` green with the nodetrace tests gone; `GET /api/v1/...`
returns a documented answer for the removed path (404 or 410, per the decision).

## L3b — `aegis-link` is deleted, not repaired

Decision 5 (2026-11-28): the Spring Boot gateway goes. It served `aegis-guard`
and legacy command clients, both deleted in this same wave, and its only function
with a future — the UDP syslog receiver — is ported into the Brain as **WS-A
A7**. You remove the service and every reference to it. **You do not port
anything, and you do not refactor it first.**

Measured on 2026-11-28: **44 paths / 94 lines** name it in the deliverable set
(tracked files plus this plan; `docs/archive/`, `docs-private/` and `aegis-link/`
itself excluded). Six are this plan's own prose, one is the counter in
`scripts/ws_check.sh`, five sit inside `aegis-guard/` (L7 deletes them), one is
the 4.3 benchmark that cites the load driver: **31 are the burn-down targets.**
The blocking ones:

| Area | Files (lines) | What to do |
|---|---|---|
| CI | `.github/workflows/ci.yml` (6), `packaging.yml` (1) | remove the Maven job, its path filter and its artefact. **Check every `needs:` list first** — same trap as L2, and the `release` job is the one that hurts |
| Compose | `docker-compose.yml` (5), `docker-compose.prod.yml` (1), `docker-compose.ha.yml` (2), `docker-compose.observability.yml` (1) | **gatekeeper's edit, requested in your PR**: service, `link_spool` volume, `LINK_PORT_EXTERNAL`, the `AEGIS_LINK_*` variables. `docker compose config -q` must pass on all four |
| Packaging | `scripts/build-server-deb.sh`, `build-server-msi.ps1`, `gen_sbom.py`, `release-bundle.py`, `setup.py`, `audit_report.py`, `packaging/windows/server/ak.ps1` | the server package is Brain + Postgres + Redis + Caddy + frontend: drop the jar, its unit and its env block. Keep the package name (C7) |
| Scripts | `scripts/ha_failure_drill.sh` (4), `link_load.py` (3), `soak_7d.py`, `generate_diagrams.py` | the drill loses its Link leg: keep the Brain/Postgres/Redis assertions and state **in the evidence file** what is no longer covered. `link_load.py` is deleted with its driver; the 4.3 result that cites it is WS-D's |
| Observability | `infra/prometheus/prometheus.yml` (2) | remove the scrape target; a dashboard panel that referenced it is WS-D's file map, handed over in L6 |
| Frontend | `frontend/src/components/pages/SyslogViewer.tsx` (1) | hand to WS-U in L6 — **the page stays**, A7 gives it data for the first time; only the Link origin string goes |
| Truth | `.env.example` already says "the Java tier removed" while the tier exists | reconcile the text with the code in the same PR (C8 still governs the variables) |
| Brain comments | `app/core/deps.py:106`, `app/api/v1/ingest.py:4` | reword the two docstrings: the global API key is for shippers and tooling, not "the Aegis-Link gateway". The key, its header and its check stay (C1, C8) |
| History | `docs/archive/**`, `CHANGELOG.md` | not yours: the archive stays by policy, the `Removed` line is the gatekeeper's |

Then:

- `git rm -r aegis-link` — including `target/` and
  `aegis-link-1.0.0.jar`: build output is not source and must not be committed
  back.
- After L7 nothing in the repository builds Java: the JDK setup step, the Maven
  cache and the Surefire report config in `ci.yml` go with the job. No `mvn`
  command may remain in any workflow.
- `aegis-brain/app/database/models.py` carries legacy references too. Treat it
  like L5: keep what an old row needs in order to be read, remove what implies
  the legacy agents still exist, and add no migration (C4).
- **Do not delete anything Redis-touching**: `aegis:events`, `aegis:commands:*`,
  the rate-limit keys, the blacklist. Decision 5 removes Link's access to that
  state, not the state (A1 closes the shared-state claim in Wave 1).
- Keep the `syslog_events` table and its migration: the table has never had a
  writer, A7 is the one that gives it one.

Acceptance: `scripts/ws_check.sh l` prints `link-refs` as 0 lines in 0 files (its
extension list already excludes Markdown and the script itself);
`git grep -n "aegis-link" -- '*.yml' '*.sh' '*.ps1' '*.py' '*.go' '*.ts' '*.tsx'
'*.json' '*.properties' ':(exclude)docs/archive/*'` returns nothing; all four
compose files pass `config -q`; the built server package contains no jar and no
`aegis-link` unit; no workflow mentions Maven; `dev` is green.

## L4 — Packaging, SBOM, install scripts

- `scripts/pack-artifacts.py`, `release-smoke.py`, `release-bundle.py`,
  `gen_sbom.py`, `install-agents-autostart.ps1`, `setup.py`, `pilot.py`,
  `bench_agent_ab.py`, `live_agent_profiles.py`, `audit_report.py`: remove the
  legacy branches. Where a script exists *only* for a legacy agent, delete the
  script and say so.
- Also, and easy to miss because they are not under `scripts/`: the root
  `aegis.bat` (49 matching lines) and `build.bat` (24) are the two single files
  with the most references after `ci.yml`. Then `scripts/dev_preflight.py`,
  `hard_battery.py`, `live_battery.py`, `bench_ingest.py` and
  `test-installers.ps1`.
- `docs/youtrack_tickets.csv` is a ticket export: regenerate it from the tracker
  rather than hand-editing rows, or the file and YouTrack disagree.
- SBOMs (`sbom.cyclonedx.json`, `release/sbom.cyclonedx.json`) are generated
  artefacts: regenerate or delete, do not hand-edit.
- `docker-compose.yml` and `release/docker-compose.yml` each have one reference:
  remove the service or the env var, and confirm `docker compose config -q`
  still passes.

Acceptance: `ws_check.sh p` still green; a release bundle built locally contains
no legacy asset.

## L5 — Config compatibility for one cycle

`aegis-agent/internal/config/config.go` has 22 references, i.e. operators may
have `agent_mode=guard` in a deployed config file.

- Keep **parsing** the legacy keys for one cycle: accepting them and logging a
  single deprecation warning. This follows C8 ("no variable is renamed without a
  compatibility read of the old name for one cycle").
- Delete the code paths behind those keys. Parsing and honouring are different
  things; only the first survives.

Acceptance: `go test ./...` green with a test that a legacy config file loads
with a warning and does not enable a removed mode.

## L6 — Hand the list to WS-D

Do not write docs. Produce the list of files whose prose changes (README,
`docs/ARCHITECTURE.md` — which does not exist yet: WS-D creates it in D2 from
`docs/ARCH_REVIEW.md`, and today both you and WS-DT point at a file that is not
there — `docs/OS_COMPATIBILITY.md`, `docs/PACKAGING.md`, `docs/PERSISTENCE.md`,
the 4.3 benchmark that mentions agent A/B) and put it in `STATUS.md` for WS-D to
pick up.

## L7 — Delete the trees, last

Only when L1–L6 have merged and the count is 0:

- `git rm -r aegis-guard NodeTrace`.
- Remove their build leftovers that WS-P does not own.
- Re-run `scripts/ws_check.sh all` and dispatch one `Compose E2E Gate`. A
  half-deleted tree does not build, so this task must not be split across two
  PRs.
- The `Removed` changelog entry is the gatekeeper's, requested in the PR.

Acceptance: both directories are gone, the reference count is still 0, `dev` is
green, and every `needs:` list in `ci.yml` names only jobs that exist.

## Verify

`scripts/ws_check.sh l` — lint, brain tests, and **two** live reference counts:
`legacy-refs` (the agents) and `link-refs` (`aegis-link`, added for decision 5).
Both reaching 0 is the acceptance; the check itself stays green so it can run on
every PR without teaching anyone to ignore a red light.

## Report

One block per task in `STATUS.md`, with the reference count before and after and
the removed CI check names. The `Removed` changelog entry is the gatekeeper's,
not yours.

## Out of scope

Dropping database tables, changing branch protection, deleting `dist/`,
`release/` or `.tmp/` (WS-C), touching `aegis-agent` behaviour, and removing any
route that a 5.0 feature now depends on.
