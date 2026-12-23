# Running parallel Freebuff sessions

Status: 2026-12-23, branch `5.0/integration-w3-w4`. Audience: the operator
opening the sessions, developers and the integration owner (gatekeeper).

This guide explains how to run more than one Freebuff instance on this
repository without colliding on files, git state, ports, Docker projects or
the live lab stack.

## 1. What is verified and what is not

- `freebuff` (0.2.38) has no headless or non-interactive prompt mode; it only
  accepts `login` / `doctor` as commands. A Freebuff session cannot launch or
  drive another session (see `docs/PLAN_5.0.md`, "Orchestration: what is real
  and what is not").
- Each parallel instance is an interactive session opened by the operator in
  its own folder. Coordination between sessions happens through local git and
  files in the repository, not through chat.
- Two instances must never share a working tree: they would race on source
  files, `git add`/commit, build output, test databases and ports.
- The repository has no automatic lock service. The operator assigns each
  session a disjoint write scope and the integration owner merges one branch
  at a time.

## 2. One session = one git worktree + one branch

Use a separate git worktree (a second checkout that shares the same git object
store) on a dedicated branch. Example from the repository root:

```bash
git worktree list
git status --short
git worktree add ../aegis-wt-kraken -b 5.0/par-kraken-security 5.0/integration-w3-w4
```

Then open Freebuff on `../aegis-wt-kraken` (the new folder), not on the
original repository folder. Pin the starting commit in the session prompt:

```bash
git -C ../aegis-wt-kraken rev-parse --short HEAD
```

Cleanup after the integration owner has merged or rejected the branch:

```bash
git worktree remove ../aegis-wt-kraken
git branch -d 5.0/par-kraken-security
```

Rules:

- One branch is checked out in one worktree only (git enforces this).
- Do not run `git gc`, remove worktrees or rewrite branches owned by another
  session.
- Workers do not push, merge or tag. They leave commits on their branch for
  the integration owner.
- A worker branch starts from the commit named in its prompt; if the
  integration branch moves while the worker is active, the integration owner
  merges or cherry-picks the finished branch; the worker does not rebase
  shared branches on its own.

## 3. Shared machine resources

The workstation, the Docker daemon and the running lab stack are shared even
when the worktrees are separate.

| Resource | Rule |
|---|---|
| Live lab stack `aegis-w3` (UI `13000`, Brain `18000`, Kraken `18001`, DNS `15353`) | Only the integration owner rebuilds, restarts or mutates it. Workers may read its endpoints and logs, never rebuild or restart it. |
| Formal soak `aegis-gate` and its VM | Never touch until `2026-12-28T12:24:34Z`. No restart, rebuild, load or container operation. |
| Docker Compose projects | One project name per session, for example `aegis-par-kraken` or `aegis-par-profiles`. Never start project `aegis-w3` from a worker worktree. |
| Docker image tags | Do not rebuild shared tags (`aegis-kraken:local`, `aegis-w3-*`) while another session may be testing. Build a session tag such as `aegis-kraken:par-kraken`. |
| Ports | Do not reuse the live ports above. Record the ports chosen by the session in its report. Example free ranges: Postgres `55442+`, Redis `56389+`, optional Brain/UI `18011+`. |
| Heavy builds and full suites | Run one Docker build or full test suite at a time on this host; keep the soak VM and live stack undisturbed. |
| Frontend build output / caches | Each worktree owns its own `node_modules`, `dist` and caches; never point two sessions at one build directory. |

Disposable test databases and Redis containers must be removed at the end of
the session and never reuse the live stack volumes.

## 4. Write-scope ownership

Assign paths, not just topics. Two sessions writing the same file will produce
conflicts even if their goals are different.

| Area | Typical paths | Rule |
|---|---|---|
| Kraken | `services/kraken/**`, `services/kraken/README.md`, `docs/KRAKEN_*.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md` | One Kraken session at a time: security/realism, red-team lab and distribution are serial. |
| Aegis Brain / agent / profiles | `aegis-brain/**`, `aegis-agent/**`, `docs/HA.md` | One Brain/agent session at a time. One migration head per PR; only one active branch adds Alembic migrations. |
| Frontend | `frontend/**` | One frontend session at a time. Kraken templates are separate files and belong to the Kraken scope. |
| Packaging and Kubernetes | `charts/**`, `packaging/**`, `deploy/**`, `.github/workflows/**`, `scripts/build-*` | Packaging/Kubernetes session with gatekeeper approval; no concurrent edits to shared pipelines. |
| Docs and evidence | `docs/**` except the files below | Each session writes only its named document or evidence file; numbers are reviewed by evidence owner before being cited. |
| Gatekeeper / integrator only | `CHANGELOG.md`, `docker-compose*.yml`, version literals, route registration in `aegis-brain/app/main.py` and `aegis-brain/app/api/v1/router.py`, `docs/PLAN_5.0/STATUS.md` merges, final `README.md` | Only the integration owner edits these; other sessions request the change in their report. |
| Read-only protected paths | `.env`, `logs/`, `session-*.md`, `.tmp/`, `.claude/`, `.agents/` (skills are read-only), `docs-private/`, `docs/RELEASE_GATE_4.3.md`, `docs/archive/**` | Never modify, copy or commit secrets/logs. |

Frozen contracts in `docs/PLAN_5.0/CONTRACTS.md` (C1–C11) may not be changed
inside a feature branch. A required contract change is reported to the
gatekeeper before code is written.

## 5. Start checklist and prompt template

Opened by the operator for each session:

1. Create the worktree and branch from the agreed base (section 2).
2. Open Freebuff in the worktree folder.
3. Paste a self-contained prompt that names the goal, allowed paths, not-allowed
   paths, contracts, verification commands and the report format.
4. Tell the session to read `.agents/skills` and
   `docs/PLAN_5.0/CONTRACTS.md` before editing, and to ask blocking questions
   in the client instead of guessing.

Template:

```text
Workstream: <ID and short name>
Worktree: <../aegis-wt-...>
Branch: <5.0/par-...>
Base commit: <hash>
Goal: <one sentence with observable result>
Read first: .agents/skills, docs/PLAN_5.0/CONTRACTS.md, <brief/docs>
Allowed write paths: <explicit paths>
Must not touch: live stack aegis-w3, soak aegis-gate, other worktrees,
  .env, logs/, .tmp, docs-private, CHANGELOG.md, docs/RELEASE_GATE_4.3.md,
  docs/archive/**, shared image tags, other sessions' branches
Constraints: no push/merge/tag; no mock of Aegis/Kraken product APIs in
  E2E tests; no weakened assertions; no DB migration without asking;
  keep docs true in place; English atomic commits, no AI trailers.
Verification: <exact commands and minimum result>
Report: commit hash, files, command/output, what was not verified,
  uncommitted state. Append one block to docs/PLAN_5.0/STATUS.md only
  after the verification passes.
```

## 6. Reporting, commits and merge order

- `docs/PLAN_5.0/STATUS.md` is append-only. Never edit or reorder an existing
  block. A worker appends its block at the end of its branch; the integration
  owner resolves a merge conflict by keeping both blocks, newest last.
- Commits are atomic, in English, with a scope, without AI/tool trailers:
  `fix(kraken): ...`, `feat(ui): ...`, `docs: ...`.
- Run the smallest check that covers the change before committing. Full E2E
  runs at milestones, not from every parallel session at the same time.
- The integration owner reviews each finished branch, re-runs its check,
  merges one branch at a time into `5.0/integration-w3-w4`, and records the
  result. Nobody pushes, merges or tags without the operator's explicit
  instruction.
- Remove disposable containers, temp files and the finished worktree after
  integration; leave the live stack and soak in their original state.

## 7. Suggested split for the next phase

The order agreed on 2026-12-23 is: Kraken security/realism, then Kraken
red-team lab, then Kraken distribution/tests; then W3 multi-host and W4
consumption; then advanced profiles (scale/HA first, then time machine/context). UEBA/ML is
out of scope for that workstream.

| Lane | Scope | Parallel notes |
|---|---|---|
| Kraken (serial) | Security/realism → lab → distribution/tests | Owns `services/kraken/**`; one session at a time. Uses its own Compose project and image tag. |
| Frontend | Brand icons/titles now; full Wave 8 later | Owns `frontend/**`; can run beside Kraken after the base commit is pinned. Does not rebuild the live stack. |
| Advanced profiles | Scale/HA, then time machine/context, air-gapped/tactical deployment profile | Owns `aegis-brain/**` and `aegis-agent/**` when opened. K8s 3-node test and docs only after the formal soak ends. |
| W3/W4 and packaging | Live multi-host drill, WSL network restore, consumption measurements, package checks | Owns the live stack and host network changes; W4 measurements need a quiet host, so pause other heavy lanes. |
| Gatekeeper / integrator | Reviews, merges, shared files, STATUS, final docs, live rebuilds | Does not build feature code in parallel with its review role. |

On 2026-12-23 the Kraken session already contains the session-refresh and
brand-icon fixes from this pass; the next Kraken work continues on the same
branch or a new branch cut from the integration branch after review.
