# WS-C CL3 — repository hygiene inventory (read-only)

Date: 2026-12-18. Scope: local repository root on branch `5.0/w3-closure`.
Nothing was deleted; this is the inventory required by CL3.

| Path | State / size / date | Created by | Referenced by | Recommendation |
|---|---|---|---|---|
| `dist/` | untracked, gitignored (`.gitignore:46`), 37 MB, local `Dec 13` | local packaging/build scripts (`scripts/build-*.sh`, `scripts/build-*.ps1`) | scripts/workflows expect `dist/` as build output; no tracked file | Keep ignored; clean before a release tag or when disk space is needed. Never commit. |
| `release/` | does not exist locally | n/a | release workflow creates it on tag builds | No action locally; stays ignored. |
| `.tmp/` | untracked, gitignored (`.gitignore:170`), 57 MB, local | build/test tooling (WiX tool cache, temporary packaging files) | no tracked file | Delete when no build is running; never commit. |
| `Caddyfile;C`, `Caddyfile.mtls;C` | **not present** at root | none found | none | Nothing to do. See the actual stray below. |
| `aegis-brain/app;C` | untracked empty directory, `2026-09-21 17:55` | likely a failed shell redirect/copy (`app;C` in a command) | no references found in tracked source/scripts | Safe to remove after operator confirmation; this task deletes nothing. |
| `.env.bak-20260918-172959` | untracked, gitignored (`.env.*`), 3,793 bytes, `Sep 18 17:29` | manual env backup | no tracked reference | Contains local configuration/secrets: keep only if needed, otherwise remove locally; never commit. |
| `.env.bak2-20260918-173246` | untracked, gitignored, 3,781 bytes, `Sep 18 17:32` | manual env backup | no tracked reference | Same as above. |
| `.env.e2e-backup` | untracked, gitignored, 3,799 bytes, `Nov 17 18:54` | E2E environment backup | no tracked reference | Same as above. |
| `.env.youtrack` | untracked, gitignored, 137 bytes, `Nov 14 14:58` | local integration token file | no tracked reference | Keep local only if used; never commit. |
| `.env` (root and `aegis-brain/.env`) | local runtime config | local deployment/dev setup | runtime | Keep local; never commit. |

## Findings and notes

- The CL3 brief named two root files with a literal semicolon in the name
  (`Caddyfile;C`, `Caddyfile.mtls;C`). Both are absent. The only matching
  artifact is the empty directory `aegis-brain/app;C`, with no references.
- `dist/` and `.tmp/` are fully ignored by git; `git ls-files` shows no tracked
  files under either path.
- `aegis-guard`/`NodeTrace` references were not re-audited here; WS-L owns
  that check.
- Recommended order if cleanup is approved: stop local builds, remove
  `aegis-brain/app;C` and outdated `.env.*` backups, then remove `dist/` and
  `.tmp/` only if no local artifact is needed for debugging.
