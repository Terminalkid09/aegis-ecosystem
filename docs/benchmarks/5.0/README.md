# Evidence, 5.0

One file per claim. A number without its command, its host description and its
raw output is not a number, and it is not cited.

## Format (Q2)

```md
# <claim, one sentence, falsifiable>
date: 2026-11-30
commit: <full sha>
image tag: <tag or digest, or "source tree">
host: <cpu, ram, disk, network, os>

command: <exactly what was run, copy-pasteable>
raw output: <path under raw/, committed>

result: <the number>
does not prove: <the boundary of the claim>
```

Rules:

- `date`, `commit` and `command` are mandatory. A file missing any of them is a
  draft.
- `does not prove` is not optional wordiness: it is the sentence that stops the
  next person from quoting this file for something it never measured.
- Raw output goes in `docs/benchmarks/5.0/raw/` and is committed. A truncated
  raw output is worse than none.
- A metric that could not be measured is written as `not measured` with the
  missing input named. It is never approximated from a different host or a
  different run.
- Before and after are two rows in the same file, each with its own commit.

## Index

`index.md` lists every file. `scripts/ws_check.sh q` checks the tree exists.
