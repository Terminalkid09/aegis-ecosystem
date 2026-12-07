# WS-Q — Evidence

Role: the person who produces the numbers everyone else quotes. Runs from Wave 0
to Wave 3. Owns no application code: it owns `docs/benchmarks/5.0/**` and the
evidence scripts.

The rule of this stream: **a number without its command, its corpus or host
description, and its raw output is not a number.** Every other workstream will
ask for a figure to put in a claim; this stream's job is to make that figure
reproducible or to refuse it.

---

## Q0 — Create the evidence tree

`docs/benchmarks/5.0/` does not exist yet and five briefs already write into it.

- Create the directory, `README.md` (the Q2 format, so nobody invents a second
  one) and `index.md` (one line per evidence file: claim, date, commit, and what
  it does not prove).
- Ownership per C9: you own the directory, its README, the index and the
  `report-<date>.md` files. Another stream writes only the single file its brief
  names — `baseline.md` (W0 T8), `sensor-inventory.md` (S1),
  `metrics-multiprocess.md` (T1), `shared-state.md` (T3), `syslog.md` (A7),
  `spool.md` (G6), `router.md` (G7), `flow-capture.md` (R0/R6),
  `network-policy.md` (N0/N6), `kraken-lab.md` (K7), `detection-baseline.md`
  (DQ1), `ui-audit.md` (U1), `legacy-references.md` (L1), `soak-7d.md` — and you
  review the numbers before they are cited.
- An evidence file without its command and raw output is a draft: mark it `draft`
  in the index instead of deleting it.

Acceptance: the directory exists, `index.md` lists every file another brief names
(including the ones that do not exist yet), and `scripts/ws_check.sh q` reports
the directory as present.

## Q1 — Open in Wave 0, report in Wave 3

Start the long work the day Wave 0 merges, because these are wall-clock bound:

| Evidence | Script | Needs | Owner of the input |
|---|---|---|---|
| Continuous regression soak | `scripts/pilot_soak.py` | `dev`, pinned image | — |
| Formal 7-day soak | `scripts/soak_7d.py` | dedicated host, RC image | operator host |
| Multi-host failover | `scripts/multi_host_failure_drill.sh` | 2+ hosts | operator hosts |
| Backup restore drill | `docs/HA.md` procedure | disposable instance | — |
| Detection quality | `scripts/ap127_evidence.py` (to create) | labelled corpus + checksum | operator corpus |
| Load boundary | `scripts/pilot_soak.py` | 200 rps gate | — |

The soak runner already rejects a run with a sampling gap; keep that rejection
and treat it as part of the evidence, not as an obstacle.

## Q2 — One evidence file per claim

Format for each file in `docs/benchmarks/5.0/`:

```md
# <claim>
date, commit, image tag, host description (cpu, ram, disk, network)
command: <exactly what was run>
raw output: <path to the json/log, committed>
result: <the numbers>
what this does NOT prove: <the boundary, stated by the person who ran it>
```

The last line is mandatory. It is what separates a benchmark from marketing.

## Q3 — Corpus gate

The detection-quality report is not accepted without:

- the corpus path and its SHA-256;
- the label file and how it was produced (who labelled it, by what rule);
- per-host and per-day breakdown, not only the aggregate;
- every miss and every false positive listed with the reason;
- an explicit statement of which parts of the corpus are synthetic.

The 4.3 baseline (TP 38 / FN 1 / FP 0, F1 0.987) came from a synthetic set. If
the real corpus is not available, the honest output is a report saying the gate
was not executed and naming the missing input — not a reused number.

## Q4 — Failover and restore

Reuse `scripts/multi_host_failure_drill.sh`; record recovery time, data loss
(zero or the exact number), and the topology. A restore drill that has never been
executed against a disposable instance is not a restore drill.

## Q5 — The weekly report

Every wave, append to `docs/benchmarks/5.0/report-<date>.md`: what moved, what the
numbers are, what is blocked and on what input. This is the file the orchestrator
reads at the end of a wave, and it is the only place a release claim may be
sourced from.

## Q6 — Performance claims need two measurements

`docs/BENCHMARK.md` and the frontend bundle work both claim improvements. For
each: the same method before and after, on the same host, with both raw outputs
committed. A single run is an anecdote; two runs on a shared host is a hint; say
which one you have.

## Verify

`scripts/ws_check.sh q` reports that this stream has no local check by design —
the verification is the evidence file with its raw output. For that reason the
STATUS block must contain the path to the raw output, and a block without one is
rejected by the gatekeeper.
