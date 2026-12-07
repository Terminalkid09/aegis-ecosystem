# Evidence index, 5.0

Every file another brief names is listed here, including the ones that do not
exist yet. `draft` = exists but is missing date, commit, command or raw output.
`missing` = not produced yet, with the stream that owns it.

| File | Claim it will support | Owner | State |
|---|---|---|---|
| `metrics-multiprocess.md` | Scrapes from different workers return the same series set and no worker's series disappear | W0 T1 | missing |
| `shared-state.md` | Which in-process state must be shared across workers, and what was moved | W0 T3 | missing |
| `baseline.md` | Pre-5.0 ingest p95, throughput, image sizes, DB size, slow queries, agent RSS/CPU | W0 T8 | missing |
| `sensor-inventory.md` | What each sensor class collects on each OS, with the command that proves it | WS-S S1 | missing |
| `syslog.md` | Syslog ingest works end to end on Linux and on Windows | WS-A A7 | missing |
| `spool.md` | Agent spool survives a Brain outage without losing accepted events | WS-G G6 | missing |
| `router.md` | Event routing delivers to the right pipeline stage under load | WS-G G7 | missing |
| `flow-capture.md` | Flow capture covers the declared protocols on the declared interfaces | WS-R R0/R6 | missing |
| `network-policy.md` | The network policy blocks what it says and allows what it says | WS-N N0/N6 | missing |
| `kraken-lab.md` | Kraken lab reproduces the declared scenarios | WS-K K7 | missing |
| `detection-baseline.md` | Detection quality on the labelled corpus, with checksum | WS-DT DQ1 | missing |
| `ui-audit.md` | Frontend claims hold on the audited screens | WS-U U1 | missing |
| `legacy-references.md` | No reference to `aegis-link` remains in code, compose, docs or scripts | WS-C L1 | missing |
| `soak-7d.md` | Seven-day soak without a sampling gap | WS-Q Q1 | missing |

`report-<date>.md` files are the per-wave summaries owned by WS-Q and are not
listed individually here.

## Created in Wave 0

The directory, this index and `README.md` are Q0. The three `missing` rows owned
by W0 are filled as their tasks land; until then they stay `missing`, not
`draft`, because there is no file at all.
