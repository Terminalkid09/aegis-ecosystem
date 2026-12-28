# LANL cyber1 — full multi-source UEBA corpus and diagnostic replay (2026-12-20)

Public dataset: LANL Comprehensive Multi-Source Cyber-Security Events (`cyber1`),
DOI 10.17021/1179829, licence CC0. Source archives were verified with the
official SHA-256 sums (`../verify.log`, all five OK; hashes in `../README.md`).

This directory closes the earlier auth-only limitation: all four event sources
(`auth`, `proc`, `flows`, `dns`) plus `redteam.txt.gz` are represented. The
corpus is built by `scripts/build_lanl_corpus.py`:

```bash
python scripts/build_lanl_corpus.py \
  --base .tmp/lanl-cyber1 \
  --out-dir docs/benchmarks/5.0/raw/lanl-cyber1-2026-12-20/full \
  --auth-jsonl docs/benchmarks/5.0/raw/lanl-cyber1-2026-12-20/lanl-auth-ueba.jsonl
```

## Selection and labels

- **auth**: reused the previously scanned auth selection with official
  row-level redteam exact `(time, user, src_host, dst_host)` tuples; a
  deterministic 1:50,000 benign sample of non-redteam rows.
- **proc**: `host == redteam source_host` and `|dt| <= 60 s`.
- **flows**: `(src_host, dst_host) == redteam (src, dst)` and `|dt| <= 60 s`.
- **dns**: `src_host == redteam source_host` and `|dt| <= 300 s`.
- **benign sample**: every 50,000th non-redteam raw line per source
  (`--sample-rate 50000`), tagged `B`; redteam-derived rows are tagged `M`.
- Each source is written as a tagged TSV and mapped with
  `scripts/map_lanl_to_ueba.py --tagged`; mapped rows are merged by timestamp.
  Rows the mapper cannot map (e.g. proc `End` actions) are counted in the
  source manifest (`selected_*` vs `mapped_*`), not silently hidden.

| Source | Raw lines scanned | Selected malicious | Selected benign | Mapped rows | Mapped malicious | Mapped benign |
|---|---:|---:|---:|---:|---:|---:|
| auth (previous scan) | 1,051,430,459 | 701 | 8,978 | 9,679 | 701 | 8,978 |
| proc | 426,045,096 | 1,289 | 8,520 | 7,588 | 816 | 6,772 |
| flows | 129,977,412 | 193 | 2,599 | 2,792 | 193 | 2,599 |
| dns | 40,821,591 | 14 | 816 | 830 | 14 | 816 |
| **total** | | | | **20,889** | **1,724** | **19,165** |

Merged corpus: `lanl-cyber1-ueba.jsonl`, SHA-256
`6c3bbdc42191427eee3a1ebec9f7475ee215fe05bbb8f6182bf90f2a4d0f1b3d`,
20,889 rows, 6,024 hosts, 8,506 users, 0 unlabeled rows; event kinds
`AUTH_LOGON` 9,679, `PROCESS_CREATED` 7,588, `NETWORK_FLOW` 3,622 (flows 2,792 +
DNS 830). Full provenance and per-source counts:
`lanl-cyber1-ueba.manifest.json`.

DNS rows in LANL carry `resolved_host` without a qname; the mapper sets
`dst_ip=resolved_host` and `flow_proto="dns"`, and the UEBA engine buckets
`flow_proto=="dns"` as DNS even when `dns_qname` is empty.

## Evaluation (diagnostic, not a production detection rate)

`scripts/eval_ueba_corpus.py --corpus-kind public-dataset` with the same
reduced-history diagnostic settings as the auth baseline (see `../README.md`).
Raw output: `lanl-cyber1-eval.json`, `eval-stdout.txt`.

| Metric | Value |
|---|---:|
| TP / FP / FN | 119 / 5,445 / 1,605 |
| Precision | 2.14% (0.0214) |
| Recall | 6.90% (0.0690) |
| F1 | 3.27% (0.0327) |
| Events that raised at least one alert | 5,564 |

Per source (`per_source` in the report):

| Source | TP | FP | FN | Alerted events |
|---|---:|---:|---:|---:|
| auth | 109 | 965 | 592 | 1,074 |
| proc | 9 | 4,478 | 807 | 4,487 |
| flows | 1 | 2 | 192 | 3 |
| dns | 0 | 0 | 14 | 0 |

Alert kinds: `new_process` 3,733, `unusual_login_hour` 1,833, `tcp_rate` 21.

## Limits that must be stated with these numbers

- Only auth labels are official LANL row-level ground truth. `proc`, `flows`
  and `dns` labels are **derived** from redteam source host/pair and short time
  windows, not official per-row labels; they include benign activity from the
  source host in the same window.
- Benign rows are a deterministic 1:50,000 sample, not a certified negative
  set; per-host/day histories are far below the production `min_samples=20`,
  and 1:50,000 sampling destroys minute-rate baselines. The diagnostic
  evaluator lowers history requirements to produce any signal.
- `flows` and `dns` rows have no user identity (`degraded_identity_rows` equals
  row count); DNS has no qname, so only the DNS rate bucket is exercised, not
  domain-reputation or rare-domain logic.
- Result: low precision and recall on the full multi-source corpus (F1 3.27%).
  It is a public-dataset diagnostic replay in memory; it is **not** a
  production detection claim and does not replace an operator corpus.

## Files

- `lanl-cyber1-ueba.jsonl`, `lanl-cyber1-ueba.manifest.json` — merged corpus
  and provenance.
- `lanl-{proc,flows,dns}-ueba.jsonl` and `.manifest.json` — per-source mapped
  corpora and manifests.
- `lanl-{proc,flows,dns}-selected.tsv` — tagged raw selections (auth selection
  is `../auth-selected.tsv`).
- `lanl-cyber1-eval.json`, `eval-stdout.txt` — evaluation report and console
  output.
